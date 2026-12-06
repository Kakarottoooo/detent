from dataclasses import fields, replace
from hashlib import sha256
import subprocess
import sys

import pytest

from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Canary, Params
from prototype.net import wire
from prototype.net.files import write_json
from prototype.net.genesis import configuration, load_genesis
from prototype.net.store import BlockStore
from prototype.wallet import Wallet


def funded_config(difficulty):
    wallet = Wallet()
    lock = wallet.single(DEFAULT_SUITE)
    canary = Canary(wallet.key("lamport-blake2b"))
    params = Params(difficulty=difficulty)
    issuance = {"tail_subsidy": 1, "dev_fund_bps": 2000, "dev_fund_blocks": 4,
                "dev_fund_lock": lock.root, "canary_pool_bps": 1000,
                "canary_weights": ((canary.key.alg_id, 1),)}
    params = replace(params, **{field.name: issuance[field.name] for field in fields(params)
                                if field.name in issuance})
    return configuration(params, allocations=(lock.output(100),), canaries=(canary,)), wallet


def test_genesis_ids_across_processes_and_fields(tmp_path):
    path = tmp_path / "detent.json"
    config, wallet = funded_config(2)
    params = config["params"]
    (allocation,) = config["allocations"]
    write_json(path, config)
    node = load_genesis(path)
    command = [sys.executable, "-c",
               "import sys; from prototype.net.genesis import load_genesis; "
               "print(load_genesis(sys.argv[1]).genesis_id.hex())", str(path)]
    for _ in range(2):
        result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=10)
        assert result.stdout.strip() == node.genesis_id.hex()

    changes = [
        {"suite": DEFAULT_SUITE[::-1]},
        {"allocations": (replace(allocation, value=101),)},
        {"allocations": (replace(allocation, lock_root=bytes(len(allocation.lock_root))),)},
        {"canaries": (Canary(wallet.key("lamport-blake2b")),)},
    ]
    for field in fields(params):
        original = getattr(params, field.name)
        if type(original) is bool:
            alternate = not original
        elif type(original) is int:
            alternate = original + 1
        elif type(original) is str:
            alternate = original + "-alternate"
        elif type(original) is bytes:
            alternate = bytes([original[0] ^ 1]) + original[1:]
        elif type(original) is tuple:
            alternate = (*original, ("ecdsa-secp256k1", 2))
        elif original is None:
            alternate = 1_000_000
        else:
            raise AssertionError(f"provide an alternate value for {field.name}")
        changes.append({"params": replace(params, **{field.name: alternate})})
    for change in changes:
        write_json(path, config | change)
        assert load_genesis(path).genesis_id != node.genesis_id, change.keys()


@pytest.mark.parametrize("recompute_checksum", [False, True])
def test_store_replays_forks_and_recovers_truncated_last_record(tmp_path, caplog, recompute_checksum):
    path = tmp_path / "genesis.json"
    config, _ = funded_config(0)
    write_json(path, config)
    node = load_genesis(path)
    with BlockStore(tmp_path, node.genesis_id) as store:
        main = node.mine()
        side = node.mine(parent=node.genesis_id, miner_lock=b"s" * len(main.identifier))
        assert node.tip == main.identifier
        side_child = node.mine(parent=side.identifier)
        tail = node.mine()
        for block in (main, side, side_child, tail):
            store.append(block.identifier, block, wire.dumps(block))
        truncated = wire.dumps(tail)[:-3]
        with store.db:
            if recompute_checksum:
                store.db.execute("UPDATE blocks SET payload = ?, checksum = ? WHERE id = ?",
                                 (truncated, sha256(truncated).digest(), tail.identifier))
            else:
                store.db.execute("UPDATE blocks SET payload = ? WHERE id = ?", (truncated, tail.identifier))

    with BlockStore(tmp_path, node.genesis_id) as store:
        recovered = store.replay(load_genesis(path))
        assert recovered.tip == side_child.identifier
        assert recovered.blocks == (side, side_child)
        assert recovered._blocks[main.identifier] == main
        assert tail.identifier not in recovered._blocks
        assert "Skipping block record 4 at height 3" in caplog.text
        recovered.add_block(tail)
        store.append(tail.identifier, tail, wire.dumps(tail))
        replay = store.replay(load_genesis(path))
        assert replay.tip == node.tip
        assert replay.state == node.state
        assert replay._blocks == node._blocks
        if hasattr(replay.state, "canary_pool"):
            assert replay.state.canary_pool["lamport-blake2b"] == 15
            assert len(replay.blocks[0].transactions[0].outputs) == 2

    with pytest.raises(ValueError, match="different genesis"):
        BlockStore(tmp_path, bytes(len(node.genesis_id)))
