"""Coordinator's end-to-end check of the watcher service against a forged announce.

The service and its tests (test_tripwire_watch.py) were written without any code that simulates a
broken algorithm. This file adds that half: a thief forges announces on a vault, over HTTP, and the
service, started from nothing but a watch file, has to notice and get its veto mined.

"SIMULATED break (oracle)": the harness hands the thief the owner's ML-DSA secrets. The tripwire
forgeries are real brute force against 16-bit toy parameters.
"""

from pathlib import Path

from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Params, SlotCollision, Status
from prototype.experiments.common import try_tx
from prototype.net import cli, vault_wallet, watch, wire
from prototype.net.client import post, request
from prototype.net.files import write_json
from prototype.net.genesis import configuration
from prototype.net.tests.test_tripwire_watch import cli_result, mine, serving
from prototype.tests.test_tripwire_vault import STAGES, VALUE, finalize, oracle, steal
from prototype.wallet import Wallet, exit_point

SUITE = DEFAULT_SUITE


def test_forged_announces_are_vetoed_over_http_until_the_coin_freezes(tmp_path):
    owner = Wallet()
    vault = owner.tripwire_vault(SUITE, STAGES)
    genesis = tmp_path / "genesis.json"
    write_json(genesis, configuration(Params(difficulty=0, allow_toy=True), allocations=(vault.output(VALUE),)))
    watch_file = tmp_path / "vault.watch"
    state_file = watch.default_state(watch_file)
    logs = []
    thief = Wallet().single(SUITE)

    with serving(tmp_path / "a", genesis) as a, serving(tmp_path / "b", genesis) as b:
        record = {"kind": "tripwire", "genesis": a.node.genesis_id, "delay": vault.delay,
                  "stages": tuple((lock.suite, lock.branches) for lock in vault.stages),
                  "secrets": {vault.keys(i)[1]: owner.secret(vault.keys(i)[1]) for i in range(len(vault.stages))}}
        vault_wallet.export_watch(watch_file, "safe", record, 2)  # two positions per stage, nothing else

        def both(block):
            post(b.url, "/block", block)
            return block

        point = a.node.genesis_outpoints[0]
        for stage in range(len(STAGES)):
            coin = a.node.state.utxos[point]
            assert coin.output == vault.output(coin.output.value, stage) and not coin.frozen
            loot = (thief.output(coin.output.value - 2),)
            theft = steal(a.node, point, vault.stages[stage], loot, oracle(owner))
            post(a.url, "/tx", theft)
            both(mine(a))
            pending = exit_point(a.node, theft)
            take = finalize(a.node, pending, loot)
            # A fresh service each round: everything it knows comes from the watch file and its state.
            with watch.WatchService([a.url, b.url], [watch_file], state_file, log=logs.append) as service:
                service.poll()
                pooled = request(a.url, "/mempool?from=0&count=10")
                assert len(pooled) == 2 and request(b.url, "/mempool?from=0&count=10") == pooled
                # Since rule 11 the service also reports the collision on its own, so that the
                # break is recorded even if somebody else knocks the announce off first.
                (objection,) = [tx for tx in pooled if tx.inputs]
                (report,) = [tx for tx in pooled if tx.claims]
                assert report.claims[0].alg_id == STAGES[stage] and report.claims[0].payee is None
                assert objection.inputs[0].outpoint == pending
                assert isinstance(objection.inputs[0].witness[0], SlotCollision)
                assert request(a.url, "/status")["exit_mempool_bytes"] > 0
                both(mine(a))
                service.poll()
                status = watch.watch_status(state_file)
            assert a.node.state.registry[STAGES[stage]].status == Status.BROKEN
            point = exit_point(a.node, objection)
            landed = a.node.state.utxos[point]
            listed, = status["vaults"][0]["coins"]
            assert not listed["pending"] and listed["frozen"] == landed.frozen
            while a.node.height < take.inputs[0].branch.mature_height:
                both(mine(a, ()))
            assert try_tx(a.node, take) == "missing input"
        assert landed.frozen and landed.output.value == VALUE - 2 * len(STAGES)
        assert b.node.tip == a.node.tip
        assert not any(c.output.lock_root == thief.root for c in a.node.state.utxos.values())

    events = [wire.loads(line.encode()) for line in logs]
    assert sum(event["event"] == "veto_queued" for event in events) == len(STAGES)
    accepted = [event for event in events if event["event"] == "veto_result"]
    assert len(accepted) == 2 * len(STAGES) and all(event["accepted"] for event in accepted)


def test_the_command_line_can_make_and_spend_a_standard_vault(tmp_path, capsys):
    """Found by the audit in formal/T9.md (F4): `vault-new` only made the vault with ML-DSA-44 on
    every stage, which one mark on the lattice family strands. `--standard` makes the six-stage
    vault over four families; an honest spend goes through and every stage can be watched."""
    genesis_path = tmp_path / "testnet.json"
    created = cli.new_genesis(genesis_path, 0)
    directory = tmp_path / "alice"
    cli.init(directory, genesis_path, Path(created["wallets"]), ("alice",))
    capsys.readouterr()
    watch_file = tmp_path / "safe.watch"

    with serving(directory, genesis_path, public=True) as node:
        def wallet(action, *args, name="safe", code=0):
            return cli_result(capsys, ["wallet", action, "--dir", str(directory), "--name", name, *args], code=code)

        address = wallet("vault-new", "--standard", "--delay", "2")
        assert address["delay"] == 2 and len(address["fallback"]) == 5
        assert address["pace"] == ((2, 0), (2, 0), (8, 16), (8, 16), (8, 16))
        wallet("vault-export-watch", "--watch-file", str(watch_file), "-k", "3")
        _, _, vault, watch_keys = vault_wallet.load_watch(watch_file)
        registry = node.node.state.registry
        stages = [{registry[key.alg_id].algorithm.family for key in vault.keys(index)} for index in range(6)]
        assert all(len(families) == 2 for families in stages) and len(watch_keys) == 6
        assert all(sum(family in families for families in stages) == 3 for family in set().union(*stages))

        funded = wallet("vault-fund", "--from", "alice", "--amount", "200", "--url", node.url)
        assert funded["pace"] == address["pace"]
        mine(node)
        bob = created["addresses"]["bob"]
        spend = wallet("vault-announce", "--url", node.url, "--coin", funded["outpoint"], "--to", bob)
        mine(node)
        coin, = wallet("vault-status", "--url", node.url)["coins"]
        assert coin["pending"] and coin["matches_vault"] and coin["stage"] == 1
        while node.node.height + 1 < spend["mature_height"]:
            mine(node, ())
        wallet("vault-finalize", "--url", node.url, "--announce", spend["id"])
        mine(node)
        assert any(coin.output.value == 189 for _, coin in request(node.url, f"/utxos/{bob}")["coins"])
