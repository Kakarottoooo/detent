import json
from dataclasses import replace
from typing import get_args

import pytest

from prototype.chain import Node, Reanchor, Upgrade
from prototype.consensus import (
    Branch, Cancel, Canary, Finalize, Guardian, Key, Migrate, Outpoint, Output, Params,
    SigAll, Status, Tx, TxInput, Witness, txid, wtxid,
)
from prototype.net import wire


KEY = Key("test", b"public key")
ROOT = b"x" * 64
SUITE = ("sha256", "sha3_256")
BRANCHES = (
    SigAll((KEY,), delay=2, cancel_keys=(KEY,), cancel_lock=ROOT),
    Finalize(ROOT, 4),
    Cancel((KEY,), ROOT, (KEY.alg_id,), SUITE),
    Migrate(ROOT, (KEY.alg_id,), Status.BROKEN, 1),
    Canary(KEY),
    Guardian(((KEY,),), 1, (KEY.alg_id,), 0, 4, (KEY,)),
)


def test_all_branch_types_covered():
    assert {type(branch) for branch in BRANCHES} == set(get_args(Branch))


@pytest.mark.parametrize("branch", BRANCHES, ids=lambda branch: type(branch).__name__)
def test_transactions_and_blocks_preserve_consensus_ids(branch):
    node = Node(Params(difficulty=0), suite=SUITE)
    tx = Tx((TxInput(Outpoint(ROOT, 2), branch, ((False, ROOT),), (Witness(0, b"sig"),)),),
            (Output(7, ROOT),), announce=Finalize(ROOT, 4))
    sample = node.make_block()
    assert wire.loads(wire.dumps(sample)) == sample
    block = replace(sample, header=replace(sample.header, reanchor=Reanchor(ROOT, ROOT)),
                    upgrade=Upgrade(2, raise_statuses=((KEY.alg_id, Status.SUSPECT),)),
                    transactions=(*sample.transactions, tx))
    round_tx = wire.loads(wire.dumps(tx))
    round_block = wire.loads(wire.dumps(block))
    assert round_tx == tx and round_block == block
    assert type(round_block.upgrade.raise_statuses[0][1]) is Status
    assert txid(SUITE, round_tx) == txid(SUITE, tx)
    assert wtxid(SUITE, round_tx) == wtxid(SUITE, tx)
    assert round_block.identifier == block.identifier


def test_containers_snapshot_and_enum_roundtrip():
    data = {"list": [b"x", (None, False), Status.BROKEN], "$": {"actual key": KEY},
            "state": Node().state}
    result = wire.loads(wire.dumps(data))
    assert result == data
    assert type(result["list"]) is list and type(result["list"][1]) is tuple
    assert result["list"][2] is Status.BROKEN
    assert type(result["state"].utxos) is type(data["state"].utxos)


@pytest.mark.parametrize("raw", [
    b"\xff", b"broken", b'{"$":"unknown"}', b'{"$":"tuple","items":{}}',
    b'{"$":"bytes","hex":"0 "}', b'{"$":"enum","name":"Status","member":"UNRECOGNIZED"}',
    b'{"$":"record","name":"os.system","fields":{}}', b'{"x":1,"x":2}', b"1.5",
    b'{"$":"map","items":[[[1],0]]}', b'{"$":"set","items":[1,1]}',
])
def test_malformed_wire(raw):
    with pytest.raises(ValueError):
        wire.loads(raw)


@pytest.mark.parametrize("change", ["missing", "extra", "wrong_tuple", "wrong_int"])
def test_record_fields_are_strict(change):
    raw = json.loads(wire.dumps(Tx((), (Output(1, ROOT),))))
    fields = raw["fields"]
    if change == "missing":
        fields.pop("announce")
    elif change == "extra":
        fields["extra"] = False
    elif change == "wrong_tuple":
        fields["inputs"] = []
    else:
        fields["coinbase_height"] = True
    with pytest.raises(ValueError):
        wire.loads(json.dumps(raw).encode())


def test_wire_limits(monkeypatch):
    with pytest.raises(ValueError, match="nesting"):
        wire.loads(b"[" * (wire.MAX_DEPTH + 1) + b"0" + b"]" * (wire.MAX_DEPTH + 1))
    monkeypatch.setattr(wire, "MAX_BYTES", 8)
    with pytest.raises(ValueError, match="size"):
        wire.loads(b" " * 8 + b"0")
    with pytest.raises(ValueError, match="size"):
        wire.dumps(b"larger")
