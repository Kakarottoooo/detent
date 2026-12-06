from prototype.consensus import (
    Cancel, Coin, Equivocation, Finalize, Key, OpeningCollision, Outpoint, Output, SigAll,
    SlotCollision, Tx, TxInput, Veto, Witness, txid, wtxid,
)
from prototype.net import wire

SUITE = ("sha256", "sha3_256")
ROOT = b"r" * 64
KEY = Key("tripwire-sha256", b"k" * 32)


def test_wired_coins_vetoes_and_evidence_roundtrip():
    wired = Output(9, ROOT, (ROOT, b"s" * 64))
    final = Finalize(ROOT, 7)
    veto = Veto(Outpoint(ROOT, 0), wired, SUITE, 1, ROOT, (KEY,), ROOT, (Output(8, ROOT),))
    announce = Tx((TxInput(Outpoint(ROOT, 1), SigAll((KEY,), 2, 3, (KEY,), ROOT),
                           ((False, ROOT),), (Witness(0, b"sig"),)),),
                  (Output(9, ROOT),), announce=final, final_outputs=(Output(8, ROOT),))
    evidence = (
        SlotCollision(0, 3, b"a", b"b", ROOT), SlotCollision(0, 3, b"a", b"b"),
        Equivocation(0, announce),
        OpeningCollision(SigAll((KEY,)), ((True, ROOT), (False, b"")), 1, "lock/node", (ROOT, ROOT)),
    )
    for item in evidence:
        tx = Tx((TxInput(Outpoint(ROOT, 2), veto, (), (item,)),), (Output(8, ROOT, ()),))
        back = wire.loads(wire.dumps(tx))
        assert back == tx and txid(SUITE, back) == txid(SUITE, tx) and wtxid(SUITE, back) == wtxid(SUITE, tx)
    coin = Coin(Output(9, ROOT), SUITE, (final, Cancel((KEY,), ROOT, (KEY.alg_id,), SUITE), veto))
    for value in (coin, Coin(Output(8, ROOT, ()), SUITE, frozen=True), announce):
        assert wire.loads(wire.dumps(value)) == value
