"""Coordinator's independent review of the tripwire vault, written from the attacker's side.

The implementer's own tests are in test_tripwire_vault.py. These ask what those did not:
does renumbering by a reorg redirect a signed spend, does malformed evidence crash a node, can
evidence about one coin knock off another, and does a random all-breaking adversary ever get paid.

Real algorithms are never broken here. "SIMULATED break (oracle)" = the harness hands over the
owner's ML-DSA secrets. Tripwire forgeries are real brute force against 16-bit toy parameters.
"""

import random
from dataclasses import replace

import pytest

from prototype import tripwire as tw
from prototype.chain import Node, PoolPolicy, Upgrade, check_supply
from prototype.codec import DEFAULT_SUITE, encode
from prototype.canary_keys import derive_canary
from prototype.consensus import (
    SERIAL, CollisionClaim, Equivocation, Invalid, OpeningCollision, Output, Params, SigAll, SlotCollision, Status,
    Tx, Witness, claim_commitment, serial_coins, sighash, wired_branches,
)
from prototype.experiments.common import try_tx
from prototype.net import wire
from prototype.net.cli import new_public_genesis
from prototype.net.genesis import load_genesis
from prototype.primitives import GENESIS_ALGORITHMS, TRIPWIRE_ALGORITHMS, sign
from prototype.tests.test_tripwire_vault import (
    STAGES, VALUE, chain, finalize, inverse, mine_until, oracle, setup, steal, watch,
)
from prototype.wallet import (
    Lock, Wallet, Watcher, Watchtower, announce, exit_point, immediate, knock_off, migrate, sign_input, veto,
)

SUITE = DEFAULT_SUITE


def spend_to(node, point, vault, outputs, owner):
    """Honest announce and finalize of a wired coin; returns the finalize transaction."""
    tx, pending = announce(node, point, vault.stages[0], outputs, owner.secret)
    return tx, pending


def test_a_reorg_that_renumbers_serial_coins_cannot_redirect_a_signed_spend():
    # Bob is paid twice to the same lock out of two vaults: 100 and 900. Both coins sit on serial
    # outpoints, which are handed out in block order. Bob signs a spend of the small coin, then a
    # competing chain includes the two payments in the other order: the serial Bob signed for now
    # holds the large coin. His signature must not carry over to it (it would burn 800 as fee).
    owner = Wallet()
    vaults = [owner.tripwire_vault(SUITE, STAGES[:1]) for _ in range(2)]
    allocations = tuple(v.output(VALUE) for v in vaults)
    node, fork = chain(*allocations), chain(*allocations)
    assert node.genesis_id == fork.genesis_id
    bob_wallet, carol = Wallet(), Wallet().single(SUITE)
    bob = bob_wallet.single(SUITE)
    paid = ((bob.output(100),), (bob.output(900),))
    announces = [announce(node, point, vault.stages[0], outputs, owner.secret)
                 for point, vault, outputs in zip(node.genesis_outpoints, vaults, paid)]
    fork.add_block(node.mine(tuple(tx for tx, _ in announces)))
    pendings = [exit_point(node, tx) for tx, _ in announces]
    mature = max(pending.branches[0].mature_height for _, pending in announces)
    while node.height < mature - 1:
        fork.add_block(node.mine(()))
    finals = [finalize(node, point, outputs) for point, outputs in zip(pendings, paid)]
    node.mine(tuple(finals))
    small = exit_point(node, finals[0])
    large = exit_point(node, finals[1])
    assert small.txid == large.txid == SERIAL and small != large
    assert node.state.utxos[small].output == bob.output(100)
    spend = immediate(node, small, bob, (carol.output(99),), bob_wallet.secret)
    assert try_tx(node, spend) == "accepted"
    # The competing chain: same two payments, other order, one block longer.
    fork.mine(tuple(finals[::-1]))
    node.add_block(fork.blocks[-1])
    node.add_block(fork.mine(()))
    assert node.tip == fork.tip
    assert node.state.utxos[small].output == bob.output(900)  # renumbered
    assert try_tx(node, spend) == "invalid signature"
    # Bob signs again for the coin he means, wherever it now is.
    again = immediate(node, large, bob, (carol.output(99),), bob_wallet.secret)
    assert node.state.utxos[large].output == bob.output(100) and try_tx(node, again) == "accepted"
    check_supply(node)


def test_public_testnet_genesis_registers_tripwires_and_a_vault_spends_there(tmp_path):
    path = tmp_path / "genesis.json"
    report = new_public_genesis(path, 12, "review-testnet", None)  # 12 bits: the minimum
    assert report["canaries"] == len(GENESIS_ALGORITHMS) + len(TRIPWIRE_ALGORITHMS) == 11
    node = load_genesis(path)
    assert node.params.tripwire_genesis and not node.params.allow_toy
    for alg_id in TRIPWIRE_ALGORITHMS:
        assert node.state.registry[alg_id].status == Status.ACTIVE
    assert not any(alg_id.startswith("tripwire-toy") for alg_id in node.state.registry)
    # A real-parameter vault (SHA-256 then SHA3), funded from a mined coinbase, spent honestly.
    owner, miner = Wallet(), Wallet()
    vault = owner.tripwire_vault(SUITE, TRIPWIRE_ALGORITHMS[:2])
    lock = miner.single(SUITE)
    block = node.mine((), miner_lock=lock.root)
    reward = exit_point(node, block.transactions[0])
    value = node.state.utxos[reward].output.value
    node.mine((immediate(node, reward, lock, (vault.output(value - 1),), miner.secret),))
    point = exit_point(node, node.blocks[-1].transactions[1])
    assert node.state.utxos[point].output == vault.output(value - 1)
    recipient = Wallet().single(SUITE)
    outputs = (recipient.output(value - 3),)
    tx, pending = announce(node, point, vault.stages[0], outputs, owner.secret)
    block = node.mine((tx,))
    # A watcher holding every position has nothing to say about the owner's own announce.
    assert Watcher(vault.stages, watch(owner, vault, range(256))).vetoes(node, block) == ()
    mine_until(node, pending.branches[0].mature_height - 1)
    node.mine((finalize(node, exit_point(node, tx), outputs),))
    assert any(coin.output == outputs[0] for coin in node.state.utxos.values())
    check_supply(node)


def test_wired_output_encodings_are_distinct_and_survive_the_wire():
    root, other = b"r" * 64, b"s" * 64
    outputs = (Output(5, root), Output(5, root, ()), Output(5, root, (), 2), Output(5, root, (), 3),
               Output(5, root, (other,), 2), Output(5, root, (other, other), 2), Output(5, other, (root,), 2))
    assert len({encode(output) for output in outputs}) == len(outputs)
    assert all(wire.loads(wire.dumps(output)) == output for output in outputs)


def vetoed(stages=STAGES[:2], coins=1):
    """Vault coins with one forged announce each mined, and the pending points."""
    owner, vaults, node = setup(stages=stages, coins=coins)
    thief = Wallet().single(SUITE)
    thefts = [steal(node, point, vault.stages[0], (thief.output(VALUE - 2),), oracle(owner))
              for point, vault in zip(node.genesis_outpoints, vaults)]
    block = node.mine(tuple(thefts))
    return owner, vaults, node, block, [exit_point(node, tx) for tx in thefts], thief


def test_malformed_or_borrowed_evidence_is_rejected_cleanly():
    owner, (first, second), node, block, (one, two), thief = vetoed(coins=2)
    (good,) = Watcher(first.stages, watch(owner, first, (7,))).vetoes(node, block)
    collision = good.inputs[0].witness[0]
    assert isinstance(collision, SlotCollision) and try_tx(node, good) == "accepted"

    def with_witness(tx, *witness):
        return replace(tx, inputs=(replace(tx.inputs[0], witness=tuple(witness)),))

    # Evidence about the first vault's key says nothing about the second vault's pending coin.
    borrowed = with_witness(veto(node, two, collision), collision)
    assert try_tx(node, borrowed) == "invalid veto evidence"
    width = len(collision.first)
    junk = [
        replace(collision, second=collision.first),               # not a collision
        replace(collision, slot=collision.slot ^ 1),              # the other slot of that position
        replace(collision, slot=-1), replace(collision, slot=10 ** 9), replace(collision, slot=True),
        replace(collision, slot="3"), replace(collision, key_index=1), replace(collision, key_index=-1),
        replace(collision, key_index=None), replace(collision, first=collision.first[:-1]),
        replace(collision, first=bytearray(collision.first)), replace(collision, second=None),
        replace(collision, second=bytes(width)),
        Equivocation(0, None), Equivocation(0, good), Equivocation(5, good), Equivocation(0, 7),
        Equivocation(0, Tx((), ())), Equivocation(0, replace(good, outputs=())),
        OpeningCollision(None, (), 0, "lock/leaf", ()), OpeningCollision(good.inputs[0].branch, None, 0, "x", None),
        OpeningCollision(good.inputs[0].branch, good.inputs[0].path, -1, "lock/node", (b"", b"")),
        OpeningCollision(good.inputs[0].branch, ((True, 5),), 0, "lock/leaf", (object(),)),
        None, 7, b"", "evidence", (), (collision,), object(),
    ]
    for item in junk:
        try:
            node.preflight(with_witness(good, item))
        except Invalid as error:
            assert str(error) in ("invalid veto evidence", "invalid witness"), (item, error)
        else:
            raise AssertionError(f"accepted {item!r}")
    assert try_tx(node, with_witness(good, collision, collision)) == "invalid veto evidence"
    # No evidence at all while nothing is broken.
    assert try_tx(node, with_witness(good)) == "invalid veto evidence"
    assert try_tx(node, replace(good, outputs=(replace(good.outputs[0], lock_root=thief.root),))) \
        == "wrong destination"


def test_mutated_wire_bytes_of_a_veto_never_crash_validation():
    owner, (vault,), node, block, (pending,), thief = vetoed()
    (good,) = Watcher(vault.stages, watch(owner, vault, (0, 1, 2))).vetoes(node, block)
    raw = bytearray(wire.dumps(good))
    rng = random.Random(20261205)
    decoded = accepted = 0
    for _ in range(400):
        mutated = bytearray(raw)
        for _ in range(rng.choice((1, 1, 2, 4))):
            mutated[rng.randrange(len(mutated))] = rng.choice(b'0123456789abcdef"[]{},:-')
        try:
            tx = wire.loads(bytes(mutated))
        except ValueError:
            continue
        decoded += 1
        try:
            node.preflight(tx)
            accepted += 1
        except Invalid:
            pass
        # The only way to be accepted is to still send the coin to the owner's next stage.
        else_ok = tx.outputs[0] == knock_off(vault.output(VALUE), tx.outputs[0].value)
        assert try_tx(node, tx) != "accepted" or else_ok
    assert decoded > 20  # the mutations did reach validation


def test_a_random_all_breaking_adversary_never_gets_paid():
    """T7 as a property test on toy parameters. The adversary signs with every ML-DSA key of the
    owner (SIMULATED break, oracle), forges every toy tripwire by brute force, and may announce,
    cancel, migrate, finalize or veto whatever it likes in any order, on two vaults that share
    their algorithms. One watcher with two positions per stage reads every block and answers one
    or two blocks later (the window is three). Whatever happens, the thief's lock receives nothing
    and each coin is on its owner's chain of stages, pending under it, or frozen."""
    stats = dict(announce=0, veto=0, migrate=0, cancel=0, frozen=0)
    rounds = 60
    for seed in range(6):
        rng = random.Random(seed)
        owner, vaults, node = setup(coins=2)
        stage_of = {lock.root: (vault, index) for vault in vaults for index, lock in enumerate(vault.stages)}
        keys = {}
        for vault in vaults:
            keys.update(watch(owner, vault, (rng.randrange(256), rng.randrange(256))))
        watcher = Watcher([lock for vault in vaults for lock in vault.stages], keys)
        thief = Wallet().single(SUITE)
        secrets = oracle(owner)
        queue = []  # (height the veto is sent for, veto)

        def ours():
            return [(point, coin) for point, coin in node.state.utxos.items()
                    if coin.output.lock_root in stage_of
                    or (coin.announce is not None and len(coin.announce) == 3)]

        for _ in range(rounds):
            live = ours()
            assert len(live) == 2
            point, coin = rng.choice(live)
            value = coin.output.value
            attempts = []  # (kind, tx); a version that pays the thief always goes first
            if coin.frozen:
                vault, stage = stage_of[coin.output.lock_root]
                attempts.append(("spend", Tx((vault.stages[stage].input(point),), (thief.output(value - 1),))))
                attempts.append(("migrate", migrate(node, point, vault.stages[stage], branch_index=1)))
            elif coin.announce is None:
                vault, stage = stage_of[coin.output.lock_root]
                lock = vault.stages[stage]
                move = rng.choice(("announce", "announce", "migrate", "migrate", "wait"))
                if move == "announce":
                    attempts.append((move, steal(node, point, lock, (thief.output(value - 2),), secrets)))
                elif move == "migrate":
                    home = migrate(node, point, lock, branch_index=1)
                    attempts.append(("spend", replace(home, outputs=(thief.output(value - 1),))))
                    attempts.append((move, home))
            else:
                pending = Lock(coin.lock_suite, coin.announce)
                move = rng.choice(("finalize", "cancel", "cancel", "veto"))
                if move == "finalize":
                    attempts.append(("spend", finalize(node, point, coin.announce[2].outputs)))
                elif move == "cancel":
                    to_thief = Tx((pending.input(point, 1),), (thief.output(value - 1),))
                    home = knock_off(coin.announce[2].origin, value - 1)
                    attempts.append(("spend", sign_input(node, to_thief, 0, secrets)))
                    attempts.append((move, sign_input(node, replace(to_thief, outputs=(home,)), 0, secrets)))
                elif move == "veto":
                    attempts.append(("spend", replace(veto(node, point), outputs=(thief.output(value - 1),))))
            due = tuple(tx for height, tx in queue if height <= node.height + 1 and try_tx(node, tx) == "accepted")
            queue = [(height, tx) for height, tx in queue if height > node.height + 1]
            taken = {tx.inputs[0].outpoint for tx in due}
            mined = [(kind, tx) for kind, tx in attempts
                     if tx.inputs[0].outpoint not in taken and try_tx(node, tx) == "accepted"][:1]
            for kind, _ in mined:
                assert kind != "spend", seed
                stats[kind] += 1
            stats["veto"] += len(due)
            block = node.mine(due + tuple(tx for _, tx in mined))
            queue += [(node.height + 1 + rng.choice((0, 1, 1)), tx) for tx in watcher.vetoes(node, block)]
            assert not any(c.output.lock_root == thief.root for c in node.state.utxos.values()), seed
        check_supply(node)
        final = ours()
        assert len(final) == 2 and sum(coin.output.value for _, coin in final) >= 2 * VALUE - rounds * 10
        stats["frozen"] += sum(coin.frozen for _, coin in final)
    # The run did exercise forged announces, vetoes, the other knock-offs and the frozen end state.
    assert stats["announce"] >= 12 and stats["veto"] >= 12, stats
    assert stats["migrate"] and stats["cancel"] and stats["frozen"], stats


def test_an_announce_cannot_promise_more_than_the_pending_coin_holds():
    # Found by the Lean/code comparison (formal/T7.md): such an announce was accepted and could then
    # never be finalized, leaving the coin pending until someone knocked it off.
    owner, (vault,), node = setup()
    point = node.genesis_outpoints[0]
    recipient = Wallet().single(SUITE)
    for outputs in ((recipient.output(VALUE),), (recipient.output(VALUE - 1), recipient.output(1))):
        greedy, _ = announce(node, point, vault.stages[0], outputs, owner.secret)
        assert try_tx(node, greedy) == "final outputs exceed the pending coin"
    exact, _ = announce(node, point, vault.stages[0], (recipient.output(VALUE - 1),), owner.secret)
    assert try_tx(node, exact) == "accepted"


def pending_vetoes(values):
    """One wired vault per value, all announced by their owner and all vetoable: the registry marks
    the first tripwire algorithm BROKEN, which authorises a witnessless veto. No algorithm is broken
    here; the status change is a governance action in the harness."""
    owner = Wallet()
    purse = owner.single(SUITE)
    vaults = [owner.tripwire_vault(SUITE, TRIPWIRE_ALGORITHMS[:2]) for _ in values]
    node = Node(Params(difficulty=0, tripwire_genesis=True),
                allocations=tuple(vault.output(value) for vault, value in zip(vaults, values)))
    announces = [announce(node, point, vault.stages[0], (purse.output(value - 1),), owner.secret, fee=0)[0]
                 for point, vault, value in zip(node.genesis_outpoints, vaults, values)]
    node.mine(tuple(announces))
    node.apply_upgrade(Upgrade(node.state.version, raise_statuses=((TRIPWIRE_ALGORITHMS[0], Status.BROKEN),)))
    node.mine(())
    return node, [veto(node, exit_point(node, tx), fee=0) for tx in announces]


def test_a_flood_of_vetoes_on_dust_cannot_keep_out_the_veto_on_a_real_coin():
    node, vetoes = pending_vetoes((10, 11, 12, 13, 500))
    dust, victim = vetoes[:4], vetoes[4]
    node.exit_reserve_bytes = sum(len(encode(tx)) for tx in dust)
    for tx in dust:
        node.submit(tx)
    assert node.exit_bytes == node.exit_limit  # the reserved room is full of same-class exits
    node.submit(victim)
    kept = [tx for tx in dust if tx in node.pooled_exits]
    assert victim in node.pooled_exits and node.exit_bytes <= node.exit_limit
    assert kept == dust[len(dust) - len(kept):] and len(kept) < len(dust)  # the smallest coins went first
    assert node.block_template().transactions[1] == victim


def test_known_limit_vetoes_on_larger_coins_delay_a_smaller_one_until_a_block_clears_them():
    node, vetoes = pending_vetoes((500, 900, 901, 902, 903))
    victim, larger = vetoes[0], vetoes[1:]
    node.exit_reserve_bytes = sum(len(encode(tx)) for tx in larger)
    for tx in larger:
        node.submit(tx)
    # This is the residual the ranking does not close: whoever holds valid vetoes on larger coins
    # goes first. It costs them one confirmed announce per coin, and one block empties the queue.
    with pytest.raises(PoolPolicy, match="exit mempool byte limit exceeded"):
        node.submit(victim)
    node.mine()
    assert not node.pooled_exits
    node.submit(victim)
    assert node.pooled_exits == (victim,)



def resign_one_bit(node, point, vault, honest, owner, loot, *, stage=0, target=None):
    """The owner's announce `honest` is public but not in the ledger. The thief searches for its own
    announce whose message bits differ from the owner's in exactly one position (real brute force
    over how the loot is split, 16 message bits), keeps the owner's revealed values everywhere else
    and inverts the toy hash at that one position. SIMULATED break (oracle) for the ML-DSA key."""
    key = vault.keys(stage)[1]
    state = node.state

    def message(tx):
        return sighash(state.suite, node.params.chain_id, state.version, tx, 0, key.alg_id,
                       serial_coins(state.utxos, (point,)))

    if target is None:  # else: the bits the owner signed on another history
        target = tw.bits(key.alg_id, message(honest))
    # Vary how the loot is split first and the maturity height only a little, so the forged
    # announce matures within a few dozen blocks.
    differ = ()
    for small in range(1, sum(output.value for output in loot)):
        split = (replace(loot[0], value=loot[0].value - small), replace(loot[0], value=small))
        template, _ = announce(node, point, vault.stages[stage], split, lambda key: None)
        entry = template.inputs[0]
        fixed = wired_branches(state, point, state.utxos[point], entry.branch, entry.path,
                               template.announce, split)[1:]
        for later in range(32):
            final = replace(template.announce, mature_height=template.announce.mature_height + later)
            pending = Lock(SUITE, (final, *fixed)).output(template.outputs[0].value)
            forged = replace(template, announce=final, outputs=(pending,))
            bits = tw.bits(key.alg_id, message(forged))
            differ = [i for i, (a, b) in enumerate(zip(bits, target)) if a != b]
            if len(differ) == 1:
                break
        if len(differ) == 1:
            break
    flipped, = differ
    owners = next(item for item in honest.inputs[0].witness if item.key_index == entry.branch.keys.index(key))
    width = tw.ALGORITHMS[key.alg_id].secret_bytes
    fake = inverse(key.alg_id)[tw.public_slot(key.alg_id, key.public, 2 * flipped + bits[flipped])]
    signature = owners.signature[:flipped * width] + fake + owners.signature[(flipped + 1) * width:]
    assert tw.verify(key.alg_id, key.public, message(forged), signature)
    forged = sign_input(node, forged, 0, oracle(owner))
    witness = (*forged.inputs[0].witness, Witness(owners.key_index, signature))
    return replace(forged, inputs=(replace(forged.inputs[0], witness=witness),)), flipped


def test_after_the_owners_signature_is_public_a_one_bit_resigning_needs_the_owners_announce_to_veto():
    owner, (vault,), node = setup(stages=("tripwire-toy16m", "tripwire-toy16b"))
    point = node.genesis_outpoints[0]
    recipient, thief = Wallet().single(SUITE), Wallet().single(SUITE)
    honest, _ = announce(node, point, vault.stages[0], (recipient.output(VALUE - 2),), owner.secret)
    loot = (thief.output(VALUE - 2),)
    forged, flipped = resign_one_bit(node, point, vault, honest, owner, loot)
    block = node.mine((forged,))  # the thief's version is confirmed instead of the owner's
    pending = exit_point(node, forged)
    take = finalize(node, pending, forged.final_outputs)
    others = [position for position in range(16) if position != flipped]

    # Known limit, pinned: positions alone do not help unless they include the one that was flipped.
    # The thief cannot see which positions are watched, so it escapes k watched positions with
    # probability 1 - k/16 here, 1 - k/256 with real parameters.
    assert Watcher(vault.stages, watch(owner, vault, others)).vetoes(node, block) == ()
    by_position, = Watcher(vault.stages, watch(owner, vault, [flipped])).vetoes(node, block)
    assert isinstance(by_position.inputs[0].witness[0], SlotCollision)

    # Rule 8: whoever saw the owner's announce needs no secret at all. The one-time key signed two
    # different announces of this coin, and the owner's is the proof.
    objection, = Watcher(vault.stages, seen=(honest,)).vetoes(node, block)
    assert objection.inputs[0].witness == (Equivocation(0, honest),)
    # The signature is what counts: the same announce stripped of it, or with the thief's own
    # signature moved onto it, proves nothing.
    bare = replace(honest, inputs=(replace(honest.inputs[0], witness=honest.inputs[0].witness[:1]),))
    moved = replace(honest, inputs=(replace(honest.inputs[0], witness=forged.inputs[0].witness),))
    for alt in (bare, moved, forged):
        assert try_tx(node, veto(node, pending, Equivocation(0, alt))) == "invalid veto evidence"
    node.mine((objection,))
    landed = node.state.utxos[exit_point(node, objection)]
    assert landed.output.lock_root == vault.fallback[0] and not landed.frozen
    mine_until(node, forged.announce.mature_height)
    assert try_tx(node, take) == "missing input"
    assert not any(coin.output.lock_root == thief.root for coin in node.state.utxos.values())
    check_supply(node)


def test_a_second_signed_announce_cannot_be_made_up_against_an_honest_spend():
    owner, (vault,), node = setup()
    point = node.genesis_outpoints[0]
    recipient, stranger = Wallet().single(SUITE), Wallet().single(SUITE)
    honest, _ = announce(node, point, vault.stages[0], (recipient.output(VALUE - 2),), owner.secret)
    node.mine((honest,))
    pending = exit_point(node, honest)
    entry = honest.inputs[0]
    # What a bounded party has: the owner's announce and signature, and its own keys. None of these
    # is a second announce that the owner's one-time key signed.
    elsewhere = replace(honest, final_outputs=(stranger.output(VALUE - 2),))
    junk = Witness(entry.witness[1].key_index, bytes(len(entry.witness[1].signature)))
    candidates = [
        honest,
        elsewhere,
        replace(elsewhere, inputs=(replace(entry, witness=(junk,)),)),
        replace(elsewhere, inputs=(replace(entry, witness=(junk, 7, b"x", None)),)),
        replace(elsewhere, inputs=(replace(entry, witness=7),)),
        replace(elsewhere, inputs=(replace(entry, witness=(Witness(0, "text"), Witness(0, None))),)),
    ]
    for alt in candidates:
        assert try_tx(node, veto(node, pending, Equivocation(0, alt))) == "invalid veto evidence"
    mine_until(node, honest.announce.mature_height)
    node.mine((finalize(node, pending, honest.final_outputs),))
    assert any(coin.output.lock_root == recipient.root for coin in node.state.utxos.values())


def test_a_watcher_holding_most_positions_cannot_piece_together_a_second_signature():
    """Found by the evidence argument (formal/E.md): a watcher knows BOTH values at its positions.
    After the owner signs, it can search for another announce whose message bits differ from the
    owner's only at positions it holds, and assemble a valid tripwire signature for it without
    forging anything. With 15 of 16 toy positions that search is two tries on average; with k of 256
    real positions it is a (256 - k)-bit partial second preimage. The tripwire signature alone must
    therefore not count as "the key signed another announce": the other announce has to carry every
    signature of the lock, and the watcher has no ML-DSA key. Nothing is broken in this test."""
    owner, (vault,), node = setup(stages=("tripwire-toy16m", "tripwire-toy16b"))
    point = node.genesis_outpoints[0]
    recipient, elsewhere = Wallet().single(SUITE), Wallet().single(SUITE)
    honest, _ = announce(node, point, vault.stages[0], (recipient.output(VALUE - 2),), owner.secret)
    key = vault.keys(0)[1]
    held = range(1, 16)  # every position but one
    shares = {position: (zero, one) for position, zero, one in watch(owner, vault, held)[key].positions}
    state = node.state

    def message(tx):
        return sighash(state.suite, node.params.chain_id, state.version, tx, 0, key.alg_id)

    target = tw.bits(key.alg_id, message(honest))
    entry = honest.inputs[0]
    owners = next(item for item in entry.witness if item.key_index == entry.branch.keys.index(key))
    width = tw.ALGORITHMS[key.alg_id].secret_bytes
    for small in range(1, VALUE - 2):
        split = (elsewhere.output(VALUE - 2 - small), elsewhere.output(small))
        made, _ = announce(node, point, vault.stages[0], split, lambda key: None)
        bits = tw.bits(key.alg_id, message(made))
        if bits != target and all(bits[position] == target[position] for position in range(16) if position not in shares):
            break
    signature = b"".join(shares[position][bits[position]] if position in shares
                         else tw.revealed(key.alg_id, owners.signature, position) for position in range(16))
    assert tw.verify(key.alg_id, key.public, message(made), signature)  # valid, and nothing was forged
    pieced = replace(made, inputs=(replace(made.inputs[0], witness=(Witness(owners.key_index, signature),)),))
    borrowed = replace(made, inputs=(replace(made.inputs[0], witness=(entry.witness[0], Witness(owners.key_index, signature)),)))

    node.mine((honest,))
    pending = exit_point(node, honest)
    for alt in (pieced, borrowed):
        assert try_tx(node, veto(node, pending, Equivocation(0, alt))) == "invalid veto evidence"
    mine_until(node, honest.announce.mature_height)
    node.mine((finalize(node, pending, honest.final_outputs),))
    assert any(coin.output.lock_root == recipient.root for coin in node.state.utxos.values())


def test_the_owners_announce_is_still_evidence_after_a_reorg_renumbers_the_coin():
    """formal/E.md §4.4: a signature the owner published on one history stays public when a
    reorganization puts the same coin at another serial number. The thief re-signs with one flipped
    position on the surviving history; the owner's record names the old number. The record must
    still count: the signature commits to the coin by value, and a serial number is not a commitment."""
    stages = ("tripwire-toy16", "tripwire-toy16m")
    owner = Wallet()
    vault, other = (owner.tripwire_vault(SUITE, stages) for _ in range(2))
    old, new = (chain(vault.output(VALUE), other.output(VALUE)) for _ in range(2))

    def to_second_stage(node, order):
        """Each vault announces and its owner cancels: the coins land on stage 1 at serial numbers
        that depend on the order of the blocks."""
        for which in order:
            safe = (vault, other)[which]
            tx, _ = announce(node, node.genesis_outpoints[which], safe.stages[0],
                             (owner.single(SUITE).output(VALUE - 2),), owner.secret)
            node.mine((tx,))
        for which in order:
            key = (vault, other)[which].keys(0)[2]
            cancel, = (tx for tx in Watchtower(key, owner.secret(key)).cancellations(node)
                       if node.state.utxos[tx.inputs[0].outpoint].announce[2].origin.lock_root
                       == (vault, other)[which].stages[0].root)
            node.mine((cancel,))
        point, = (point for point, coin in node.state.utxos.items() if coin.output == vault.output(coin.output.value, 1))
        return point

    before, after = to_second_stage(old, (0, 1)), to_second_stage(new, (1, 0))
    assert before.txid == after.txid == SERIAL and before != after
    assert old.state.utxos[before] == new.state.utxos[after]  # the same coin by value
    value = new.state.utxos[after].output.value
    recipient, thief = Wallet().single(SUITE), Wallet().single(SUITE)
    honest, _ = announce(old, before, vault.stages[1], (recipient.output(value - 2),), owner.secret)
    key = vault.keys(1)[1]
    signed = tw.bits(key.alg_id, sighash(old.state.suite, old.params.chain_id, old.state.version, honest, 0,
                                         key.alg_id, serial_coins(old.state.utxos, (before,))))
    forged, flipped = resign_one_bit(new, after, vault, honest, owner, (thief.output(value - 2),),
                                     stage=1, target=signed)
    block = new.mine((forged,))
    pending = exit_point(new, forged)
    take = finalize(new, pending, forged.final_outputs)
    others = [position for position in range(16) if position != flipped]
    assert Watcher(vault.stages, watch(owner, vault, others)).vetoes(new, block) == ()
    objection, = Watcher(vault.stages, seen=(honest,)).vetoes(new, block)
    assert objection.inputs[0].witness == (Equivocation(0, honest),)
    new.mine((objection,))
    assert new.state.utxos[exit_point(new, objection)].frozen  # stage 1 was the last one
    mine_until(new, forged.announce.mature_height)
    assert try_tx(new, take) == "missing input"
    assert not any(coin.output.lock_root == thief.root for coin in new.state.utxos.values())


# Round 7 (docs/08): roads to a coin nobody can spend that needed no attack on the coin itself, and
# the rules that close them: 9 (a wired cancel needs a live key), 10 (per-stage cool-down written
# on the coin), 11 (a collision can be reported on its own), plus a vault whose stages do not all
# lean on one family. Each was first pinned as the behaviour before the rule (commit e0caa07).

def mark_family_broken(node, broken, suspect=()):
    """What finish_block does after a real claim: the algorithm BROKEN, its family SUSPECT."""
    node.apply_upgrade(Upgrade(1, raise_statuses=(
        (broken, Status.BROKEN), *((alg, Status.SUSPECT) for alg in suspect))))


def test_known_limit_a_vault_whose_stages_share_one_signature_family_is_stranded_by_one_mark():
    """Wallet.tripwire_vault with its defaults (every stage ml-dsa-44, two live families). This is
    why Wallet.standard_vault exists; the default form is kept for the older tests."""
    recipient = Wallet().single(SUITE)
    # (a) ML-DSA-44 itself recorded as broken: anyone walks the coin to the last stage, where no
    # transaction can move it. It is not flagged frozen and no tripwire hash was touched.
    owner, (vault,), node = setup()
    point = node.genesis_outpoints[0]
    mark_family_broken(node, "ml-dsa-44")
    for stage, lock in enumerate(vault.stages):
        spend, _ = announce(node, point, lock, (recipient.output(5),), owner.secret)
        assert try_tx(node, spend) == "branch frozen"
        move = migrate(node, point, lock, branch_index=1)
        if stage == len(vault.stages) - 1:
            assert try_tx(node, move) == "no fallback stage"
            break
        node.mine((move,))
        point = exit_point(node, move)
    stranded = node.state.utxos[point]
    assert not stranded.frozen and stranded.output.fallback == ()
    assert all(node.state.registry[alg].status == Status.ACTIVE for alg in STAGES)
    # (b) Another lattice algorithm broken by a real claim: ML-DSA-44 is only SUSPECT. The stage
    # cannot announce, and its Migrate (trigger BROKEN) does not fire: stuck where it stands.
    owner, (vault,), node = setup()
    point = node.genesis_outpoints[0]
    mark_family_broken(node, "ml-dsa-65", suspect=("ml-dsa-44",))
    spend, _ = announce(node, point, vault.stages[0], (recipient.output(5),), owner.secret)
    assert try_tx(node, spend) == "branch frozen"
    assert try_tx(node, migrate(node, point, vault.stages[0], branch_index=1)) == "migration trigger inactive"
    check_supply(node)


def test_once_the_cancel_algorithm_is_marked_broken_nobody_cancels_for_free():
    owner, (vault,), node = setup()
    point = node.genesis_outpoints[0]
    recipient = Wallet().single(SUITE)
    outputs = (recipient.output(VALUE - 2),)
    spend, _ = announce(node, point, vault.stages[0], outputs, owner.secret)
    node.mine((spend,))
    pending = exit_point(node, spend)
    coin = node.state.utxos[pending]
    entry = Lock(coin.lock_suite, coin.announce).input(pending, 1)
    cancel = Tx((entry,), (knock_off(coin.announce[2].origin, coin.output.value - 1),))
    assert try_tx(node, cancel) == "missing live signature"
    node.apply_upgrade(Upgrade(1, raise_statuses=(("ml-dsa-65", Status.BROKEN),)))
    # Before rule 9 this unsigned cancel was accepted, three times over, until the coin froze.
    assert try_tx(node, cancel) == "cancel unavailable"
    # SIMULATED break (oracle): a signature made with the cancel secret does not help either; the
    # key is not live. The owner has lost the cancel too, which is the stated price of rule 9.
    key = coin.announce[1].cancel_keys[0]
    message = sighash(SUITE, node.params.chain_id, node.state.version, cancel, 0, key.alg_id,
                      serial_coins(node.state.utxos, (pending,)))
    forged = replace(cancel, inputs=(replace(entry, witness=(Witness(0, sign(key.alg_id, owner.secret(key), message)),)),))
    assert try_tx(node, forged) == "cancel unavailable"
    mine_until(node, spend.announce.mature_height)
    node.mine((finalize(node, pending, outputs),))
    assert any(c.output.lock_root == recipient.root for c in node.state.utxos.values())
    check_supply(node)


def test_a_thief_who_knocks_off_his_own_forgery_first_no_longer_hides_the_break():
    owner = Wallet()
    vault = owner.tripwire_vault(SUITE, STAGES)
    node = Node(Params(difficulty=0, allow_toy=True, subsidy=1000, canary_pool_bps=1000),
                allocations=(vault.output(VALUE),), canaries=(derive_canary(STAGES[0], "L"),))
    point = node.genesis_outpoints[0]
    thief, payee, runner = (Wallet().single(SUITE) for _ in range(3))
    # Two forged announces (SIMULATED break of ML-DSA, real brute force of the toy tripwire). The
    # thief confirms one and, seeing an objection coming, knocks it off himself with the other.
    theft = steal(node, point, vault.stages[0], (thief.output(VALUE - 2),), oracle(owner))
    spare = steal(node, point, vault.stages[0], (thief.output(VALUE - 3),), oracle(owner))
    block = node.mine((theft,))
    watcher = Watcher(vault.stages, watch(owner, vault, (3, 4)), payee=payee.root)
    (objection,) = watcher.vetoes(node, block)
    node.mine((veto(node, exit_point(node, theft), Equivocation(0, spare)),))
    assert try_tx(node, objection) == "missing input"
    assert node.state.registry[STAGES[0]].status == Status.ACTIVE  # where things stood before rule 11
    # Rule 11: the forged value is on the chain for good, and the watcher holds the real one.
    (claim,) = watcher.claims(block)
    assert claim.payee == payee.root and tw.is_collision(claim)
    pool = node.state.canary_pool[STAGES[0]]
    assert pool > 0
    node.mine((Tx((), (), commitments=(claim_commitment(SUITE, claim),)),))
    # A front-runner copies the two values out of the mempool with itself as payee. With no
    # commitment of its own it marks the algorithm and is paid nothing.
    copy = Tx((), (), claims=(replace(claim, payee=runner.root),))
    node.mine((copy,))
    assert node.state.registry[STAGES[0]].status == Status.BROKEN
    assert node.state.canary_pool.get(STAGES[0], 0) >= pool
    assert try_tx(node, copy) == "claim algorithm already broken"
    # The watcher's reveal still collects once its commitment is old enough.
    reveal = Tx((), (), claims=(claim,))
    mine_until(node, node.height + node.params.claim_wait)
    node.mine((reveal,))
    (paid,) = [c for c in node.state.utxos.values() if c.output.lock_root == payee.root]
    assert paid.output.value >= pool - node.params.cancel_max_fee and STAGES[0] not in node.state.canary_pool
    assert not any(c.output.lock_root in (thief.root, runner.root) for c in node.state.utxos.values())
    assert try_tx(node, reveal) == "claim algorithm already broken"
    check_supply(node)


def paced(owner, stages, pace, **options):
    vault = owner.tripwire_vault(SUITE, stages, pace=pace, **options)
    return vault, chain(vault.output(VALUE))


def test_an_attacker_who_breaks_one_hash_family_costs_a_stage_and_a_wait_not_the_coin():
    """The liveness claim T9 on toy parameters. The attacker inverts one toy hash by real brute
    force and cannot sign ML-DSA (no oracle anywhere in this test)."""
    owner = Wallet()
    vault, node = paced(owner, STAGES, ((3, 6), (3, 6)), migrate_trigger=Status.SUSPECT)
    point = node.genesis_outpoints[0]
    recipient = Wallet().single(SUITE)
    spend, _ = announce(node, point, vault.stages[0], (recipient.output(VALUE - 2),), owner.secret)
    node.mine((spend,))
    pending = exit_point(node, spend)
    # A second preimage of one value the owner revealed: evidence nobody can tell from a watcher's.
    key = vault.keys(0)[1]
    message = sighash(SUITE, node.params.chain_id, node.state.version, spend, 0, key.alg_id)
    signature = next(w.signature for w in spend.inputs[0].witness if w.key_index == 1)
    position = 5
    shown = tw.revealed(key.alg_id, signature, position)
    other = inverse(key.alg_id)[tw.slot_hash(key.alg_id, shown)]
    assert other != shown
    slot = 2 * position + tw.bits(key.alg_id, message)[position]
    knock = veto(node, pending, SlotCollision(0, slot, shown, other))
    node.mine((knock,))
    point = exit_point(node, knock)
    landed = node.state.utxos[point]
    assert landed.output == vault.output(VALUE - 2, 1) and landed.not_before == node.height + 6
    assert node.state.registry[STAGES[0]].status == Status.BROKEN  # the price: it is public now
    # Rule 10: nobody announces on the next stage before the cool-down ends, the owner included.
    value = landed.output.value
    early, _ = announce(node, point, vault.stages[1], (recipient.output(value - 2),), owner.secret,
                        mature_height=node.height + 1 + 3)
    assert try_tx(node, early) == "coin cooling"
    mine_until(node, landed.not_before - 1)
    again, _ = announce(node, point, vault.stages[1], (recipient.output(value - 2),), owner.secret)
    node.mine((again,))
    pending = exit_point(node, again)
    # The next stage's hash is another family. The attacker has nothing to show against it.
    assert try_tx(node, veto(node, pending)) == "invalid veto evidence"
    assert try_tx(node, veto(node, pending, SlotCollision(0, slot, shown, other))) == "invalid veto evidence"
    mine_until(node, again.announce.mature_height)
    node.mine((finalize(node, pending, again.final_outputs),))
    assert sum(c.output.value for c in node.state.utxos.values()
               if c.output.lock_root == recipient.root) == value - 2
    check_supply(node)


def test_an_all_breaking_adversary_cannot_outrun_the_cool_down_and_is_never_paid():
    owner = Wallet()
    rest = 7
    vault, node = paced(owner, STAGES, ((3, rest), (4, rest)))
    point = node.genesis_outpoints[0]
    thief = Wallet().single(SUITE)
    watcher = Watcher(vault.stages, watch(owner, vault, (1, 2)))
    start = node.height
    for stage in range(len(STAGES)):
        coin = node.state.utxos[point]
        loot = (thief.output(coin.output.value - 2),)
        if coin.not_before > node.height + 1:
            # SIMULATED break of ML-DSA plus real brute force of the toy tripwire: a forgery that
            # would pass every signature check is refused while the stage is cooling.
            hasty = steal(node, point, vault.stages[stage], loot, oracle(owner))
            assert try_tx(node, hasty) == "coin cooling"
            mine_until(node, coin.not_before - 1)
        theft = steal(node, point, vault.stages[stage], loot, oracle(owner))
        # A forged opening does not get to pick the window either: it is the one on the coin.
        assert theft.announce.mature_height - (node.height + 1) == coin.output.delay
        block = node.mine((theft,))
        (objection,) = watcher.vetoes(node, block)
        node.mine((objection,))
        point = exit_point(node, objection)
    assert node.state.utxos[point].frozen
    assert node.height - start >= 2 * rest
    assert not any(c.output.lock_root == thief.root for c in node.state.utxos.values())
    check_supply(node)


def test_a_last_stage_running_on_the_tripwire_alone_still_stops_a_forger():
    owner = Wallet()
    vault = owner.tripwire_vault(SUITE, STAGES[:2], min_live_families=(2, 1))
    node = chain(vault.output(VALUE))
    point = node.genesis_outpoints[0]
    thief = Wallet().single(SUITE)
    node.apply_upgrade(Upgrade(1, raise_statuses=(("ml-dsa-44", Status.BROKEN),)))
    move = migrate(node, point, vault.stages[0], branch_index=1)
    node.mine((move,))
    point = exit_point(node, move)
    # ML-DSA-44 is publicly broken, so the last stage counts the tripwire's family only. Since rule
    # 12 the broken key must still sign: a thief with real brute force of the toy hash alone is
    # refused at the door. The thief here also has the oracle (SIMULATED break of the broken key).
    weak = steal(node, point, vault.stages[1], (thief.output(VALUE - 3),), lambda key: None)
    assert tuple(w.key_index for w in weak.inputs[0].witness) == (1,)
    assert try_tx(node, weak) == "missing branch signature"
    theft = steal(node, point, vault.stages[1], (thief.output(VALUE - 3),), oracle(owner))
    assert tuple(w.key_index for w in theft.inputs[0].witness) == (0, 1)
    block = node.mine((theft,))
    (objection,) = Watcher(vault.stages, watch(owner, vault, (8, 9))).vetoes(node, block)
    assert isinstance(objection.inputs[0].witness[0], SlotCollision)
    node.mine((objection,))
    assert node.state.utxos[exit_point(node, objection)].frozen
    assert not any(c.output.lock_root == thief.root for c in node.state.utxos.values())
    check_supply(node)


def last_stage_on_the_tripwire_alone():
    """A two-stage toy vault walked to its last stage after ML-DSA-44 was marked BROKEN, the owner's
    announce (signed by the owner's wallet, every key), and an announce of a watcher holding 15 of
    16 positions whose tripwire signature is pieced together from those positions and the owner's
    revealed values. Nothing is forged: the watcher searches only for message bits that differ from
    the owner's where it holds both values (a few tries here, a (256 - k)-bit search with real
    parameters)."""
    owner = Wallet()
    vault = owner.tripwire_vault(SUITE, ("tripwire-toy16", "tripwire-toy16m"), min_live_families=(2, 1))
    node = chain(vault.output(VALUE))
    point = node.genesis_outpoints[0]
    recipient, thief = Wallet().single(SUITE), Wallet().single(SUITE)
    node.apply_upgrade(Upgrade(1, raise_statuses=(("ml-dsa-44", Status.BROKEN),)))
    move = migrate(node, point, vault.stages[0], branch_index=1)
    node.mine((move,))
    point = exit_point(node, move)
    honest, _ = announce(node, point, vault.stages[1], (recipient.output(VALUE - 3),), owner.secret)
    assert tuple(item.key_index for item in honest.inputs[0].witness) == (0, 1)
    key = vault.keys(1)[1]
    shares = {position: (zero, one) for position, zero, one in watch(owner, vault, range(1, 16))[key].positions}
    state = node.state

    def message(tx, alg_id=key.alg_id):
        return sighash(state.suite, node.params.chain_id, state.version, tx, 0, alg_id,
                       serial_coins(state.utxos, (point,)))

    target = tw.bits(key.alg_id, message(honest))
    owners = next(item for item in honest.inputs[0].witness if item.key_index == 1)
    for small in range(1, VALUE - 3):
        split = (thief.output(VALUE - 3 - small), thief.output(small))
        made, _ = announce(node, point, vault.stages[1], split, lambda key: None)
        bits = tw.bits(key.alg_id, message(made))
        if bits != target and bits[0] == target[0]:
            break
    signature = b"".join(shares[position][bits[position]] if position in shares
                         else tw.revealed(key.alg_id, owners.signature, position) for position in range(16))
    assert tw.verify(key.alg_id, key.public, message(made), signature)  # valid, and nothing was forged
    pieced = replace(made, inputs=(replace(made.inputs[0], witness=(Witness(1, signature),)),))
    return owner, vault, node, thief, honest, owners, pieced, message


def test_rule12_a_watcher_cannot_announce_with_a_pieced_together_tripwire_signature_alone():
    """Rule 12. The F1 thief cannot forge the broken key (it holds watch positions, nothing more):
    its announce carries the tripwire signature only, and the ledger now refuses it at the door."""
    _, _, node, _, _, _, pieced, _ = last_stage_on_the_tripwire_alone()
    assert try_tx(node, pieced) == "missing branch signature"


def test_a_watcher_holding_most_positions_cannot_steal_on_a_last_stage_running_on_the_tripwire_alone():
    """Found by the audit in formal/T9.md (F1). Since rule 12 the watcher's announce needs a valid
    signature of the broken key as well, so this is the stronger thief: it pieces together the
    tripwire signature as above AND signs with ML-DSA-44 through the oracle (SIMULATED break, the
    key is marked BROKEN). Its announce is accepted. What stops it is the owner's announce as
    evidence, which counts because every key of the branch signed it, the broken one included:
    before the wallet (and now the ledger) required that, this theft went through without even the
    oracle."""
    owner, vault, node, thief, honest, owners, pieced, message = last_stage_on_the_tripwire_alone()
    pq = vault.keys(1)[0]
    forged = Witness(0, sign(pq.alg_id, owner.secret(pq), message(pieced, pq.alg_id)))
    pieced = replace(pieced, inputs=(replace(pieced.inputs[0], witness=(forged, *pieced.inputs[0].witness)),))
    block = node.mine((pieced,))  # confirmed instead of the owner's
    pending = exit_point(node, pieced)
    take = finalize(node, pending, pieced.final_outputs)

    # The record the wallet used to make, tripwire signature only, proves nothing.
    bare = replace(honest, inputs=(replace(honest.inputs[0], witness=(owners,)),))
    assert try_tx(node, veto(node, pending, Equivocation(0, bare))) == "invalid veto evidence"
    assert Watcher(vault.stages, watch(owner, vault, range(1, 16))).vetoes(node, block) == ()
    objection, = Watcher(vault.stages, seen=(honest,)).vetoes(node, block)
    assert objection.inputs[0].witness == (Equivocation(0, honest),)
    node.mine((objection,))
    assert node.state.utxos[exit_point(node, objection)].frozen
    mine_until(node, pieced.announce.mature_height)
    assert try_tx(node, take) == "missing input"
    assert not any(coin.output.lock_root == thief.root for coin in node.state.utxos.values())
    check_supply(node)


def test_each_tripwire_takes_its_message_bits_from_its_own_hash_family():
    """Found by the audit in formal/T9.md (F2). A second transaction with the same message bits
    knocks an announce off with no signature at all. When every tripwire took its bits from SHA3,
    one hash family reached every stage of a vault built to survive the loss of any one family."""
    import hashlib

    prefix, message = b"detent tripwire message\x00", b"some announce"

    def expand(digest):
        return tuple((byte >> shift) & 1 for byte in digest for shift in range(7, -1, -1))

    own = {
        "tripwire-sha256": hashlib.sha256, "tripwire-toy16": hashlib.sha256,
        "tripwire-sha3": hashlib.sha3_256, "tripwire-toy16b": hashlib.sha3_256,
        "tripwire-blake2b": lambda data: hashlib.blake2b(data, digest_size=32),
        "tripwire-toy16c": lambda data: hashlib.blake2b(data, digest_size=32),
    }
    assert set(own) | {"tripwire-toy16m"} == set(tw.ALGORITHMS)
    for alg_id, hash_fn in own.items():
        assert tw.bits(alg_id, message) == expand(hash_fn(prefix + message).digest())
    assert tw.bits("tripwire-toy16m", message) == tw.bits("tripwire-toy16", message)[:16]
    assert len({tw.bits(alg_id, message) for alg_id in TRIPWIRE_ALGORITHMS}) == len(TRIPWIRE_ALGORITHMS) == 3


# Rule 12 (after the F1 audit): on a wired coin every key of the SigAll branch signs the announce,
# live or not, so the owner's accepted announce is always fully signed evidence, whatever wallet
# made it. Liveness and thresholds still count live keys only.

def owner_on_last_stage():
    owner = Wallet()
    vault = owner.tripwire_vault(SUITE, ("tripwire-toy16", "tripwire-toy16b"), min_live_families=(2, 1))
    node = chain(vault.output(VALUE))
    point = node.genesis_outpoints[0]
    node.apply_upgrade(Upgrade(1, raise_statuses=(("ml-dsa-44", Status.BROKEN),)))
    move = migrate(node, point, vault.stages[0], branch_index=1)
    node.mine((move,))
    return owner, vault, node, exit_point(node, move)


def live_only(tx, node):
    """What a wallet that signs live keys only would broadcast: the broken key's signature dropped."""
    entry = tx.inputs[0]
    broken = {i for i, key in enumerate(entry.branch.keys)
              if node.state.registry[key.alg_id].status == Status.BROKEN}
    kept = tuple(item for item in entry.witness if item.key_index not in broken)
    return replace(tx, inputs=(replace(entry, witness=kept),))


def test_rule12_a_wired_announce_signed_by_live_keys_only_is_rejected():
    owner, vault, node, point = owner_on_last_stage()
    recipient = Wallet().single(SUITE)
    full, _ = announce(node, point, vault.stages[1], (recipient.output(VALUE - 3),), owner.secret)
    assert tuple(item.key_index for item in full.inputs[0].witness) == (0, 1)
    assert try_tx(node, live_only(full, node)) == "missing branch signature"
    # A signature that does not verify is no better than none, and the broken key never counts:
    # the stage still runs on one family (the tripwire's).
    wrong = replace(full.inputs[0].witness[0], signature=full.inputs[0].witness[0].signature[::-1])
    bad = replace(full, inputs=(replace(full.inputs[0], witness=(wrong, full.inputs[0].witness[1])),))
    assert try_tx(node, bad) == "missing branch signature"
    assert try_tx(node, full) == "accepted"


def test_rule12_a_wallet_that_signs_live_keys_only_cannot_open_the_f1_hole():
    """The F1 hole needed an accepted owner announce that is not fully signed. A wallet that signs
    live keys only now gets its announce refused before anyone sees it on chain; adding the missing
    signature to the very same transaction is accepted, with the tripwire signature unchanged, so
    the owner never signs a second message with the one-time key."""
    owner, vault, node, point = owner_on_last_stage()
    recipient = Wallet().single(SUITE)
    full, _ = announce(node, point, vault.stages[1], (recipient.output(VALUE - 3),), owner.secret)
    partial = live_only(full, node)
    assert try_tx(node, partial) == "missing branch signature"
    tripwire_signature = next(item for item in partial.inputs[0].witness if item.key_index == 1)
    assert tripwire_signature in full.inputs[0].witness
    node.mine((full,))
    pending = exit_point(node, full)
    mine_until(node, full.announce.mature_height)
    node.mine((finalize(node, pending, full.final_outputs),))
    assert any(coin.output.lock_root == recipient.root for coin in node.state.utxos.values())
    check_supply(node)


def test_rule12_a_stage_whose_one_time_key_was_spent_elsewhere_cannot_announce_but_can_migrate():
    """The decision for spent one-time keys. A wired stage whose Lamport key was already used (the
    same key reused in another lock) would need a second Lamport signature for its announce to be
    fully signed evidence. Rule 12 does not ask the owner for that: the stage cannot announce
    ("one-time key reused"), as if the key were missing. Its migration still works once its trigger
    fires, and the next stage spends. Before rule 12 the stage announced on the tripwire alone, and
    that announce was not evidence against anything."""
    owner = Wallet()
    vault = owner.tripwire_vault(SUITE, (("lamport-blake2b", "tripwire-toy16"), "tripwire-toy16b"),
                                 cancel_algorithms=("slh-dsa-shake-128s", "ml-dsa-65"),
                                 min_live_families=(1, 2))
    lamport = vault.keys(0)[0]
    reused = Lock(SUITE, (SigAll((lamport,), 1, 0, (), bytes(len(vault.stages[0].root))),))
    node = chain(vault.output(VALUE), reused.output(10))
    point, other = node.genesis_outpoints
    recipient = Wallet().single(SUITE)
    node.mine((immediate(node, other, reused, (recipient.output(9),), owner.secret),))
    assert lamport in node.state.used_ots
    honest, _ = announce(node, point, vault.stages[0], (recipient.output(VALUE - 3),), owner.secret)
    assert try_tx(node, honest) == "one-time key reused"
    stripped = replace(honest, inputs=(replace(honest.inputs[0], witness=tuple(
        item for item in honest.inputs[0].witness if item.key_index != 0)),))
    assert try_tx(node, stripped) == "one-time key reused"
    assert try_tx(node, migrate(node, point, vault.stages[0], branch_index=1)) == "migration trigger inactive"
    node.apply_upgrade(Upgrade(1, raise_statuses=(("lamport-blake2b", Status.BROKEN),)))
    move = migrate(node, point, vault.stages[0], branch_index=1)
    node.mine((move,))
    point = exit_point(node, move)
    spend, _ = announce(node, point, vault.stages[1], (recipient.output(VALUE - 4),), owner.secret)
    node.mine((spend,))
    mine_until(node, spend.announce.mature_height)
    node.mine((finalize(node, exit_point(node, spend), spend.final_outputs),))
    assert sum(coin.output.value for coin in node.state.utxos.values()
               if coin.output.lock_root == recipient.root) == 9 + VALUE - 4
    check_supply(node)


def test_rule12_the_owners_public_signature_of_the_broken_key_cannot_be_replayed():
    """Coordinator's check of rule 12 from the thief's side. The owner's announce is public and
    carries a valid signature of the broken key. The watcher of F1 copies that signature onto its
    own pieced-together announce instead of forging one. It signs a different message, so the
    ledger refuses the announce; the owner's own announce is unaffected."""
    _, _, node, _, honest, _, pieced, _ = last_stage_on_the_tripwire_alone()
    copied = next(item for item in honest.inputs[0].witness if item.key_index == 0)
    replay = replace(pieced, inputs=(replace(pieced.inputs[0], witness=(copied, *pieced.inputs[0].witness)),))
    assert try_tx(node, replay) == "missing branch signature"
    assert try_tx(node, honest) == "accepted"


def test_known_limit_rule12_a_burnt_one_time_key_strands_a_last_stage():
    """The price of rule 12, pinned. A last stage holds a one-time signature key and a tripwire from
    another family and needs one live family. Someone who can sign with the Lamport key (SIMULATED
    break: the harness signs with the owner's secret) spends it on a lock of its own. Before rule 12
    the stage went on with the tripwire alone. Now its announce needs a second signature of a spent
    one-time key, which the owner must never give: the stage cannot announce, a last stage has nowhere to
    migrate to, and the coin is neither spendable nor marked frozen. Nothing is stolen."""
    owner = Wallet()
    vault = owner.tripwire_vault(SUITE, ("tripwire-toy16", ("lamport-blake2b", "tripwire-toy16b")),
                                 cancel_algorithms=("slh-dsa-shake-128s", "ml-dsa-65"),
                                 min_live_families=(2, 1))
    lamport = vault.keys(1)[0]
    burner = Lock(SUITE, (SigAll((lamport,), 1, 0, (), bytes(len(vault.stages[0].root))),))
    node = chain(vault.output(VALUE), burner.output(10))
    point, other = node.genesis_outpoints
    node.apply_upgrade(Upgrade(1, raise_statuses=(("ml-dsa-44", Status.BROKEN),)))
    move = migrate(node, point, vault.stages[0], branch_index=1)
    node.mine((move,))
    point = exit_point(node, move)
    recipient, elsewhere = Wallet().single(SUITE), Wallet().single(SUITE)
    honest, _ = announce(node, point, vault.stages[1], (recipient.output(VALUE - 3),), owner.secret)
    assert try_tx(node, honest) == "accepted"  # the stage works until the key is burnt
    node.mine((immediate(node, other, burner, (elsewhere.output(9),), owner.secret),))
    assert lamport in node.state.used_ots
    assert try_tx(node, honest) == "one-time key reused"
    assert try_tx(node, migrate(node, point, vault.stages[1], branch_index=1)) == "no fallback stage"
    assert not node.state.utxos[point].frozen
    assert not any(coin.output.lock_root == recipient.root for coin in node.state.utxos.values())
    check_supply(node)
