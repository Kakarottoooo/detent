"""Tripwire vault (docs/07 §2.4), tested from the attacker's side.

Real algorithms are never broken here. "SIMULATED break (oracle)": the harness hands the thief the
owner's ML-DSA secret, as in experiments I and J. Everything else the thief does is a real brute
force against deliberately tiny parameters: 16-bit toy tripwire hashes and the 16-bit toy suite.
"""

from dataclasses import replace
from fractions import Fraction
from functools import cache
from itertools import count

from prototype import tripwire as tw
from prototype.canary_keys import derive_canary
from prototype.chain import Node, PoolPolicy, Upgrade, check_supply
from prototype.codec import DEFAULT_SUITE, digest, encode
from prototype.consensus import (
    WIRED_MIN_DELAY, Equivocation, Migrate, OpeningCollision, Outpoint, Output, Params, SigAll,
    SlotCollision, Status, Tx, Witness, serial_coins, sighash, txid, wired_branches,
)
from prototype.experiments.common import try_tx
from prototype.wallet import (
    Lock, Wallet, Watcher, Watchtower, announce, exit_point, first_output, immediate, knock_off, migrate,
    sign_input, veto,
)

SUITE = DEFAULT_SUITE
STAGES = ("tripwire-toy16", "tripwire-toy16b", "tripwire-toy16c")
VALUE = 1000


def chain(*outputs, suite=SUITE):
    return Node(Params(difficulty=0, allow_toy=True), suite=suite, allocations=outputs)


@cache
def inverse(alg_id):
    """Exhaustive search over 4-byte inputs until every 16-bit output has a preimage."""
    table = {}
    for candidate in count():
        value = candidate.to_bytes(4, "big")
        table.setdefault(tw.slot_hash(alg_id, value), value)
        if len(table) == 1 << 16:
            return table


def forge(key, message):
    """A valid tripwire signature from public values only, by inverting the toy hash."""
    alg = tw.ALGORITHMS[key.alg_id]
    table = inverse(key.alg_id)
    return b"".join(table[tw.public_slot(key.alg_id, key.public, 2 * position + bit)]
                    for position, bit in enumerate(alg.bits_fn(message)))


def oracle(owner):
    """SIMULATED break (oracle) of ML-DSA: the harness hands over the owner's lattice secrets."""
    return lambda key: owner.secret(key) if key.alg_id.startswith("ml-dsa") else None


def steal(node, point, lock, outputs, pq_secret):
    """Announce with the pq key signed by the oracle and the tripwire key forged by brute force."""
    tx, _ = announce(node, point, lock, outputs, pq_secret)
    entry = tx.inputs[0]
    keys = entry.branch.keys
    witness = list(entry.witness)
    for index, key in enumerate(keys):
        if key.alg_id in tw.ALGORITHMS:
            message = sighash(node.state.suite, node.params.chain_id, node.state.version, tx, 0,
                              key.alg_id, serial_coins(node.state.utxos, (point,)))
            witness.append(Witness(index, forge(key, message)))
    witness.sort(key=lambda item: item.key_index)
    return replace(tx, inputs=(replace(entry, witness=tuple(witness)),))


def finalize(node, point, outputs):
    coin = node.state.utxos[point]
    return Tx((Lock(coin.lock_suite, coin.announce).input(point, 0),), tuple(outputs))


def watch(owner, vault, positions):
    return {key: tw.watch_key(key.alg_id, owner.secret(key), positions)
            for key in (vault.keys(stage)[1] for stage in range(len(vault.stages)))}


def mine_until(node, height):
    while node.height < height:
        node.mine(())


def setup(stages=STAGES, coins=1, suite=SUITE, **vault):
    owner = Wallet()
    vaults = [owner.tripwire_vault(suite, stages, **vault) for _ in range(coins)]
    node = chain(*(v.output(VALUE) for v in vaults), suite=suite)
    return owner, vaults, node


def test_honest_spend_finalizes_and_no_watcher_objects():
    owner, (vault,), node = setup()
    point = node.genesis_outpoints[0]
    assert node.state.utxos[point].output.fallback == vault.fallback and len(vault.fallback) == 2
    recipient = Wallet().single(SUITE)
    outputs = (recipient.output(600), recipient.output(399))
    tx, pending = announce(node, point, vault.stages[0], outputs, owner.secret)
    assert tx.final_outputs == outputs
    # txid covers final_outputs; so does the signed message of a wired announce.
    other = replace(tx, final_outputs=(recipient.output(999),))
    assert txid(SUITE, other) != txid(SUITE, tx)
    assert sighash(SUITE, "c", 1, other, 0, STAGES[0]) != sighash(SUITE, "c", 1, tx, 0, STAGES[0])
    block = node.mine((tx,))
    pending_point = exit_point(node, tx)
    everything = watch(owner, vault, range(256))
    assert Watcher(vault.stages, everything).vetoes(node, block) == ()  # did not even see it
    assert Watcher(vault.stages, everything, seen=(tx,)).vetoes(node, block) == ()
    assert try_tx(node, finalize(node, pending_point, outputs)) == "finalize immature"
    mine_until(node, pending.branches[0].mature_height - 1)
    assert try_tx(node, finalize(node, pending_point, outputs[:1])) == "finalize outputs mismatch"
    assert try_tx(node, finalize(node, pending_point, outputs[::-1])) == "finalize outputs mismatch"
    node.mine((finalize(node, pending_point, outputs),))
    assert sum(c.output.value for c in node.state.utxos.values()
               if c.output.lock_root == recipient.root) == 999
    check_supply(node)


def test_theft_without_watcher_succeeds_with_watcher_is_vetoed():
    thief = Wallet().single(SUITE)
    # Baseline: nobody watching, the forged announce finalizes. The tripwire alone does not help.
    owner, (vault,), node = setup()
    point = node.genesis_outpoints[0]
    loot = (thief.output(VALUE - 2),)
    theft = steal(node, point, vault.stages[0], loot, oracle(owner))
    node.mine((theft,))
    pending = exit_point(node, theft)
    mine_until(node, node.state.utxos[pending].announce[0].mature_height - 1)
    node.mine((finalize(node, pending, loot),))
    assert node.state.utxos[exit_point(node, node.blocks[-1].transactions[1])].output == loot[0]

    # Same theft, one watcher holding 2 positions of each stage's tripwire key, on a chain with a
    # canary pool for the toy tripwire algorithm (a derived canary: nobody holds its secret).
    owner = Wallet()
    vault = owner.tripwire_vault(SUITE, STAGES)
    node = Node(Params(difficulty=0, allow_toy=True, subsidy=1000, canary_pool_bps=1000),
                allocations=(vault.output(VALUE),), canaries=(derive_canary(STAGES[0], "L"),))
    point = node.genesis_outpoints[0]
    theft = steal(node, point, vault.stages[0], loot, oracle(owner))
    block = node.mine((theft,))
    thief_finalize = finalize(node, exit_point(node, theft), loot)
    payee = Wallet().single(SUITE)
    watcher = Watcher(vault.stages, watch(owner, vault, (10, 200)), payee=payee.root)
    (objection,) = watcher.vetoes(node, block)
    evidence = objection.inputs[0].witness[0]
    assert isinstance(evidence, SlotCollision) and node.state.registry[STAGES[0]].status == Status.ACTIVE
    pool = node.state.canary_pool[STAGES[0]]
    node.mine((objection,))
    assert node.state.registry[STAGES[0]].status == Status.BROKEN  # at the end of that block
    assert node.state.registry[STAGES[1]].status == Status.ACTIVE  # a different hash
    landed = node.state.utxos[exit_point(node, objection)]
    assert landed.output == vault.output(VALUE - 2, 1)  # the next stage, same delay
    assert landed.lock_suite == SUITE and not landed.frozen and landed.announce is None
    mine_until(node, 10)
    assert try_tx(node, thief_finalize) == "missing input"
    # The collision is a canary claim: the algorithm's pool, less the capped miner cut, is paid to
    # the payee as an extra legacy coin.
    (paid,) = [coin for coin in node.state.utxos.values() if coin.output.lock_root == payee.root]
    assert paid.output == Output(pool - node.params.cancel_max_fee, payee.root) and not paid.frozen
    assert STAGES[0] not in node.state.canary_pool
    check_supply(node)


def test_after_the_break_pending_announces_are_void_and_idle_coins_migrate():
    owner, vaults, node = setup(coins=3)
    stolen, honest, idle = node.genesis_outpoints
    thief = Wallet().single(SUITE)
    theft = steal(node, stolen, vaults[0].stages[0], (thief.output(VALUE - 2),), oracle(owner))
    spend, _ = announce(node, honest, vaults[1].stages[0], (thief.output(5),), owner.secret)
    block = node.mine((theft, spend))
    honest_pending = exit_point(node, spend)
    assert try_tx(node, veto(node, honest_pending)) == "invalid veto evidence"  # nothing broken yet
    watcher = Watcher(vaults[0].stages, watch(owner, vaults[0], (3, 4)))
    node.mine(watcher.vetoes(node, block))
    assert node.state.registry[STAGES[0]].status == Status.BROKEN
    # Any pending announce signed with the broken tripwire algorithm: anyone, no evidence.
    void = veto(node, honest_pending)
    assert void.inputs[0].witness == ()
    node.mine((void,))
    assert node.state.utxos[exit_point(node, void)].output.lock_root == vaults[1].fallback[0]
    # An idle coin on that stage can no longer announce, and can be migrated by anyone.
    attempt, _ = announce(node, idle, vaults[2].stages[0], (thief.output(5),), owner.secret)
    assert try_tx(node, attempt) == "tripwire unavailable"
    move = migrate(node, idle, vaults[2].stages[0], branch_index=1)
    node.mine((move,))
    assert node.state.utxos[exit_point(node, move)].output == vaults[2].output(VALUE - 1, 1)
    check_supply(node)


def test_last_stage_veto_freezes_and_frozen_means_frozen():
    owner, (vault,), node = setup(stages=("tripwire-toy16",))
    point = node.genesis_outpoints[0]
    assert vault.fallback == ()
    thief = Wallet().single(SUITE)
    theft = steal(node, point, vault.stages[0], (thief.output(VALUE - 2),), oracle(owner))
    block = node.mine((theft,))
    (objection,) = Watcher(vault.stages, watch(owner, vault, (0, 1))).vetoes(node, block)
    node.mine((objection,))
    frozen_point = exit_point(node, objection)
    frozen = node.state.utxos[frozen_point]
    assert frozen.frozen and frozen.output == Output(VALUE - 2, vault.stages[0].root, (), vault.delay)
    lock = vault.stages[0]
    attempts = [
        announce(node, frozen_point, lock, (thief.output(5),), owner.secret)[0],
        migrate(node, frozen_point, lock, branch_index=1),
        Tx((lock.input(frozen_point),), (thief.output(VALUE - 4),)),
        replace(objection, inputs=(replace(objection.inputs[0], outpoint=frozen_point),)),
        replace(objection, inputs=(replace(objection.inputs[0], outpoint=frozen_point, witness=()),)),
    ]
    for attempt in attempts:
        assert try_tx(node, attempt) == "coin frozen"
    check_supply(node)


def hunt(suite, target, attack_branches, destination, limit=1 << 18):
    """Exhaustive search for a different tree with the victim's 16-bit lock root (experiment I)."""
    for nonce in range(limit):
        cover = Migrate(destination, ("lamport-toy32",), Status.BROKEN, nonce)
        lock = Lock(suite, (*attack_branches, cover))
        if lock.root == target:
            return lock, nonce + 1
    return None, limit


def test_fake_opening_never_touches_the_tripwire_and_still_lands_on_the_fallback():
    suite = ("toy16",)
    owner, (vault,), node = setup(stages=STAGES[:2], suite=suite, delay=5)
    victim = node.genesis_outpoints[0]
    thief = Wallet()
    loot = thief.single(suite)
    for _ in range(16):  # a 16-bit tree reaches ~63% of roots per thief key set (experiment I)
        branch = SigAll((thief.key("ml-dsa-44"), thief.key("tripwire-toy16c")), 1,
                        WIRED_MIN_DELAY, (thief.key("ml-dsa-65"),), loot.root)
        fake, attempts = hunt(suite, vault.stages[0].root, (branch,), loot.root)
        if fake is not None:
            break
    assert fake is not None and fake.branches != vault.stages[0].branches
    # A genuine second opening of the owner's lock root, with the thief's keys and the thief's
    # cancel lock. It signs only with its own keys: the owner's tripwire is never touched.
    # The fake branch declares the minimum delay; the delay that counts is the one on the coin.
    assert fake.branches[0].delay == WIRED_MIN_DELAY < vault.delay == 5
    early = node.height + 1 + WIRED_MIN_DELAY
    for mature_height in (early, node.height + vault.delay):
        rushed, _ = announce(node, victim, fake, (loot.output(VALUE - 2),), thief.secret,
                             mature_height=mature_height)
        assert try_tx(node, rushed) == "announce maturity too early"
    theft, _ = announce(node, victim, fake, (loot.output(VALUE - 2),), thief.secret,
                        mature_height=node.height + 1 + vault.delay)
    block = node.mine((theft,))
    pending = exit_point(node, theft)
    assert node.state.utxos[pending].announce[0].mature_height == node.height + vault.delay
    blind = Watcher(vault.stages)  # knows the real tree, holds no secret values
    (objection,) = blind.vetoes(node, block)
    evidence = objection.inputs[0].witness[0]
    assert isinstance(evidence, OpeningCollision)
    # The thief's own Cancel of its fake announce: its cancel lock is ignored.
    to_thief = Tx((Lock(suite, node.state.utxos[pending].announce).input(pending, 1),),
                  (loot.output(VALUE - 3),))
    assert try_tx(node, sign_input(node, to_thief, 0, thief.secret)) == "wrong destination"
    cancel = sign_input(node, replace(to_thief, outputs=(knock_off(vault.output(VALUE), VALUE - 3),)),
                        0, thief.secret)
    assert try_tx(node, cancel) == "accepted"
    node.mine((objection,))
    landed = node.state.utxos[exit_point(node, objection)]
    assert landed.output == vault.output(VALUE - 2, 1)
    assert all(node.state.registry[alg].status == Status.ACTIVE for alg in STAGES)  # untouched
    check_supply(node)


def test_equivocation_reusing_the_owners_signature_is_vetoed():
    owner, (vault,), node = setup(stages=("tripwire-toy16m", "tripwire-toy16b"))
    point = node.genesis_outpoints[0]
    recipient, thief = Wallet().single(SUITE), Wallet().single(SUITE)
    honest, _ = announce(node, point, vault.stages[0], (recipient.output(VALUE - 2),), owner.secret)
    key = vault.keys(0)[1]
    state = node.state

    def message(tx):
        return sighash(state.suite, node.params.chain_id, state.version, tx, 0, key.alg_id)

    target = tw.bits(key.alg_id, message(honest))
    # The thief saw the honest announce in the mempool and searches for its own announce with the
    # same 16 message bits (real brute force over the maturity height), then reuses the owner's
    # revealed values. Cancel and Veto branches do not depend on the height: build them once.
    loot = (thief.output(VALUE - 2),)
    template, _ = announce(node, point, vault.stages[0], loot, lambda key: None)
    entry = template.inputs[0]
    fixed = wired_branches(state, point, state.utxos[point], entry.branch, entry.path,
                           template.announce, loot)[1:]
    for tries in count(1):
        final = replace(template.announce, mature_height=template.announce.mature_height + tries)
        forged = replace(template, announce=final,
                         outputs=(Lock(SUITE, (final, *fixed)).output(VALUE - 1),))
        if tw.bits(key.alg_id, message(forged)) == target:
            break
    forged = sign_input(node, forged, 0, oracle(owner))  # SIMULATED: only the ML-DSA key
    reuse = (*forged.inputs[0].witness, honest.inputs[0].witness[1])
    forged = replace(forged, inputs=(replace(forged.inputs[0], witness=reuse),))
    block = node.mine((forged,))
    assert Watcher(vault.stages).vetoes(node, block) == ()  # did not see the owner's announce
    (objection,) = Watcher(vault.stages, seen=(honest,)).vetoes(node, block)
    assert objection.inputs[0].witness == (Equivocation(0, honest),)
    node.mine((objection,))
    assert node.state.utxos[exit_point(node, objection)].output.lock_root == vault.fallback[0]
    assert tries < 1 << 20


def test_a_bounded_party_cannot_veto_an_honest_spend():
    owner, (vault, spare), node = setup(coins=2)
    point = node.genesis_outpoints[0]
    recipient = Wallet().single(SUITE)
    honest, pending_lock = announce(node, point, vault.stages[0], (recipient.output(VALUE - 2),),
                                    owner.secret)
    block = node.mine((honest,))
    pending = exit_point(node, honest)
    everything = watch(owner, vault, range(256))
    key = vault.keys(0)[1]
    signature = honest.inputs[0].witness[1].signature
    message = sighash(SUITE, node.params.chain_id, 1, honest, 0, key.alg_id)
    assert tw.inspect(everything[key], message, signature) == ()
    assert Watcher(vault.stages, everything).vetoes(node, block) == ()
    entry = honest.inputs[0]
    real = tw.revealed(key.alg_id, signature, 0)
    slot = 2 * 0 + tw.bits(key.alg_id, message)[0]
    unrelated = tw.revealed(key.alg_id, signature, 1)
    root_parts = ("lock/node", (digest(SUITE, "lock/leaf", entry.branch), entry.path[0][1]))
    altered = replace(honest, announce=replace(honest.announce, mature_height=99))
    elsewhere = replace(honest, inputs=(replace(entry, outpoint=node.genesis_outpoints[1]),))
    bogus = [
        None,  # "voided" while nothing is broken
        OpeningCollision(entry.branch, entry.path, 0, "lock/leaf", (entry.branch,)),
        OpeningCollision(entry.branch, entry.path, 1, *root_parts),
        SlotCollision(0, slot, real, real),
        SlotCollision(0, slot, real, real + b"\x00"),
        SlotCollision(0, slot ^ 1, real, unrelated),
        SlotCollision(0, slot, real, unrelated),
        SlotCollision(1, slot, real, unrelated),  # Veto.keys holds only the tripwire key
        Equivocation(0, honest),
        Equivocation(0, elsewhere),
        # The rule as first written compared (output, announce, final_outputs) while the signed
        # message covered only the output: this copy would have vetoed every honest spend.
        Equivocation(0, altered),
        Equivocation(0, replace(honest, final_outputs=(recipient.output(1),))),
    ]
    for evidence in bogus:
        assert try_tx(node, veto(node, pending, evidence)) == "invalid veto evidence", evidence
    # The pending root is only a hash: no branch but the three held by value.
    reopened = Tx((replace(entry, outpoint=pending),), (recipient.output(VALUE - 3),))
    assert try_tx(node, reopened) == "not a consensus-created announce"
    mine_until(node, pending_lock.branches[0].mature_height - 1)
    node.mine((finalize(node, pending, (recipient.output(VALUE - 2),)),))
    assert node.state.registry[STAGES[0]].status == Status.ACTIVE


def test_knock_offs_only_go_to_the_exact_fallback_output():
    owner, vaults, node = setup(coins=3)
    by_veto, by_cancel, by_migrate = node.genesis_outpoints
    thief = Wallet().single(SUITE)
    first, _ = announce(node, by_veto, vaults[0].stages[0], (thief.output(9),), owner.secret)
    second, _ = announce(node, by_cancel, vaults[1].stages[0], (thief.output(9),), owner.secret)
    node.mine((first, second))
    node.apply_upgrade(Upgrade(1, raise_statuses=((STAGES[0], Status.BROKEN),)))
    node.mine(())
    pending_veto, pending_cancel = exit_point(node, first), exit_point(node, second)
    exact = {
        "veto": veto(node, pending_veto),
        "cancel": Watchtower(vaults[1].keys(0)[2], owner.secret(vaults[1].keys(0)[2])
                             ).cancellations(node)[0],
        "migrate": migrate(node, by_migrate, vaults[2].stages[0], branch_index=1),
    }
    assert exact["cancel"].inputs[0].outpoint == pending_cancel
    for name, tx in exact.items():
        good = tx.outputs[0]
        wrong = [
            (replace(good, lock_root=thief.root),),
            (replace(good, fallback=()),),
            (replace(good, fallback=good.fallback + (thief.root,)),),
            (replace(good, fallback=None),),
            (replace(good, value=good.value - 20),),
            (replace(good, value=good.value - 2), thief.output(1)),
        ]
        for outputs in wrong:
            attempt = replace(tx, outputs=outputs)
            if name == "cancel":
                attempt = sign_input(node, attempt, 0, owner.secret)
            assert try_tx(node, attempt) != "accepted", (name, outputs)
        assert try_tx(node, tx) == "accepted"
    node.mine(tuple(exact.values()))
    for index, (name, tx) in enumerate(exact.items()):
        assert node.state.utxos[exit_point(node, tx)].output.lock_root == vaults[index].fallback[0]
    check_supply(node)


def test_wired_announce_needs_minimum_delay_and_legacy_vault_is_unchanged():
    owner, spender = Wallet(), Wallet()
    payer = spender.single(SUITE)
    short = owner.tripwire_vault(SUITE, STAGES, delay=WIRED_MIN_DELAY - 1)
    coin = replace(short.output(VALUE), delay=WIRED_MIN_DELAY)  # the coin's own delay is valid
    node = chain(coin, payer.output(VALUE))
    attempt, _ = announce(node, node.genesis_outpoints[0], short.stages[0],
                          (Wallet().single(SUITE).output(5),), owner.secret)
    assert try_tx(node, attempt) == "wired coin requires a delay"
    # The delay in the clear: required on a wired output, forbidden on an unwired one.
    for output, error in ((short.output(VALUE - 1), "wired output requires a delay"),
                          (replace(coin, delay=None), "wired output requires a delay"),
                          (replace(coin, fallback=None), "delay on an unwired output")):
        tx = immediate(node, node.genesis_outpoints[1], payer, (output,), spender.secret)
        assert try_tx(node, tx) == error
    # An unwired output of the same lock follows the old rules (no final_outputs at all).
    legacy_owner = Wallet()
    vault = legacy_owner.ratchet_vault(SUITE)
    node = chain(vault.lock.output(VALUE))
    point = node.genesis_outpoints[0]
    tx, _ = announce(node, point, vault.lock, (Wallet().single(SUITE).output(VALUE - 2),),
                     legacy_owner.secret)
    assert tx.final_outputs == () and try_tx(node, replace(tx, final_outputs=tx.outputs)) != "accepted"
    node.mine((tx,))
    tower = Watchtower(vault.cancel_key, legacy_owner.secret(vault.cancel_key))
    (cancel,) = tower.cancellations(node)
    node.mine((cancel,))
    assert node.state.utxos[first_output(SUITE, cancel)].output == Output(VALUE - 2, vault.cold.root)


def squat(node, purse, secret_for, point, target):
    """Real brute force on the 16-bit toy suite: an ordinary self-payment whose txid is `target`."""
    value = node.state.utxos[point].output.value
    for tries in count(1):
        tx = Tx((purse.input(point),), (purse.output(value - tries),))
        if txid(node.state.suite, tx) == target:
            return sign_input(node, tx, 0, secret_for), tries


def test_a_txid_squatter_blocks_neither_the_veto_nor_the_honest_finalize():
    suite = ("toy16",)
    owner, thief = Wallet(), Wallet()
    purse = thief.single(suite)
    # The veto's collision makes STAGES[0] BROKEN, so the second coin uses other tripwires.
    vaults = [owner.tripwire_vault(suite, STAGES[:2]), owner.tripwire_vault(suite, STAGES[1:])]
    node = chain(*(v.output(VALUE) for v in vaults), *(purse.output(1 << 30) for _ in range(3)),
                 suite=suite)
    node.mempool_limit = 1 << 24  # the policy path of the pool, with its per-key bookkeeping
    stolen, honest, *purses = node.genesis_outpoints
    # The all-breaking thief forges an announce; the watcher answers with a veto. Before it lands,
    # the thief confirms an unrelated payment with exactly the veto's txid (it needs no signature).
    theft = steal(node, stolen, vaults[0].stages[0], (purse.output(VALUE - 2),), oracle(owner))
    block = node.mine((theft,))
    thief_finalize = finalize(node, exit_point(node, theft), (purse.output(VALUE - 2),))
    (objection,) = Watcher(vaults[0].stages, watch(owner, vaults[0], (5, 77))).vetoes(node, block)
    blocker, _ = squat(node, purse, thief.secret, purses[0], txid(suite, objection))
    node.mine((blocker,))
    assert txid(suite, objection) in node.state.seen_txids
    assert not node.known(objection, txid(suite, objection))  # what the network layer asks
    node.submit(objection)
    node.mine()
    assert node.state.utxos[exit_point(node, objection)].output == vaults[0].output(VALUE - 2, 1)
    assert try_tx(node, thief_finalize) == "missing input"
    # The owner's honest spend: the thief squats the announce txid in the same block, then the
    # finalize txid before it is broadcast. Both share a pool and a block with their squatter.
    recipient = Wallet().single(suite)
    outputs = (recipient.output(VALUE - 2),)
    spend, pending = announce(node, honest, vaults[1].stages[0], outputs, owner.secret)
    blocker, _ = squat(node, purse, thief.secret, purses[1], txid(suite, spend))
    node.submit(spend)
    node.submit(blocker)
    assert len(node.mempool) == 2
    block = node.mine()
    assert spend in block.transactions and blocker in block.transactions
    pending_point = exit_point(node, spend)
    mine_until(node, pending.branches[0].mature_height - 1)
    final = finalize(node, pending_point, outputs)
    blocker, _ = squat(node, purse, thief.secret, purses[2], txid(suite, final))
    node.mine((blocker,))
    node.submit(final)
    node.mine()
    assert node.state.utxos[exit_point(node, final)].output == outputs[0]
    check_supply(node)


def test_relay_policy_does_not_price_out_wired_exits():
    owner, vaults, node = setup(coins=3)
    node.relay_fee_rate, node.mempool_limit = Fraction(1, 10), 1 << 22
    by_veto, by_migrate, idle = node.genesis_outpoints
    recipient = Wallet().single(SUITE)
    spend, _ = announce(node, by_veto, vaults[0].stages[0], (recipient.output(9),), owner.secret)
    # A wired announce is not an exit: it pays the relay rate like any spend.
    cheap, _ = announce(node, idle, vaults[2].stages[0], (recipient.output(9),), owner.secret)
    effect = node.preflight(cheap)
    assert effect.wired and not effect.exit
    try:
        node.submit(cheap)
    except PoolPolicy as error:
        assert str(error) == "fee rate below relay minimum"
    else:
        raise AssertionError("cheap announce relayed")
    node.mine((spend,))
    node.apply_upgrade(Upgrade(1, raise_statuses=((STAGES[0], Status.BROKEN),)))
    node.mine(())
    exits = (veto(node, exit_point(node, spend)),
             migrate(node, by_migrate, vaults[1].stages[0], branch_index=1))
    for tx in exits:  # fee 1 on kilobytes: far below 1/10 per byte
        effect = node.preflight(tx)
        assert effect.exit and Fraction(effect.fee, len(encode(tx))) < node.relay_fee_rate
        node.submit(tx)
    block = node.mine()
    assert all(tx in block.transactions for tx in exits)
    assert node.mempool == () and node.mempool_bytes == 0
