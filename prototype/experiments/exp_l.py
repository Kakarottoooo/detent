"""Tripwire vault (docs/07 §2.4) against a thief who can forge every signature. DEMO ONLY.

The thief's ML-DSA forgery is a SIMULATED break (oracle): the harness hands it the owner's secret.
Its tripwire forgeries and the griefer's collisions are real brute force against 16-bit toy hashes.
Real hashes (tripwire-sha256) are never attacked: L3's bounded control only shows that no evidence
can be built, and L4 only measures sizes. L5's txid squatting is a real brute force on the 16-bit
toy suite.
"""

from dataclasses import replace
from itertools import count
import random
from time import perf_counter

from prototype import tripwire as tw
from prototype.chain import Node, Upgrade, check_supply
from prototype.codec import DEFAULT_SUITE, encode
from prototype.consensus import (
    Equivocation, OpeningCollision, Outpoint, Params, SlotCollision, Status, Tx, Witness,
    Veto, serial_coins, sighash, txid,
)
from prototype.experiments.common import BreakOracle, LATTICE, try_tx, write_result
from prototype.primitives import TRIPWIRE_ALGORITHMS
from prototype.wallet import (
    Lock, Wallet, Watcher, announce, exit_point, first_output, knock_off, migrate, sign_input, veto,
)

SUITE = DEFAULT_SUITE
STAGES = ("tripwire-toy16", "tripwire-toy16b", "tripwire-toy16c")
VALUE = 1000
DELAY = 3
N = 200
PS = (0.01, 0.05, 0.2, 0.5)
SEEDS = 30
WATCHED = 2  # positions per watched coin in L2


def toy_chain(outputs, chain_id):
    return Node(Params(chain_id=chain_id, difficulty=0, allow_toy=True), suite=SUITE,
                allocations=tuple(outputs))


class Thief:
    """Oracle for ML-DSA (SIMULATED) plus exhaustive search on toy tripwire hashes."""

    def __init__(self, oracle, rng):
        self.oracle = oracle
        self.rng = rng
        self.evaluations = 0  # toy hash calls
        self.preimages = 0  # slot values it had to invert
        self._tables = {}

    def search(self, key, message):
        """Targeted search for this one signature, from a random starting point."""
        alg = tw.ALGORITHMS[key.alg_id]
        wanted = {}
        for position, bit in enumerate(alg.bits_fn(message)):
            wanted.setdefault(tw.public_slot(key.alg_id, key.public, 2 * position + bit), []).append(position)
        self.preimages += len(wanted)
        found = {}
        start = self.rng.randrange(1 << 30)
        for attempt in count(start):
            value = (attempt % (1 << 32)).to_bytes(4, "big")
            self.evaluations += 1
            for position in wanted.pop(alg.hash_fn(value), ()):
                found[position] = value
            if not wanted:
                return b"".join(found[p] for p in range(alg.positions))

    def table(self, alg_id):
        """Invert the whole 16-bit hash once (used in L2, where 200 coins x 120 runs need it)."""
        if alg_id not in self._tables:
            table = {}
            for candidate in count():
                value = candidate.to_bytes(4, "big")
                self.evaluations += 1
                table.setdefault(tw.slot_hash(alg_id, value), value)
                if len(table) == 1 << 16:
                    break
            self._tables[alg_id] = table
        return self._tables[alg_id]

    def lookup(self, key, message):
        table = self.table(key.alg_id)
        alg = tw.ALGORITHMS[key.alg_id]
        self.preimages += alg.positions
        return b"".join(table[tw.public_slot(key.alg_id, key.public, 2 * position + bit)]
                        for position, bit in enumerate(alg.bits_fn(message)))

    def steal(self, node, point, lock, outputs, *, cached=False):
        tx, _ = announce(node, point, lock, outputs, lambda key: self.oracle.secret("L", key))
        entry = tx.inputs[0]
        witness = list(entry.witness)
        for index, key in enumerate(entry.branch.keys):
            if key.alg_id in tw.ALGORITHMS:
                message = sighash(node.state.suite, node.params.chain_id, node.state.version, tx, 0,
                                  key.alg_id, serial_coins(node.state.utxos, (point,)))
                forged = self.lookup(key, message) if cached else self.search(key, message)
                witness.append(Witness(index, forged))
        witness.sort(key=lambda item: item.key_index)
        return replace(tx, inputs=(replace(entry, witness=tuple(witness)),))


def finalize_tx(node, point, outputs):
    coin = node.state.utxos[point]
    return Tx((Lock(coin.lock_suite, coin.announce).input(point, 0),), tuple(outputs))


def mine_until(node, height):
    while node.height < height:
        node.mine(())


def watch_keys(owner, vault, positions_per_stage):
    keys = {}
    for stage, positions in enumerate(positions_per_stage):
        key = vault.stages[stage].branches[0].keys[1]
        keys[key] = tw.watch_key(key.alg_id, owner.secret(key), positions)
    return keys


def theft_run(k, offline_first, seed):
    """L1: the thief attacks one 3-stage vault, stage after stage, until it wins or the coin
    freezes. k = positions per stage the watcher holds (0 = no watcher)."""
    rng = random.Random(seed)
    oracle = BreakOracle()
    oracle.declare("L", LATTICE)
    owner = Wallet(oracle.register)
    vault = owner.tripwire_vault(SUITE, STAGES, delay=DELAY)
    for lock in vault.stages:
        oracle.publish(lock)
    node = toy_chain((vault.output(VALUE),), f"L1-{k}-{offline_first}")
    thief = Thief(oracle, rng)
    loot = Wallet().single(SUITE)
    watcher = None
    if k:
        positions = [rng.sample(range(256), k) for _ in STAGES]
        watcher = Watcher(vault.stages, watch_keys(owner, vault, positions))
    point, stage, stages_attacked = node.genesis_outpoints[0], 0, 0
    while True:
        value = node.state.utxos[point].output.value
        theft = thief.steal(node, point, vault.stages[stage], (loot.output(value - 2),))
        block = node.mine((theft,))
        stages_attacked += 1
        pending = exit_point(node, theft)
        online = watcher is not None and not (offline_first and stage == 0)
        objections = watcher.vetoes(node, block) if online else ()
        if not objections:
            mine_until(node, node.state.utxos[pending].announce[0].mature_height - 1)
            node.mine((finalize_tx(node, pending, (loot.output(value - 2),)),))
            outcome = "stolen"
            break
        node.mine(objections)
        point = exit_point(node, objections[0])
        coin = node.state.utxos[point]
        if coin.frozen:
            outcome = "frozen"
            break
        stage += 1
    check_supply(node)
    return {
        "watcher_positions_per_stage": k, "watcher_offline_first_window": offline_first,
        "outcome": outcome, "ended_at_stage": stage, "stages_attacked": stages_attacked,
        "algorithms_broken": sorted(a for a in STAGES if node.state.registry[a].status == Status.BROKEN),
        "thief_slot_preimages": thief.preimages, "thief_hash_evaluations": thief.evaluations,
        "final_value": node.state.utxos[point].output.value if outcome == "frozen" else None,
        "blocks": node.height,
    }


def expected_stolen(p, n, delay):
    """Coins stolen before the first veto, one announce per block. Coin m (0-based, in attack
    order) is announced at height a+m and finalizes at a+m+delay; the first watched coin J is
    vetoed at a+J+1, and its algorithm is BROKEN at the end of that block. So coin m is stolen iff
    m <= J+1-delay, i.e. max(0, J-delay+2) coins. With J geometric (each coin watched with
    probability p) and no cap: E = (1-p)^(delay-2) * (1-p)/p. Exact with n coins (all stolen if
    none is watched) is the second value."""
    c = delay - 2
    infinite = (1 - p) ** c * (1 - p) / p
    exact = sum(p * (1 - p) ** j * max(0, j - c) for j in range(n)) + n * (1 - p) ** n
    return infinite, exact


def exposure_run(p, seed, thief):
    """L2: N coins on the same toy tripwire algorithm, each watched with probability p."""
    rng = random.Random(seed)
    owner = Wallet(thief.oracle.register)
    vaults = [owner.tripwire_vault(SUITE, ("tripwire-toy16", "tripwire-toy16b"), delay=DELAY)
              for _ in range(N)]
    for vault in vaults:
        thief.oracle.publish(vault.stages[0])
    watched = [rng.random() < p for _ in range(N)]
    node = toy_chain((v.output(VALUE) for v in vaults), f"L2-{p}-{seed}")
    points = list(node.genesis_outpoints)
    watcher = Watcher([v.stages[0] for v, w in zip(vaults, watched) if w],
                      {k: w for v, on in zip(vaults, watched) if on
                       for k, w in watch_keys(owner, v, [rng.sample(range(256), WATCHED)]).items()})
    order = rng.sample(range(N), N)
    loot = Wallet().single(SUITE)
    pending, stolen, attacked = {}, [], 0
    vetoed_at = None
    last_block = None
    contested = 0
    while order or pending:
        if node.state.registry["tripwire-toy16"].status == Status.BROKEN:
            # From here on any pending theft can be voided by anyone. A theft that matures in this
            # very block races its void; the miner decides. Counted apart, and voided below.
            contested = sum(1 for point, mature in pending.values()
                            if point in node.state.utxos and mature <= node.height + 1)
            break
        txs = list(watcher.vetoes(node, last_block)) if last_block is not None else []
        for coin_index, (point, mature) in list(pending.items()):
            if mature <= node.height + 1 and point in node.state.utxos:
                txs.append(finalize_tx(node, point, (loot.output(VALUE - 2),)))
                stolen.append(coin_index)
                del pending[coin_index]
        theft = None
        if order:
            coin_index = order.pop(0)
            theft = thief.steal(node, points[coin_index], vaults[coin_index].stages[0],
                                (loot.output(VALUE - 2),), cached=True)
            txs.append(theft)
            attacked += 1
        last_block = node.mine(tuple(txs))
        if theft is not None:
            pending[coin_index] = (exit_point(node, theft), last_block.header.height + DELAY)
        if vetoed_at is None and any(isinstance(tx.inputs[0].branch, Veto)
                                     for tx in last_block.transactions[1:]):
            vetoed_at = last_block.header.height
    # After the break: void every pending theft (anyone, no evidence), migrate every idle coin.
    voided = [veto(node, point) for point, _ in pending.values()
              if point in node.state.utxos]
    leftover = list(order)
    refused = None
    if leftover:
        attempt = thief.steal(node, points[leftover[0]], vaults[leftover[0]].stages[0],
                              (loot.output(VALUE - 2),), cached=True)
        refused = try_tx(node, attempt)
    moves = [migrate(node, points[i], vaults[i].stages[0], branch_index=1) for i in leftover]
    node.mine((*voided, *moves))
    on_stage1 = sum(1 for i in range(N) if any(
        c.output.lock_root == vaults[i].stages[1].root for c in node.state.utxos.values()))
    check_supply(node)
    return {"watched": sum(watched), "attacked": attacked, "stolen": len(stolen),
            "contested": contested, "pending_voided": len(voided), "idle_migrated": len(moves),
            "coins_on_stage_1_after": on_stage1, "next_announce_after_break": refused,
            "broken": node.state.registry["tripwire-toy16"].status == Status.BROKEN,
            "first_veto_height": vetoed_at}


def exposure():
    oracle = BreakOracle()
    oracle.declare("L", LATTICE)
    thief = Thief(oracle, random.Random(0))
    rows = []
    for p in PS:
        runs = [exposure_run(p, seed, thief) for seed in range(SEEDS)]
        infinite, exact = expected_stolen(p, N, DELAY)
        stolen = [run["stolen"] for run in runs]
        rows.append({
            "p": p, "seeds": SEEDS, "coins": N, "delay": DELAY,
            "stolen_mean": sum(stolen) / SEEDS, "stolen_min": min(stolen), "stolen_max": max(stolen),
            "expected_uncapped": round(infinite, 3), "expected_exact_n": round(exact, 3),
            "runs_never_caught": sum(not run["broken"] for run in runs),
            "contested_mean": sum(r["contested"] for r in runs) / SEEDS,
            "attacked_mean": sum(r["attacked"] for r in runs) / SEEDS,
            "pending_voided_mean": sum(r["pending_voided"] for r in runs) / SEEDS,
            "idle_migrated_mean": sum(r["idle_migrated"] for r in runs) / SEEDS,
            "coins_not_stolen_end_on_stage_1": all(
                r["coins_on_stage_1_after"] == N - r["stolen"] for r in runs),
            "next_announce_after_break": sorted({r["next_announce_after_break"] for r in runs
                                                 if r["next_announce_after_break"]}),
            "watched_mean": sum(r["watched"] for r in runs) / SEEDS,
        })
    return rows, {"hash_evaluations_to_invert_toy16": thief.evaluations}


def second_preimage(alg_id, value, start=0):
    """Griefer: another 4-byte input with the same 16-bit hash (real brute force)."""
    target = tw.slot_hash(alg_id, value)
    for attempt in count(start):
        candidate = attempt.to_bytes(4, "big")
        if candidate != value and tw.slot_hash(alg_id, candidate) == target:
            return candidate, attempt - start + 1


def griefing():
    """L3: an adversary that inverts the toy hashes vetoes the owner's honest spends."""
    owner = Wallet()
    vault = owner.tripwire_vault(SUITE, STAGES, delay=DELAY)
    node = toy_chain((vault.output(VALUE),), "L3-toy")
    recipient = Wallet().single(SUITE)
    point, attempts, searches, rounds = node.genesis_outpoints[0], 0, 0, []
    while True:
        coin = node.state.utxos[point]
        stage = next(i for i, lock in enumerate(vault.stages) if lock.root == coin.output.lock_root)
        spend, _ = announce(node, point, vault.stages[stage], (recipient.output(coin.output.value - 2),),
                            owner.secret)
        spent = serial_coins(node.state.utxos, (point,))
        node.mine((spend,))
        attempts += 1
        pending = exit_point(node, spend)
        key = vault.stages[stage].branches[0].keys[1]
        message = sighash(SUITE, node.params.chain_id, node.state.version, spend, 0, key.alg_id, spent)
        real = tw.revealed(key.alg_id, spend.inputs[0].witness[1].signature, 0)
        other, tries = second_preimage(key.alg_id, real)
        searches += tries
        slot = tw.bits(key.alg_id, message)[0]
        objection = veto(node, pending, SlotCollision(0, slot, real, other))
        node.mine((objection,))
        point = exit_point(node, objection)
        rounds.append({"stage": stage, "algorithm": key.alg_id, "second_preimage_tries": tries})
        if node.state.utxos[point].frozen:
            break
    after = [try_tx(node, announce(node, point, vault.stages[-1], (recipient.output(5),),
                                   owner.secret)[0]),
             try_tx(node, migrate(node, point, vault.stages[-1], branch_index=1))]
    check_supply(node)
    toy = {"honest_spends_wasted": attempts, "rounds": rounds, "final": "frozen",
           "final_value": node.state.utxos[point].output.value, "hash_evaluations": searches,
           "algorithms_broken": sorted(a for a in STAGES if node.state.registry[a].status == Status.BROKEN),
           "spend_attempts_after": after}

    # Bounded control on the real tripwire-sha256: nothing to search, nothing to return.
    real_vault = owner.tripwire_vault(SUITE, ("tripwire-sha256", "tripwire-sha3"), delay=DELAY)
    node = Node(Params(chain_id="L3-real", difficulty=0), suite=SUITE,
                allocations=(real_vault.output(VALUE),))
    node.apply_upgrade(Upgrade(2, add_algorithms=TRIPWIRE_ALGORITHMS))
    node.mine(())
    spend, pending_lock = announce(node, node.genesis_outpoints[0], real_vault.stages[0],
                                   (recipient.output(VALUE - 2),), owner.secret)
    block = node.mine((spend,))
    everything = watch_keys(owner, real_vault, [range(256), range(256)])
    full_watcher = Watcher(real_vault.stages, everything)
    pending = exit_point(node, spend)
    evidence = full_watcher.evidence(node, spend, node.state.utxos[pending])
    assert evidence is False and full_watcher.vetoes(node, block) == ()
    blind = try_tx(node, veto(node, pending))
    mine_until(node, pending_lock.branches[0].mature_height - 1)
    node.mine((finalize_tx(node, pending, (recipient.output(VALUE - 2),)),))
    bounded = {"algorithm": "tripwire-sha256", "watcher_with_all_256_positions_evidence": "none",
               "veto_without_evidence": blind, "honest_spend": "finalized",
               "status": node.state.registry["tripwire-sha256"].status.name}
    return toy, bounded


def sizes():
    """L4: bytes as codec.encode counts them (the size accounting of experiment E)."""
    owner = Wallet()
    vault = owner.tripwire_vault(SUITE, ("tripwire-sha256", "tripwire-sha3"), delay=DELAY)
    legacy = owner.ratchet_vault(SUITE)
    node = Node(Params(chain_id="L4", difficulty=0), suite=SUITE,
                allocations=(vault.output(VALUE), legacy.lock.output(VALUE)))
    node.apply_upgrade(Upgrade(2, add_algorithms=TRIPWIRE_ALGORITHMS))
    node.mine(())
    point, legacy_point = node.genesis_outpoints
    recipient = Wallet().single(SUITE)
    spend, _ = announce(node, point, vault.stages[0], (recipient.output(VALUE - 2),), owner.secret)
    old, _ = announce(node, legacy_point, legacy.lock, (recipient.output(VALUE - 2),), owner.secret)
    node.mine((spend, old))
    pending = exit_point(node, spend)
    coin = node.state.utxos[pending]
    entry = spend.inputs[0]
    key = vault.stages[0].branches[0].keys[1]
    signature = entry.witness[1].signature
    # No collision of SHA-256 exists to show: SlotCollision uses two 64-byte placeholders of the
    # right length; the transaction has the exact shape and size but is of course not valid.
    slot = SlotCollision(0, 0, signature[:64], bytes(64), recipient.root)
    alt = replace(spend, final_outputs=(recipient.output(VALUE - 3),))
    opening = OpeningCollision(entry.branch, entry.path, 1, "lock/node", (bytes(64), bytes(64)))
    vetoes = {"voided_no_evidence": veto(node, pending), "slot_collision": veto(node, pending, slot),
              "equivocation": veto(node, pending, Equivocation(0, alt)),
              "opening_collision": veto(node, pending, opening)}
    public, secret, sig = tw.sizes("tripwire-sha256")
    return {
        "tripwire_sha256": {"public_key": public, "secret_key": secret, "signature": sig},
        "wired_announce_tx": len(encode(spend)),
        "legacy_ratchet_announce_tx": len(encode(old)),
        "pending_coin_wired": len(encode(coin)),
        "pending_coin_legacy": len(encode(node.state.utxos[first_output(SUITE, old)])),
        "wired_coin_output": len(encode(vault.output(VALUE))),
        "legacy_coin_output": len(encode(legacy.lock.output(VALUE))),
        "veto_tx": {name: len(encode(tx)) for name, tx in vetoes.items()},
        "accepted": {"voided_no_evidence": try_tx(node, vetoes["voided_no_evidence"])},
    }


def squat(suite, purse, point, value, target):
    """An ordinary self-payment whose txid is `target`: the txid leaves out witnesses, so the
    search needs no signature (real brute force on the 16-bit toy suite)."""
    for tries in count(1):
        tx = Tx((purse.input(point),), (purse.output(value - tries),))
        if txid(suite, tx) == target:
            return tx, tries


def preemption():
    """L5: the thief confirms ordinary payments whose txids equal every veto and cancel txid its
    forged announce can be answered with (fees 0..cancel_max_fee), on the 16-bit toy suite; then,
    against an honest spend, the announce txid (same block) and the finalize txid."""
    start = perf_counter()
    suite = ("toy16",)
    oracle = BreakOracle()
    oracle.declare("L", LATTICE)
    owner = Wallet(oracle.register)
    vaults = [owner.tripwire_vault(suite, STAGES[:2], delay=DELAY),
              owner.tripwire_vault(suite, STAGES[1:], delay=DELAY)]  # STAGES[0] breaks below
    oracle.publish(vaults[0].stages[0])
    thief = Thief(oracle, random.Random(5))
    purse_wallet = Wallet()
    purse = purse_wallet.single(suite)
    node = Node(Params(chain_id="L5", difficulty=0, allow_toy=True), suite=suite,
                allocations=(*(v.output(VALUE) for v in vaults), purse.output(1 << 40)))
    node.mempool_limit = 1 << 24
    victim, honest, coin = node.genesis_outpoints
    value = 1 << 40

    def squat_all(targets):
        nonlocal coin, value
        txs, total = [], 0
        for target in targets:
            tx, tries = squat(suite, purse, coin, value, target)
            txs.append(sign_input(node, tx, 0, purse_wallet.secret))
            total += tries
            coin, value = Outpoint(txid(suite, tx), 0), value - tries
        return txs, total

    loot = (purse.output(VALUE - 2),)
    theft = thief.steal(node, victim, vaults[0].stages[0], loot, cached=True)
    block = node.mine((theft,))
    pending = exit_point(node, theft)
    held = node.state.utxos[pending]
    pending_lock = Lock(suite, held.announce)
    origin = held.announce[2].origin
    targets = sorted({txid(suite, Tx((pending_lock.input(pending, branch),),
                                     (knock_off(origin, held.output.value - fee),)))
                      for branch in (1, 2) for fee in range(node.params.cancel_max_fee + 1)})
    blockers, tries = squat_all(targets)
    node.mine(tuple(blockers))
    watcher = Watcher(vaults[0].stages, watch_keys(owner, vaults[0], [(3, 99)]))
    (objection,) = watcher.vetoes(node, block)
    squatted = txid(suite, objection) in node.state.seen_txids  # the rule before the fix: rejected
    accepted = try_tx(node, objection)
    node.submit(objection)
    node.mine()
    landed = node.state.utxos[exit_point(node, objection)]
    mine_until(node, held.announce[0].mature_height)
    thief_finalize = try_tx(node, finalize_tx_at(pending_lock, pending, loot))

    recipient = Wallet().single(suite)
    outputs = (recipient.output(VALUE - 2),)
    spend, spend_lock = announce(node, honest, vaults[1].stages[0], outputs, owner.secret)
    (blocker,), announce_tries = squat_all((txid(suite, spend),))
    node.submit(spend)
    node.submit(blocker)
    shared_block = node.mine()
    both = spend in shared_block.transactions and blocker in shared_block.transactions
    spend_pending = exit_point(node, spend)
    mine_until(node, spend_lock.branches[0].mature_height - 1)
    final = finalize_tx(node, spend_pending, outputs)
    (blocker,), finalize_tries = squat_all((txid(suite, final),))
    node.mine((blocker,))
    node.submit(final)
    node.mine()
    finalized = node.state.utxos.get(exit_point(node, final))
    check_supply(node)
    return {
        "suite": "toy16 (16-bit txids)",
        "before_fix": {
            "source": "round-1 code (txid-keyed wired exits), scratch run of the same attack, "
                      "not re-run here",
            "distinct_veto_cancel_txids": 22, "blockers_mined": 22, "txid_tries": 1_262_359,
            "seconds": 83.3, "every_veto_variant": "duplicate transaction id",
            "outcome": "thief finalize mined: stolen"},
        "after_fix": {
            "distinct_veto_cancel_txids": len(targets), "blockers_mined": len(blockers),
            "txid_tries": tries, "veto_txid_already_confirmed": squatted,
            "veto": accepted, "evidence": type(objection.inputs[0].witness[0]).__name__,
            "coin_at_next_stage": landed.output == vaults[0].output(VALUE - 2, 1),
            "thief_finalize_after_maturity": thief_finalize,
            "honest_announce_squatted_same_block": both, "announce_txid_tries": announce_tries,
            "honest_finalize_squatted_then_landed": finalized is not None
            and finalized.output == outputs[0], "finalize_txid_tries": finalize_tries,
        },
        "seconds": round(perf_counter() - start, 1),
    }


def finalize_tx_at(pending_lock, point, outputs):
    return Tx((pending_lock.input(point, 0),), tuple(outputs))


def run():
    start = perf_counter()
    l1 = [theft_run(0, False, 1)]
    for k in (1, 2, 8):
        l1.append(theft_run(k, False, 10 + k))
    l1.append(theft_run(2, True, 20))
    t1 = perf_counter() - start
    l2, l2_cost = exposure()
    t2 = perf_counter() - start - t1
    l3_toy, l3_real = griefing()
    l4 = sizes()
    l5 = preemption()
    result = {
        "L1_theft_vs_watching": l1, "L2_exposure": {"rows": l2, **l2_cost,
                                                     "formula": expected_stolen.__doc__},
        "L3_griefing": {"toy": l3_toy, "bounded_control": l3_real}, "L4_sizes": l4,
        "L5_txid_preemption": l5,
        "seconds": {"L1": round(t1, 1), "L2": round(t2, 1), "total": round(perf_counter() - start, 1)},
    }
    return write_result("l", result, (
        f"L1 无观察者被盗、有观察者 {sum(r['outcome'] == 'frozen' for r in l1)} 次冻结；"
        f"L2 p=0.05 平均被盗 {l2[1]['stolen_mean']:.1f}（公式 {l2[1]['expected_exact_n']:.1f}）；"
        f"L3 浪费 {l3_toy['honest_spends_wasted']} 次诚实花费后冻结；L4 公示 {l4['wired_announce_tx']:,} 字节；"
        f"L5 抢占 {l5['after_fix']['blockers_mined']} 个编号后否决仍{'落地' if l5['after_fix']['coin_at_next_stage'] else '失败'}。"))


if __name__ == "__main__":
    run()
