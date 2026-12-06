"""Wallet templates, spend construction, a cancel-only watchtower, and a tripwire watcher."""

from dataclasses import dataclass, replace

from . import tripwire
from .codec import digest_size, encode, merkle_levels, merkle_trace
from .consensus import (
    MAX_PACE_BLOCKS, SERIAL, WIRED_MIN_DELAY, Cancel, Canary, CollisionClaim, Equivocation, Finalize,
    Guardian, Key, Migrate, OpeningCollision, Outpoint, Output, SigAll, SlotCollision, Status, Tx,
    TxInput, Witness, announce_branches, check_outputs, guardian_cancel, evidence_holds,
    guardian_keys, guardian_members, knock_output, live_key_indexes, lock_path, lock_root,
    outputs_hash, serial_coins, sighash, txid, veto_spent, wired_branches,
)
from .primitives import ALGORITHMS, EC_ID, generate, sign


@dataclass(frozen=True)
class Lock:
    suite: tuple[str, ...]
    branches: tuple

    @property
    def root(self):
        return lock_root(self.suite, self.branches)

    def input(self, outpoint, branch_index=0):
        return TxInput(outpoint, self.branches[branch_index],
                       lock_path(self.suite, self.branches, branch_index))

    def output(self, value):
        return Output(value, self.root)


@dataclass(frozen=True)
class Vault:
    lock: Lock
    cold: Lock
    cancel_key: Key


@dataclass(frozen=True)
class GuardedVault:
    lock: Lock
    cold: Lock
    cancel_key: Key
    veto_key: Key
    guardian: Guardian


@dataclass(frozen=True)
class TripwireVault:
    """One Lock per stage. A coin at stage k is Output(value, root_k, (root_k+1, ...), delay):
    every knock-off moves it one stage down that chain; after the last stage it freezes."""
    stages: tuple[Lock, ...]
    delay: int = 3
    pace: tuple[tuple[int, int], ...] | None = None

    @property
    def fallback(self):
        return tuple(lock.root for lock in self.stages[1:])

    def output(self, value, stage=0):
        roots = tuple(lock.root for lock in self.stages)
        delay = self.delay if stage == 0 or self.pace is None else self.pace[stage - 1][0]
        pace = None if self.pace is None else self.pace[stage:]
        return Output(value, roots[stage], roots[stage + 1:], delay, pace)

    def keys(self, stage):
        """(pq key, tripwire key, cancel key) of a stage."""
        hot = self.stages[stage].branches[0]
        return (*hot.keys, *hot.cancel_keys)


class Wallet:
    def __init__(self, register=None):
        self._register = register
        self._families = {}

    def key(self, alg_id):
        # Each library keygen call draws fresh OS entropy, with no shared seed.
        public, secret = generate(alg_id)
        key = Key(alg_id, public)
        family = ALGORITHMS[alg_id].family
        self._families.setdefault(family, {})[key] = secret
        if self._register is not None:
            self._register(key, secret)
        return key

    def secret(self, key):
        return self._families.get(ALGORITHMS[key.alg_id].family, {}).get(key)

    def single(self, suite, alg_id=EC_ID):
        return Lock(suite, (SigAll((self.key(alg_id),)),))

    def hybrid(self, suite, first, second):
        return Lock(suite, (SigAll((self.key(first), self.key(second)), min_live_families=2),))

    def ratchet_vault(self, suite, delay=3, max_fee=10, migrate_trigger=Status.BROKEN):
        cold = Lock(suite, (SigAll(tuple(self.key(alg_id) for alg_id in (
            "slh-dsa-sha2-192s", "slh-dsa-shake-192s", "lamport-blake2b",
        ))),))
        cancel_key = self.key("slh-dsa-shake-128s")
        hot_keys = (self.key("ml-dsa-44"), self.key("slh-dsa-sha2-128s"))
        hot = SigAll(hot_keys, 1, delay, (cancel_key,), cold.root)
        migration = Migrate(cold.root, tuple(key.alg_id for key in hot_keys),
                            migrate_trigger, max_fee)
        return Vault(Lock(suite, (hot, cold.branches[0], migration)), cold, cancel_key)

    def guardian_vault(self, suite, committee, threshold, *, delay=3, guardian_delay=6, max_fee=10,
                       min_broken=1):
        """Ratchet vault plus an optional guardian branch (docs/06): main = [hot, cold, migrate,
        guardian], cold = [cold, guardian]; a veto returns the coin to the lock it was spent from."""
        cold_branch = SigAll(tuple(self.key(alg_id) for alg_id in (
            "slh-dsa-sha2-192s", "slh-dsa-shake-192s", "lamport-blake2b",
        )))
        cancel_key = self.key("slh-dsa-shake-128s")
        veto_key = self.key("slh-dsa-shake-128s")
        hot_keys = (self.key("ml-dsa-44"), self.key("slh-dsa-sha2-128s"))
        committee = tuple(tuple(member) for member in committee)
        watched = {key.alg_id for key in (*hot_keys, *cold_branch.keys, cancel_key, veto_key,
                                          *(key for member in committee for key in member))}
        guardian = Guardian(committee, threshold, tuple(sorted(watched)), min_broken,
                            guardian_delay, (veto_key,))
        cold = Lock(suite, (cold_branch, guardian))
        hot = SigAll(hot_keys, 1, delay, (cancel_key,), cold.root)
        migration = Migrate(cold.root, tuple(key.alg_id for key in hot_keys), Status.BROKEN, max_fee)
        return GuardedVault(Lock(suite, (hot, cold_branch, migration, guardian)), cold, cancel_key,
                            veto_key, guardian)

    def tripwire_vault(self, suite, stages, *, delay=3, max_fee=10, pace=None,
                       cancel_algorithms=None, min_live_families=None, migrate_trigger=Status.BROKEN):
        """A stage names a tripwire algorithm or a (signature, tripwire) pair. With defaults the
        original two-family ML-DSA-44 stages, ML-DSA-65 cancels and BROKEN migration are retained.
        Pace entries describe the remaining stages, excluding the initial stage.
        Tripwire secrets are fresh urandom for every key, never derived from a seed: an unbounded
        adversary could recover a seed and then sign exactly as the owner, leaving no evidence."""
        stages = tuple(stages)
        cancel_algorithms = (("ml-dsa-65",) * len(stages) if cancel_algorithms is None
                             else tuple(cancel_algorithms))
        thresholds = ((2,) * len(stages) if min_live_families is None else tuple(min_live_families))
        if len(cancel_algorithms) != len(stages) or len(thresholds) != len(stages):
            raise ValueError("each stage requires a cancel algorithm and live-family threshold")
        empty_root = bytes(digest_size(suite))
        if pace is not None:
            if not stages:
                raise ValueError("pace requires at least one stage")
            check_outputs((Output(1, empty_root, (empty_root,) * (len(stages) - 1), delay, pace),),
                          suite)
        delays = (delay,) * len(stages) if pace is None else (delay, *(window for window, _ in pace))
        locks = []
        for stage, cancel_alg, threshold, window in reversed(tuple(zip(
                stages, cancel_algorithms, thresholds, delays))):
            sig_alg, wire_alg = ("ml-dsa-44", stage) if isinstance(stage, str) else stage
            after = locks[0].root if locks else empty_root
            keys = (self.key(sig_alg), self.key(wire_alg))
            hot = SigAll(keys, threshold, window, (self.key(cancel_alg),), after)
            migration = Migrate(after, (sig_alg, wire_alg), migrate_trigger, max_fee)
            locks.insert(0, Lock(suite, (hot, migration)))
        return TripwireVault(tuple(locks), delay, pace)

    def standard_vault(self, suite, *, fast_delay=3, slow_delay=12, slow_rest=24, max_fee=10):
        """Three fast stages, then three slow ones. Timing values are prototype block counts.
        Every stage rests on exactly two of four families (LATTICE and the three hash families),
        its cancel key is a hash-based signature of the tripwire's own family (so it adds no third
        dependency), and every family touches exactly three stages: one family failing leaves
        three stages whole. The fast stages carry the small lattice signature; the slow ones are
        hash-only. ML-DSA-87 is not used: the registry labels it a separate family, but it rests on
        the same kind of problem as ML-DSA-44."""
        if not (type(fast_delay) is type(slow_delay) is type(slow_rest) is int
                and WIRED_MIN_DELAY <= fast_delay < slow_delay <= MAX_PACE_BLOCKS
                and 0 < slow_rest <= MAX_PACE_BLOCKS):
            raise ValueError("invalid standard vault timing")
        sha2, shake, blake = "slh-dsa-sha2-128s", "slh-dsa-shake-128s", "lamport-blake2b"
        stages = (
            ("ml-dsa-44", "tripwire-sha256"),
            ("ml-dsa-44", "tripwire-sha3"),
            ("ml-dsa-44", "tripwire-blake2b"),
            (shake, "tripwire-sha256"),
            (sha2, "tripwire-blake2b"),
            (blake, "tripwire-sha3"),
        )
        return self.tripwire_vault(
            suite, stages, delay=fast_delay, max_fee=max_fee,
            pace=((fast_delay, 0),) * 2 + ((slow_delay, slow_rest),) * 3,
            cancel_algorithms=(sha2, shake, blake, sha2, blake, shake),
            min_live_families=(2, 2, 2, 2, 2, 1), migrate_trigger=Status.SUSPECT,
        )


def sign_input(node, tx, index, secret_for, *, state=None, chain_id=None, version=None):
    state = node.state if state is None else state
    branch = tx.inputs[index].branch
    if isinstance(branch, SigAll):
        keys = branch.keys
        indexes = live_key_indexes(state, keys)
        coin = state.utxos.get(tx.inputs[index].outpoint)
        if coin is not None and coin.output.fallback is not None:
            # On a wired coin every key signs, live or not: the ledger requires it (rule 12), so that
            # the owner's announce is always evidence against a competing announce (fully signed
            # Equivocation). On a stage that runs on the tripwire alone, a record without the other
            # signature let a watcher holding most positions piece together its own announce and
            # keep the coin.
            indexes = tuple(range(len(keys)))
    elif isinstance(branch, Cancel):
        keys = branch.cancel_keys
        indexes = live_key_indexes(state, keys)
    elif isinstance(branch, Canary):
        keys, indexes = (branch.key,), (0,)
    elif isinstance(branch, Guardian):
        keys = guardian_keys(branch)
        indexes = live_key_indexes(state, keys)
    else:
        return tx
    witnesses = []
    for key_index in indexes:
        key = keys[key_index]
        secret = secret_for(key)
        if secret is not None:
            message = sighash(
                state.suite, node.params.chain_id if chain_id is None else chain_id,
                state.version if version is None else version, tx, index, key.alg_id,
                serial_coins(state.utxos, tuple(item.outpoint for item in tx.inputs)),
            )
            witnesses.append(Witness(key_index, sign(key.alg_id, secret, message)))
    inputs = list(tx.inputs)
    inputs[index] = replace(inputs[index], witness=tuple(witnesses))
    return replace(tx, inputs=tuple(inputs))


def immediate(node, point, lock, outputs, secret_for, *, branch_index=0):
    tx = Tx((lock.input(point, branch_index),), tuple(outputs))
    return sign_input(node, tx, 0, secret_for)


def announce(node, point, lock, outputs, secret_for, *, fee=1, mature_height=None):
    """Announce through branch 0 of `lock`. For a wired coin the exact outputs travel with the
    announce (final_outputs) and the pending lock gets the Veto branch."""
    hot = lock.branches[0]
    state = node.state
    suite = state.suite
    coin = state.utxos[point]
    if mature_height is None:  # a wired coin waits at least the delay written on it
        mature_height = max(node.height + 1, coin.not_before) + max(hot.delay, coin.output.delay)
    outputs = tuple(outputs)
    final = Finalize(outputs_hash(suite, outputs), mature_height)
    entry = lock.input(point)
    if coin.output.fallback is None:
        branches = announce_branches(hot, final, lock.suite, live_key_indexes(state, hot.keys))
        final_outputs = ()
    else:
        branches = wired_branches(state, point, coin, hot, entry.path, final, outputs)
        final_outputs = outputs
    pending = Lock(suite, branches)
    tx = Tx((entry,), (pending.output(coin.output.value - fee),), announce=final,
            final_outputs=final_outputs)
    return sign_input(node, tx, 0, secret_for), pending


def guardian_announce(node, point, lock, branch_index, outputs, secret_for, *, fee=1,
                      mature_height=None):
    branch = lock.branches[branch_index]
    if mature_height is None:
        mature_height = node.height + 1 + branch.delay
    state = node.state
    suite = state.suite
    final = Finalize(outputs_hash(suite, tuple(outputs)), mature_height)
    keys = guardian_keys(branch)
    signed = {i for i in live_key_indexes(state, keys) if secret_for(keys[i]) is not None}
    approving, _ = guardian_members(state, branch, signed)
    coin = state.utxos[point]
    cancel = guardian_cancel(branch, coin.output.lock_root, coin.lock_suite, approving)
    pending = Lock(suite, (final, cancel))
    tx = Tx((lock.input(point, branch_index),), (pending.output(coin.output.value - fee),),
            announce=final)
    return sign_input(node, tx, 0, secret_for), pending


def migrate(node, point, lock, *, branch_index=2, fee=1):
    entry = lock.input(point, branch_index)
    coin = node.state.utxos[point]
    value = coin.output.value - fee
    if coin.output.fallback is not None:
        return Tx((entry,), (knock_off(coin.output, value),))
    return Tx((entry,), (Output(value, entry.branch.dest_lock),))


knock_off = knock_output


def veto(node, point, evidence=None, *, fee=1):
    """Veto a wired pending coin. No evidence: one of its tripwire algorithms is BROKEN."""
    coin = node.state.utxos[point]
    pending = Lock(coin.lock_suite, coin.announce)
    value = coin.output.value - min(fee, node.params.cancel_max_fee, coin.output.value - 1)
    entry = replace(pending.input(point, 2), witness=() if evidence is None else (evidence,))
    return Tx((entry,), (knock_off(coin.announce[2].origin, value),))


class Watchtower:
    def __init__(self, cancel_key, secret):
        self._key = cancel_key
        self._secret = secret
        self._approved = set()

    def approve(self, outputs_digest):
        self._approved.add(outputs_digest)

    def cancellations(self, node, *, fee=1):
        transactions = []
        for point, coin in node.state.utxos.items():
            if coin.announce is None:
                continue
            final, cancel = coin.announce[:2]
            if final.outputs_hash in self._approved or cancel.cancel_keys != (self._key,):
                continue
            if len(coin.announce) == 3 and not live_key_indexes(node.state, cancel.cancel_keys):
                continue
            lock = Lock(coin.lock_suite, coin.announce)
            safe_fee = min(fee, node.params.cancel_max_fee, coin.output.value - 1)
            value = coin.output.value - safe_fee
            destination = (knock_off(coin.announce[2].origin, value) if len(coin.announce) == 3
                           else Output(value, cancel.cancel_lock))
            tx = Tx((lock.input(point, 1),), (destination,))
            transactions.append(sign_input(node, tx, 0, self._cancel_secret))
        return tuple(transactions)

    def _cancel_secret(self, key):
        return self._secret if key == self._key else None


def first_output(suite, tx):
    return Outpoint(txid(suite, tx), 0)


def exit_point(node, tx, index=0, taken=()):
    """Where a confirmed tx put output `index`. A wired tx (it spends a wired or wired pending coin)
    has serial outpoints, not (txid, index): find an unspent serial coin with that output (for a
    pending coin, the one whose Veto names tx's input). Equal coins are interchangeable; `taken`
    skips points the caller already used."""
    state = node.state
    point = Outpoint(txid(state.suite, tx), index)
    if point in state.utxos and state.utxos[point].output == tx.outputs[index]:
        return point
    found = [p for p, coin in state.utxos.items()
             if p.txid == SERIAL and p not in taken and coin.output == tx.outputs[index]
             and (tx.announce is None or (coin.announce is not None and len(coin.announce) == 3
                                          and coin.announce[2].parent == tx.inputs[0].outpoint))]
    return min(found, key=lambda p: p.index) if found else None


class Watcher:
    """Watches wired coins without being able to spend them (docs/07 §2.3–2.4). It holds the real
    stage Locks, optionally the real secret values of a few tripwire positions (WatchKeys, by
    tripwire Key), and the announces it saw the owner broadcast. From a forged announce it builds
    evidence that a bounded party cannot make up; it never vetoes the owner's own announce."""

    def __init__(self, locks, watch_keys=None, *, payee=None, seen=(), veto_payee=True):
        self._locks = {lock.root: lock for lock in locks}
        self._watch = dict(watch_keys or {})
        self._payee = payee
        self._veto_payee = payee if veto_payee else None
        self._seen = list(seen)

    def saw(self, tx):
        self._seen.append(tx)

    def vetoes(self, node, block_or_txs, *, fee=1):
        """Veto transactions for the wired pending coins that the given transactions created."""
        state = node.state
        result = []
        for tx in getattr(block_or_txs, "transactions", block_or_txs):
            # The owner's own announce is recognised by value: a forgery may share its txid.
            if tx.announce is None or not tx.final_outputs or tx in self._seen:
                continue
            point = exit_point(node, tx)
            coin = state.utxos.get(point)
            if coin is None or coin.announce is None or len(coin.announce) != 3:
                continue
            branch = coin.announce[2]
            lock = self._locks.get(branch.origin.lock_root)
            if lock is None or lock.suite != branch.origin_suite:
                continue
            evidence = self.evidence(node, tx, coin)
            if evidence is not False:
                result.append(veto(node, point, evidence, fee=fee))
        return tuple(result)

    def claims(self, block_or_txs):
        """Compare confirmed witness values against both watched slots of the same position.

        The report needs only a collision. Matching either stored preimage by hash avoids needing
        the signing context or the pending UTXO when the announce was already knocked off.
        """
        found = {}
        for tx in getattr(block_or_txs, "transactions", block_or_txs):
            if tx.announce is None or not tx.final_outputs or tx in self._seen:
                continue
            entry = tx.inputs[0]
            if not isinstance(entry.branch, SigAll):
                continue
            watched = tuple((self._watch[entry.branch.keys[item.key_index]], item.signature)
                            for item in entry.witness if isinstance(item, Witness)
                            and entry.branch.keys[item.key_index] in self._watch)
            if not watched:
                continue
            for suite in {lock.suite for lock in self._locks.values()}:
                trace = merkle_trace(suite, "lock", entry.branch, entry.path)
                lock = self._locks.get(trace[-1][2]) if trace is not None else None
                if lock is not None and lock.suite == suite:
                    break
            else:
                continue
            for watch, signature in watched:
                alg_id = watch.alg_id
                for position, zero, one in watch.positions:
                    shown = tripwire.revealed(alg_id, signature, position)
                    for real in (zero, one):
                        claim = CollisionClaim(alg_id, real, shown, self._payee)
                        if tripwire.is_collision(claim):
                            found.setdefault(alg_id, claim)
        return tuple(found.values())

    def evidence(self, node, tx, coin):
        """Evidence against the pending coin `tx` created; None = voided announce; False = none."""
        branch = coin.announce[2]
        entry = tx.inputs[0]
        chain_id = node.params.chain_id
        for index, key in enumerate(branch.keys):
            watch = self._watch.get(key)
            if watch is None or not isinstance(entry.branch, SigAll) or key not in entry.branch.keys:
                continue
            signature = {item.key_index: item.signature for item in entry.witness}.get(
                entry.branch.keys.index(key))
            message = sighash(coin.lock_suite, chain_id, branch.version, tx, 0, key.alg_id,
                              veto_spent(branch))
            for position, collision in tripwire.inspect(watch, message, signature or b""):
                slot = 2 * position + tripwire.bits(key.alg_id, message)[position]
                return SlotCollision(index, slot, collision.first, collision.second, self._veto_payee)
        found = opening_collision(self._locks[branch.origin.lock_root], entry.branch, entry.path)
        if found is not None:
            return found
        # Ask the ledger's own predicate: a record that does not qualify must not hide one that does.
        for alt in self._seen:
            for index in range(len(branch.keys)):
                candidate = Equivocation(index, alt)
                if evidence_holds(node.params, coin, branch, candidate):
                    return candidate
        if any(node.state.registry[key.alg_id].status == Status.BROKEN for key in branch.keys):
            return None
        return False


def opening_collision(lock, branch, path):
    """If (branch, path) opens lock.root but is not an opening of the real tree, walk from the root
    down to the first level whose preimage differs from the real one: that pair is a collision."""
    trace = merkle_trace(lock.suite, "lock", branch, path)
    if trace is None or trace[-1][2] != lock.root:
        return None
    levels = merkle_levels(lock.suite, "lock", lock.branches)
    level, index = len(levels) - 1, 0
    for step in range(len(trace) - 1, -1, -1):
        if level == 0:
            real = ("lock/leaf", (lock.branches[index],))
        elif 2 * index + 1 < len(levels[level - 1]):
            real = ("lock/node", (levels[level - 1][2 * index], levels[level - 1][2 * index + 1]))
        else:
            real = ("lock/odd", (levels[level - 1][2 * index],))
        if encode(trace[step][:2]) != encode(real):
            return OpeningCollision(branch, path, step, *real)
        if step == 0:
            return None  # a real opening
        level, index = level - 1, 2 * index + path[step - 1][0]
