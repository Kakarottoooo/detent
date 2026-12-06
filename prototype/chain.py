"""In-memory PoW blocks, independently validated snapshots, and mempool."""

from collections import OrderedDict
from dataclasses import dataclass, fields, make_dataclass, replace
from fractions import Fraction
from time import time

from .codec import DEFAULT_SUITE, check_suite, digest, digest_size, encode, merkle_root, varint
from .consensus import (
    SERIAL, Cancel, Canary, Coin, Invalid, Outpoint, Output, Params, RegistryEntry, Status, Tx, TxInput,
    Veto, WorkingState, apply_effect, block_subsidy, check_issuance, check_keys, check_outputs, credit_canary_pool,
    finish_block, lock_root, require, state_commitment, subsidy_split, txid, utxo_root, validate_tx,
    wtxid,
)
from .primitives import (
    ALGORITHMS, GENESIS_ALGORITHMS, TOY_ALGORITHMS, TRIPWIRE_ALGORITHMS, UPGRADE_ALGORITHMS,
)


@dataclass(frozen=True)
class Upgrade:
    version: int
    add_algorithms: tuple[str, ...] = ()
    add_canaries: tuple[Canary, ...] = ()
    raise_statuses: tuple[tuple[str, Status], ...] = ()
    suite: tuple[str, ...] | None = None


@dataclass(frozen=True)
class Reanchor:
    old_tip: bytes
    new_utxo_root: bytes


@dataclass(frozen=True)
class Header:
    version: int
    height: int
    prev_id: bytes
    tx_root: bytes
    state_root: bytes
    suite: tuple[str, ...]
    upgrade_hash: bytes
    reanchor: Reanchor | None
    nonce: bytes
    timestamp: int | None = None  # Unix milliseconds
    target: int | None = None  # inclusive threshold for the first 64 bits of the block id


@dataclass(frozen=True)
class Block:
    header: Header
    transactions: tuple[Tx, ...]
    upgrade: Upgrade | None = None

    @property
    def identifier(self):
        return header_id(self.header)

    @property
    def weight(self):
        header = self.header
        if header.timestamp is None and header.target is None:
            return len(encode(replace(self, header=_legacy(header, _LegacyHeader))))
        return len(encode(self))


ZERO_NONCE = bytes(8)
TARGET_SPACE = 1 << 64
MAX_TIMESTAMP = (1 << 64) - 1


class FutureBlock(Invalid):
    """A local-clock rejection, eligible for reconsideration later."""


class KnownBlock(Invalid):
    """The block was already accepted."""


class OrphanBlock(Invalid):
    """The block's parent has not arrived yet."""


class PoolPolicy(Invalid):
    """A valid transaction rejected by local relay policy."""


# codec.encode commits the dataclass name and ordered field values. Retain the old
# encoding for pre-retarget chains, including their genesis ids and exact block weights.
def _legacy_record(cls, added):
    return make_dataclass(cls.__name__, [f.name for f in fields(cls)[:-added]], frozen=True,
                          namespace={"__module__": "prototype.codec"})


_LegacyHeader = _legacy_record(Header, 2)
_LegacyParams = _legacy_record(Params, 7)


def _legacy(value, record):
    return record(*(getattr(value, f.name) for f in fields(record)))


def header_id(header):
    value = _legacy(header, _LegacyHeader) if header.timestamp is None and header.target is None else header
    return digest(header.suite, "block", value)


def has_work(identifier, difficulty):
    size = len(identifier) * 8
    return difficulty <= size and int.from_bytes(identifier, "big") >> (size - difficulty) == 0


def work_target(difficulty):
    return (TARGET_SPACE >> difficulty) - 1


def target_work(target):
    return TARGET_SPACE // (target + 1)


def adjusted_target(params, target, elapsed_ms):
    expected = (params.retarget_window - 1) * params.target_spacing * 1000
    factor = params.retarget_factor
    # Scale the number of winning hashes (target + 1), not the inclusive endpoint.
    elapsed = max(expected, min(expected * factor * factor, elapsed_ms * factor))
    winning = (target + 1) * elapsed // (expected * factor)
    minimum_winning = (target + factor) // factor
    return min(work_target(params.min_difficulty), max(minimum_winning, winning) - 1)


class Node:
    DEFAULT_EXIT_RESERVE = 256 * 1024
    EXIT_PRIORITY_DIVISOR = 4

    def __init__(self, params=Params(), *, suite=DEFAULT_SUITE, allocations=(), canaries=(),
                 rules_version=2, canary_in_genesis=True, exit_reserve_bytes=None):
        if exit_reserve_bytes is not None and (type(exit_reserve_bytes) is not int or exit_reserve_bytes < 0):
            raise ValueError("exit reserve must be a nonnegative byte count")
        self.params = params
        self.rules_version = rules_version
        self._canary_in_genesis = canary_in_genesis  # False only in experiment G.
        check_suite(suite, params.allow_toy)
        self.retargeting = params.target_spacing is not None and params.retarget_window is not None
        require(type(params.difficulty) is int and 0 <= params.difficulty <= (63 if self.retargeting else 16)
                and params.weight_limit > 0
                and params.subsidy > 0 and params.alarm_k >= 1
                and params.alarm_window >= 1 and params.cancel_max_fee >= 0, "invalid chain params")
        for value, minimum, maximum in ((params.target_spacing, 1, 86400 * 365),
                                        (params.retarget_window, 2, 1_000_000)):
            require(value is None or type(value) is int and minimum <= value <= maximum,
                    "invalid retarget timing")
        require(type(params.retarget_factor) is int and 1 <= params.retarget_factor <= 64
                and type(params.min_difficulty) is int and 0 <= params.min_difficulty <= 63
                and type(params.max_future_drift) is int and 0 <= params.max_future_drift <= 86400,
                "invalid retarget bounds")
        require(type(params.tripwire_genesis) is bool, "invalid tripwire genesis flag")
        require(type(params.claim_wait) is int and 1 <= params.claim_wait <= 1_000_000,
                "invalid claim wait")
        if self.retargeting:
            require(params.min_difficulty <= params.difficulty and digest_size(suite) >= 8,
                    "invalid initial proof of work")
        check_issuance(params, digest_size(suite))
        # Dev fund coins keep the genesis suite their lock root was built in, so a later suite
        # switch cannot make them unspendable.
        self.dev_fund_suite = suite
        names = (GENESIS_ALGORITHMS + (TRIPWIRE_ALGORITHMS if params.tripwire_genesis else ())
                 + (TOY_ALGORITHMS if params.allow_toy else ()))
        registry = {name: RegistryEntry(ALGORITHMS[name]) for name in names}
        roots = set()
        for canary in canaries:
            require(isinstance(canary, Canary), "invalid canary")
            check_keys((canary.key,), registry)
            require(canary.key not in roots, "duplicate canary key")
            roots.add(canary.key)
        outputs = (*allocations, *(Output(1, lock_root(suite, (c,))) for c in canaries))
        if outputs:
            check_outputs(outputs, suite)
        committed_params = params
        if all(getattr(params, f.name) == f.default for f in fields(Params)[-7:]):
            committed_params = _legacy(params, _LegacyParams)
        allocation_id = digest(suite, "genesis-coins", committed_params, outputs, canaries)
        self.genesis_outpoints = tuple(Outpoint(allocation_id, i) for i in range(len(allocations)))
        coins = {Outpoint(allocation_id, i): Coin(output, suite)
                 for i, output in enumerate(outputs)}
        authorized = {Outpoint(allocation_id, len(allocations) + i): canary
                      for i, canary in enumerate(canaries)}
        state = WorkingState(suite, 1, registry, coins, canaries=authorized,
                             seen_txids=(allocation_id,)).snapshot()
        genesis_id = digest(suite, "genesis", committed_params, allocation_id, state_commitment(state))
        self.genesis_id = genesis_id
        self.tip = genesis_id
        self._states = OrderedDict(((genesis_id, state),))
        self.snapshot_limit = None
        self._blocks = {}
        self._active = [genesis_id]
        self._work = {genesis_id: 0}
        self._plans = {}
        self._mempool = {}
        self.relay_fee_rate = Fraction(0)
        self.mempool_limit = None
        self.mempool_bytes = 0
        self.exit_reserve_bytes = exit_reserve_bytes
        self.exit_bytes = 0
        self._exits = {}
        self._pool_entries = {}
        self._pool_inputs = {}

    @property
    def state(self):
        return self._state_at(self.tip)

    @property
    def height(self):
        return self._height(self.tip)

    @property
    def blocks(self):
        return tuple(self._blocks[identifier] for identifier in self._active[1:])

    @property
    def mempool(self):
        return tuple(self._mempool.values())

    @property
    def pooled_exits(self):
        return tuple(self._exits.values())

    @property
    def pooled_ordinary(self):
        return tuple(tx for key, tx in self._mempool.items() if key not in self._exits)

    @property
    def exit_limit(self):
        reserve = self.exit_reserve_bytes
        if reserve is None:
            reserve = min(self.DEFAULT_EXIT_RESERVE, self.params.weight_limit)
            if self.mempool_limit is not None:
                reserve = min(reserve, self.mempool_limit // self.EXIT_PRIORITY_DIVISOR)
        return reserve if self.mempool_limit is None else min(reserve, self.mempool_limit)

    def _height(self, identifier):
        return self._blocks[identifier].header.height if identifier in self._blocks else 0

    def _header(self, identifier):
        return self._blocks[identifier].header if identifier != self.genesis_id else None

    def active_id(self, height):
        return self._active[height]

    def chain_score(self, identifier=None):
        identifier = self.tip if identifier is None else identifier
        return self._work[identifier] if self.retargeting else self._height(identifier)

    def median_time(self, parent, lookup):
        times = []
        while parent is not None and len(times) < 11:
            times.append(parent.timestamp)
            parent = lookup(parent.prev_id)
        return sorted(times)[len(times) // 2] if times else -1

    def required_target(self, parent, lookup):
        if parent is None:
            return work_target(self.params.difficulty)
        window = self.params.retarget_window
        if parent.height % window:
            return parent.target
        first = parent
        for _ in range(window - 1):
            first = lookup(first.prev_id)
        return adjusted_target(self.params, parent.target, parent.timestamp - first.timestamp)

    def validate_header(self, header, prev_id, parent, lookup, *, now=None):
        """Check a header without computing or committing a new UTXO state."""
        require(type(header.height) is int and header.prev_id == prev_id
                and header.height == (parent.height + 1 if parent else 1),
                "wrong header linkage or height")
        upgrade = self._plans.get(header.height)
        previous_suite = parent.suite if parent else self.dev_fund_suite
        suite = upgrade.suite if upgrade and upgrade.suite is not None else previous_suite
        version = upgrade.version if upgrade else (parent.version if parent else 1)
        if upgrade is not None:
            require(version <= self.rules_version, "unsupported protocol version")
        require(type(header.version) is int and header.version == version and version <= self.rules_version,
                "wrong or unsupported protocol version")
        require(header.suite == suite, "wrong block suite")
        require(isinstance(header.nonce, bytes) and len(header.nonce) == 8, "invalid nonce")
        require(header.upgrade_hash == digest(suite, "upgrade", upgrade), "wrong upgrade commitment")
        size = digest_size(suite)
        require(all(isinstance(root, bytes) and len(root) == size
                    for root in (header.tx_root, header.state_root)), "invalid header commitment length")
        if previous_suite != suite:
            anchor = header.reanchor
            require(isinstance(anchor, Reanchor) and anchor.old_tip == prev_id
                    and isinstance(anchor.new_utxo_root, bytes) and len(anchor.new_utxo_root) == size,
                    "wrong re-anchor")
        else:
            require(header.reanchor is None, "wrong re-anchor")
        if self.retargeting:
            require(type(header.timestamp) is int and 0 <= header.timestamp <= MAX_TIMESTAMP, "invalid timestamp")
            require(type(header.target) is int and header.target == self.required_target(parent, lookup),
                    "wrong claimed work target")
            require(header.timestamp > self.median_time(parent, lookup), "timestamp must exceed median time")
            identifier = header_id(header)
            require(int.from_bytes(identifier[:8], "big") <= header.target, "insufficient proof of work")
            if now is not None and header.timestamp > int(now * 1000) + self.params.max_future_drift * 1000:
                raise FutureBlock("timestamp too far in the future")
        else:
            require(header.timestamp is None and header.target is None, "unexpected adjustable proof of work")
            identifier = header_id(header)
            require(has_work(identifier, self.params.difficulty), "insufficient proof of work")
        return identifier

    def _lineage(self, identifier):
        blocks = []
        while identifier != self.genesis_id:
            block = self._blocks[identifier]
            blocks.append(block)
            identifier = block.header.prev_id
        return blocks

    def apply_upgrade(self, upgrade: Upgrade):
        """Authorize one exact manifest at the next height; a valid block activates it."""
        height = self.height + 1
        require(height not in self._plans, "upgrade already authorized at this height")
        self._activate(WorkingState.from_snapshot(self.state), upgrade, height, check_support=False)
        self._plans[height] = upgrade

    def _activate(self, state, upgrade, height, *, check_support=True):
        require(isinstance(upgrade, Upgrade), "invalid upgrade")
        require(type(upgrade.version) is int and state.version <= upgrade.version <= state.version + 1,
                "invalid protocol upgrade version")
        if check_support:
            require(upgrade.version <= self.rules_version, "unsupported protocol version")
        for name in upgrade.add_algorithms:
            require(name not in state.registry, "cannot replace a registered algorithm")
            require(upgrade.version >= 2 and name in UPGRADE_ALGORITHMS + TRIPWIRE_ALGORITHMS,
                    "unknown upgrade algorithm")
            state.registry[name] = RegistryEntry(ALGORITHMS[name])
        for name, status in upgrade.raise_statuses:
            require(name in state.registry and type(status) is Status, "invalid status raise")
            require(status >= state.registry[name].status, "status downgrade")
            state.raise_status(name, status)
        canary_keys = {canary.key for canary in state.canaries.values()}
        for canary in upgrade.add_canaries:
            require(isinstance(canary, Canary), "invalid canary")
            check_keys((canary.key,), state.registry)
            require(canary.key not in canary_keys and canary.key not in state.used_ots,
                    "duplicate or used canary key")
            canary_keys.add(canary.key)
        subsidy, dev, pool = subsidy_split(self.params, height)
        require(len(upgrade.add_canaries) < subsidy - dev - pool, "canary funding exceeds subsidy")
        if upgrade.suite is not None:
            check_suite(upgrade.suite, self.params.allow_toy)
            require(not self.retargeting or digest_size(upgrade.suite) >= 8, "work suite is too short")
            require(upgrade.suite != state.suite, "suite switch must change suite")
            state.suite = upgrade.suite
        state.version = upgrade.version

    def _cache_state(self, identifier, snapshot):
        self._states[identifier] = snapshot
        if self.snapshot_limit is not None and len(self._states) > self.snapshot_limit:
            oldest = next(key for key in self._states if key not in (self.genesis_id, self.tip, identifier))
            del self._states[oldest]

    def _state_at(self, identifier):
        if identifier in self._states:
            self._states.move_to_end(identifier)
            return self._states[identifier]
        # Public nodes keep recent snapshots and all validated bodies. Restore an
        # evicted ancestor by replaying only accepted bodies, without rehashing roots.
        cursor = identifier
        reverse = []
        while cursor not in self._states:
            block = self._blocks[cursor]
            reverse.append(block)
            cursor = block.header.prev_id
        state = WorkingState.from_snapshot(self._states[cursor])
        for block in reversed(reverse):
            if block.upgrade is not None:
                self._activate(state, block.upgrade, block.header.height)
            self._apply_body(state, block)
        snapshot = state.snapshot()
        self._cache_state(identifier, snapshot)
        return snapshot

    def _begin(self, prev, height, upgrade):
        require(prev in self._work, "unknown previous block")
        require(height == self._height(prev) + 1, "wrong height")
        require(upgrade == self._plans.get(height), "unauthorized upgrade manifest")
        state = WorkingState.from_snapshot(self._state_at(prev))
        anchor = None
        if upgrade is not None:
            old_suite = state.suite
            self._activate(state, upgrade, height)
            if old_suite != state.suite:
                anchor = Reanchor(prev, utxo_root(state.suite, state))
        return state, anchor

    def _coinbase(self, state, height, fee, miner_lock, canaries):
        # Layout: miner, then the dev fund output while it is due, then new canary outputs.
        # The canary pool share is not an output: credit_canary_pool books it in the ledger.
        subsidy, dev, pool = subsidy_split(self.params, height)
        return Tx((), (
            Output(subsidy - dev - pool + fee - len(canaries), miner_lock),
            *((Output(dev, self.params.dev_fund_lock),) if dev else ()),
            *(Output(1, lock_root(state.suite, (canary,))) for canary in canaries),
        ), coinbase_height=height)

    def _apply_coinbase(self, state, coinbase, height, fee, canaries):
        require(isinstance(coinbase, Tx) and not coinbase.inputs and coinbase.announce is None
                and type(coinbase.coinbase_height) is int
                and coinbase.coinbase_height == height, "invalid coinbase")
        _, dev, _ = subsidy_split(self.params, height)
        dev_index = 1 if dev else None
        outputs = coinbase.outputs
        if dev:
            require(isinstance(outputs, tuple) and len(outputs) > 1
                    and outputs[1] == Output(dev, self.params.dev_fund_lock), "wrong dev fund output")
            outputs = outputs[:1] + outputs[2:]
        check_outputs(outputs, state.suite)
        expected = self._coinbase(state, height, fee, coinbase.outputs[0].lock_root, canaries)
        require(coinbase == expected, "wrong coinbase subsidy or canary allocation")
        identifier = txid(state.suite, coinbase)
        require(identifier not in state.seen_txids, "duplicate coinbase id")
        state.seen_txids.add(identifier)
        first_canary = 2 if dev else 1
        for index, output in enumerate(coinbase.outputs):
            point = Outpoint(identifier, index)
            state.utxos[point] = Coin(output, self.dev_fund_suite if index == dev_index else state.suite)
            if index >= first_canary:
                state.canaries[point] = canaries[index - first_canary]

    def _finish(self, state, height, claims, alarms):
        # Order inside a block: transactions (a claim turns its algorithm's pool, as it stands before
        # this block's credit, into a payout coin plus a capped miner cut), coinbase (new
        # canaries), finish_block (claimed algorithms become BROKEN), and only then the pool share
        # of this block is credited to the algorithms that are still eligible. A claimed algorithm
        # is therefore never credited again, and a canary added this block starts accruing now.
        finish_block(state, self.params, height, claims, alarms)
        credit_canary_pool(state, self.params, height)

    def _apply_transactions(self, state, height, transactions):
        fees, claims, alarms = 0, [], []
        for tx in transactions:
            effect = validate_tx(state, self.params, height, tx)
            apply_effect(state, effect)
            fees += effect.fee
            if self._canary_in_genesis or tx.claims:
                claims.extend(effect.canary_claims)
            alarms.extend(effect.alarms)
        return fees, claims, alarms

    def preflight(self, tx):
        height = self.height + 1
        upgrade = self._plans.get(height)
        state = self.state if upgrade is None else self._begin(self.tip, height, upgrade)[0]
        return validate_tx(state, self.params, height, tx)

    @staticmethod
    def _exit_rank(state, tx):
        entry = tx.inputs[0]
        priority = 3 if isinstance(entry.branch, Veto) else 2 if isinstance(entry.branch, Cancel) else 1
        return priority, state.utxos[entry.outpoint].output.value

    def submit(self, tx):
        encoded = encode(tx)
        size = len(encoded)
        if size >= self.params.weight_limit:
            raise PoolPolicy("transaction exceeds block weight")
        effect = self.preflight(tx)
        identifier = effect.tx_id
        # A wired transaction's txid may be shared by an unrelated transaction an adversary made to
        # match it, so the pool keys it by its full encoding instead.
        pooled_as = encoded if effect.wired else identifier
        if pooled_as in self._mempool:
            return identifier
        rate = Fraction(effect.fee, size)
        minimum_rate = self.relay_fee_rate
        if effect.wired and tx.announce is not None:
            # A valid wired announce still competes at its actual fee rate. Its admission
            # floor cannot require a fee greater than consensus allows it to pay.
            minimum_rate = min(minimum_rate, Fraction(self.params.cancel_max_fee, size))
        if (self.mempool_limit is not None and rate < minimum_rate
                and not (effect.canary_claims or effect.commitments or effect.exit)):
            raise PoolPolicy("fee rate below relay minimum")
        rank = self._exit_rank(self.state, tx) if effect.exit else None
        keys = (*effect.spent, *effect.used_ots)
        victims = {self._pool_inputs[key] for key in keys if key in self._pool_inputs}
        for other in victims:
            old_rate, _, _, old_rank = self._pool_entries[other]
            # A direct replacement still requires a higher class.
            if old_rank and (rank is None or rank[0] <= old_rank[0]):
                raise PoolPolicy("conflicting exit requires a higher exit priority")
            if rank is None and rate <= old_rate:
                raise PoolPolicy("conflicting transaction needs a strictly higher fee rate")
        if rank is not None:
            exit_limit = self.exit_limit
            if size > exit_limit:
                raise PoolPolicy("exit mempool byte limit exceeded")
            excess = self.exit_bytes + size - exit_limit
            excess -= sum(self._pool_entries[other][1] for other in victims if other in self._exits)
            if excess > 0:
                # Take only strictly lower ranks. At a tied victim rank keep older entries first.
                lower = sorted((other for other in reversed(self._exits)
                                if other not in victims and self._pool_entries[other][3] < rank),
                               key=lambda other: self._pool_entries[other][3])
                for other in lower:
                    victims.add(other)
                    excess -= self._pool_entries[other][1]
                    if excess <= 0:
                        break
                if excess > 0:
                    raise PoolPolicy("exit mempool byte limit exceeded")

        if self.mempool_limit is not None:
            if size > self.mempool_limit:
                raise PoolPolicy("transaction exceeds mempool byte limit")
            excess = self.mempool_bytes + size - self.mempool_limit
            excess -= sum(self._pool_entries[other][1] for other in victims)
            if excess > 0:
                ranked = sorted((entry[0], other) for other, entry in self._pool_entries.items()
                                if other not in victims and not entry[3])
                for other_rate, other in ranked:
                    if rank is None and rate <= other_rate:
                        break
                    victims.add(other)
                    excess -= self._pool_entries[other][1]
                    if excess <= 0:
                        break
                if excess > 0:
                    raise PoolPolicy("mempool full at this fee rate")
        elif rank is None:
            # Uncapped in-memory callers may still supply conflicting ordinary template candidates.
            keys = ()
        for other in victims:
            _, old_size, old_keys, old_rank = self._pool_entries.pop(other)
            self.mempool_bytes -= old_size
            if old_rank is not None:
                self.exit_bytes -= old_size
                del self._exits[other]
            del self._mempool[other]
            for key in old_keys:
                del self._pool_inputs[key]
        self._pool_entries[pooled_as] = (rate, size, keys, rank)
        self._pool_inputs.update(dict.fromkeys(keys, pooled_as))
        self.mempool_bytes += size
        if rank is not None:
            self.exit_bytes += size
            self._exits[pooled_as] = tx
        self._mempool[pooled_as] = tx
        return identifier

    @staticmethod
    def pool_key(tx, effect):
        return encode(tx) if effect.wired else effect.tx_id

    def known(self, tx, identifier):
        """Whether tx needs no relay. A wired tx is never known by its txid alone."""
        try:
            effect = self.preflight(tx)
        except Invalid:
            if tx.claims or tx.commitments or tx.final_outputs or any(
                    isinstance(item.branch, Veto) or item.outpoint.txid == SERIAL
                                       for item in tx.inputs if isinstance(item, TxInput)):
                return encode(tx) in self._mempool
            return identifier in self._mempool or identifier in self.state.seen_txids
        return (self.pool_key(tx, effect) in self._mempool
                or (not effect.wired and identifier in self.state.seen_txids))

    def _pick(self, state, header, upgrade, miner_lock, canaries):
        height = header.height
        candidates = []
        for tx in self._mempool.values():
            try:
                effect = validate_tx(state, self.params, height, tx)
            except Invalid:
                continue
            size = len(encode(tx))
            rank = self._exit_rank(state, tx) if effect.exit else None
            candidates.append((Fraction(-effect.fee, size), effect.tx_id, size, tx, rank))
        by_fee = sorted(range(len(candidates)), key=lambda index: candidates[index][:2])
        exits = sorted((index for index, candidate in enumerate(candidates) if candidate[4] is not None),
                       key=lambda index: candidates[index][4], reverse=True)
        priority_limit = self.params.weight_limit // self.EXIT_PRIORITY_DIVISOR
        prioritized = set()
        chosen, size_used, fees = [], 0, 0
        for priority, index in ((enabled, index) for enabled, order in
                                ((True, exits), (False, by_fee)) for index in order):
            _, _, tx_size, tx, _ = candidates[index]
            if index in prioritized or (priority and size_used + tx_size > priority_limit):
                continue
            try:
                effect = validate_tx(state, self.params, height, tx)
            except Invalid:
                continue
            coinbase = self._coinbase(state, height, fees + effect.fee, miner_lock, canaries)
            count = len(chosen) + 2
            weight = (Block(header, (coinbase,), upgrade).weight + size_used + tx_size
                      + len(varint(count)) - len(varint(1)))
            if weight > self.params.weight_limit:
                continue
            apply_effect(state, effect)
            fees += effect.fee
            size_used += tx_size
            chosen.append(tx)
            if priority:
                prioritized.add(index)
        return tuple(chosen)

    def block_template(self, transactions=None, *, parent=None, miner_lock=None, timestamp=None, clock=time):
        prev = self.tip if parent is None else parent
        height = self._height(prev) + 1
        upgrade = self._plans.get(height)
        state, anchor = self._begin(prev, height, upgrade)
        suite = state.suite
        canaries = upgrade.add_canaries if upgrade else ()
        miner_lock = digest(suite, "unclaimed-miner-lock") if miner_lock is None else miner_lock
        blank = bytes(digest_size(suite))
        target = None
        if self.retargeting:
            parent_header = self._header(prev)
            target = self.required_target(parent_header, self._header)
            if timestamp is None:
                timestamp = max(int(clock() * 1000), self.median_time(parent_header, self._header) + 1)
        header = Header(state.version, height, prev, blank, blank, suite,
                        digest(suite, "upgrade", upgrade), anchor, ZERO_NONCE, timestamp, target)
        if transactions is None:
            transactions = self._pick(
                WorkingState.from_snapshot(state.snapshot()), header, upgrade, miner_lock, canaries,
            )
        transactions = tuple(transactions)
        fees, claims, alarms = self._apply_transactions(state, height, transactions)
        coinbase = self._coinbase(state, height, fees, miner_lock, canaries)
        self._apply_coinbase(state, coinbase, height, fees, canaries)
        self._finish(state, height, claims, alarms)
        txs = (coinbase, *transactions)
        header = replace(header, state_root=state_commitment(state),
                         tx_root=merkle_root(suite, "tx-merkle", (wtxid(suite, tx) for tx in txs)))
        block = Block(header, txs, upgrade)
        require(block.weight <= self.params.weight_limit, "block weight exceeded")
        return block

    def make_block(self, transactions=None, *, parent=None, miner_lock=None, timestamp=None):
        template = self.block_template(transactions, parent=parent, miner_lock=miner_lock, timestamp=timestamp)
        block = search_nonce(template, self.params, refresh_time=timestamp is None)
        require(block is not None, "nonce space exhausted or template expired")
        return block

    def add_block(self, block, *, now=None):
        require(isinstance(block, Block) and isinstance(block.header, Header), "invalid block")
        header = block.header
        if header.prev_id not in self._work:
            raise OrphanBlock("unknown previous block")
        require(block.upgrade == self._plans.get(header.height), "unauthorized upgrade manifest")
        identifier = self.validate_header(header, header.prev_id, self._header(header.prev_id), self._header,
                                          now=now)
        if identifier in self._work:
            raise KnownBlock("duplicate block id")
        state, anchor = self._begin(header.prev_id, header.height, block.upgrade)
        require(header.reanchor == anchor, "wrong re-anchor")
        require(block.weight <= self.params.weight_limit, "block weight exceeded")
        self._apply_body(state, block)
        require(header.tx_root == merkle_root(state.suite, "tx-merkle",
                                              (wtxid(state.suite, tx) for tx in block.transactions)),
                "wrong transaction Merkle root")
        require(header.state_root == state_commitment(state), "wrong state commitment")
        self._cache_state(identifier, state.snapshot())
        self._blocks[identifier] = block
        work = target_work(header.target) if self.retargeting else 1 << self.params.difficulty
        self._work[identifier] = self._work[header.prev_id] + work
        if self.chain_score(identifier) > self.chain_score():
            fork = header.prev_id
            branch = [identifier]
            while self._height(fork) >= len(self._active) or self._active[self._height(fork)] != fork:
                branch.append(fork)
                fork = self._blocks[fork].header.prev_id
            self._active[self._height(fork) + 1:] = reversed(branch)
            old_tip = self.tip
            self.tip = identifier
            if self._mempool or fork != old_tip:
                self._rebuild_mempool(old_tip, fork)
        return identifier

    def _apply_body(self, state, block):
        require(isinstance(block.transactions, tuple) and bool(block.transactions), "missing coinbase")
        coinbase, *txs = block.transactions
        height = block.header.height
        fees, claims, alarms = self._apply_transactions(state, height, txs)
        canaries = block.upgrade.add_canaries if block.upgrade else ()
        self._apply_coinbase(state, coinbase, height, fees, canaries)
        self._finish(state, height, claims, alarms)

    def _rebuild_mempool(self, old_tip, fork):
        pending = list(self._mempool.values())
        while old_tip != fork:
            old = self._blocks[old_tip]
            pending.extend(old.transactions[1:])
            old_tip = old.header.prev_id
        self._reset_mempool(pending)

    def _reset_mempool(self, pending):
        self._mempool.clear()
        self._exits.clear()
        self._pool_entries.clear()
        self._pool_inputs.clear()
        self.mempool_bytes = 0
        self.exit_bytes = 0
        for tx in pending:
            try:
                self.submit(tx)
            except Invalid:
                pass

    def mine(self, transactions=None, **kwargs):
        block = self.make_block(transactions, **kwargs)
        self.add_block(block)
        return block


def search_nonce(template, params, *, cancelled=lambda: False, clock=time, refresh_time=True, start=0):
    """Search an immutable template, with no references to mutable node state."""
    header = template.header
    for attempt in range(1 << 64):
        if attempt % 256 == 0:
            if cancelled():
                return None
            if refresh_time and header.target is not None:
                timestamp = max(header.timestamp, int(clock() * 1000))
                if timestamp != header.timestamp:
                    header = replace(header, timestamp=timestamp)
        nonce = (start + attempt) % (1 << 64)
        candidate = replace(header, nonce=nonce.to_bytes(8, "big"))
        identifier = header_id(candidate)
        valid = (has_work(identifier, params.difficulty) if header.target is None
                 else int.from_bytes(identifier[:8], "big") <= header.target)
        if valid:
            block = replace(template, header=candidate)
            return block if block.weight <= params.weight_limit else None
    return None


def held_supply(state):
    """Every unit that exists: unspent coins plus claimable canary pool balances."""
    return (sum(coin.output.value for coin in state.utxos.values())
            + sum(state.canary_pool.values()))


def issued_supply(node, identifier=None):
    """Genesis coins plus every block subsidy on the chain, minus pool shares never issued.
    Fees only move value, so held_supply(state) must equal this at every height."""
    identifier = node.tip if identifier is None else identifier
    genesis = sum(coin.output.value for coin in node._states[node.genesis_id].utxos.values())
    mined = sum(block_subsidy(node.params, height) for height in range(1, node._height(identifier) + 1))
    return genesis + mined - node._state_at(identifier).pool_unissued


def check_supply(node, identifier=None):
    identifier = node.tip if identifier is None else identifier
    held, issued = held_supply(node._state_at(identifier)), issued_supply(node, identifier)
    if held != issued:
        raise AssertionError(f"supply invariant broken: held {held} != issued {issued}")
    return held
