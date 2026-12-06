"""Consensus objects and deterministic UTXO transaction validation."""

from dataclasses import dataclass, replace
from enum import IntEnum
from functools import lru_cache
from types import MappingProxyType

from . import tripwire
from .codec import digest, digest_size, encode, merkle_path, merkle_root, merkle_trace, merkle_verify
from .primitives import ALGORITHMS, ONE_TIME, Algorithm, verify


class Invalid(ValueError):
    """Deterministic rejection of a block, upgrade, or transaction."""


class MissingInput(Invalid):
    """The transaction may be valid on a different tip or after its parent arrives."""


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


class Status(IntEnum):
    ACTIVE = 0
    SUSPECT = 1
    BROKEN = 2


@dataclass(frozen=True)
class RegistryEntry:
    algorithm: Algorithm
    status: Status = Status.ACTIVE


@dataclass(frozen=True, order=True)
class Key:
    alg_id: str
    public: bytes


@dataclass(frozen=True)
class SigAll:
    keys: tuple[Key, ...]
    min_live_families: int = 1
    delay: int = 0
    cancel_keys: tuple[Key, ...] = ()
    cancel_lock: bytes | None = None


@dataclass(frozen=True)
class Finalize:
    outputs_hash: bytes
    mature_height: int


@dataclass(frozen=True)
class Cancel:
    cancel_keys: tuple[Key, ...]
    cancel_lock: bytes
    announce_algs: tuple[str, ...]
    cancel_suite: tuple[str, ...]
    need_live: bool = False


@dataclass(frozen=True)
class Migrate:
    dest_lock: bytes
    trigger_algs: tuple[str, ...]
    trigger_level: Status
    max_fee: int


@dataclass(frozen=True)
class Canary:
    key: Key


@dataclass(frozen=True)
class Guardian:
    members: tuple[tuple[Key, ...], ...]
    threshold: int
    trigger_algs: tuple[str, ...]
    min_broken: int
    delay: int
    veto_keys: tuple[Key, ...] = ()


Branch = SigAll | Finalize | Cancel | Migrate | Canary | Guardian


@dataclass(frozen=True)
class Output:
    value: int
    lock_root: bytes
    # None: a legacy coin. A tuple wires the coin (tripwire vault, docs/07 §2.4): a knock-off moves
    # it to lock root fallback[0] carrying fallback[1:]; () is the last stage, a knock-off freezes it.
    fallback: tuple[bytes, ...] | None = None
    # Wired coins only: the waiting window of any announce, in the clear so that a forged opening
    # cannot pick a shorter one. A paced knock-off uses the next stage's window.
    delay: int = 0
    pace: tuple[tuple[int, int], ...] | None = None
    _added_fields = 3


@dataclass(frozen=True, order=True)
class Outpoint:
    txid: bytes
    index: int


@dataclass(frozen=True)
class Veto:
    """Third consensus-created branch of a wired pending coin. Everything is held by value."""
    parent: Outpoint  # the coin the announce spent
    origin: Output  # that coin's output (lock root + fallback)
    origin_suite: tuple[str, ...]
    version: int  # state.version when the announce was accepted
    opening: bytes  # digest(suite, "opening", branch, path) of the announce input
    keys: tuple[Key, ...]  # live tripwire keys that signed the announce, branch order
    # digest(suite, "branch", branch) of the announce input. With the parent, version, this
    # coin's output and the two fields below it fixes every message the keys signed. (Storing the
    # messages instead is circular: they commit to the pending output, whose root commits to this.)
    branch_hash: bytes
    outputs: tuple[Output, ...]  # exact final outputs


@dataclass(frozen=True)
class Coin:
    output: Output
    lock_suite: tuple[str, ...]
    announce: tuple[Finalize, Cancel] | tuple[Finalize, Cancel, Veto] | None = None
    frozen: bool = False  # a knocked-off last stage; cannot be spent at all
    not_before: int = 0  # height-dependent state, deliberately outside serial_coins()
    _added_fields = 2


@dataclass(frozen=True)
class Witness:
    key_index: int
    signature: bytes


# Evidence: the single witness item of a Veto input. Each one is two different inputs of one hash
# with the same output, or a second announce signed by a one-time key, so a bounded party cannot
# make it up.
@dataclass(frozen=True)
class SlotCollision:
    key_index: int  # into Veto.keys
    slot: int  # 2 * position + bit
    first: bytes
    second: bytes
    payee: bytes | None = None  # lock root for the algorithm's canary pool balance


@dataclass(frozen=True)
class Equivocation:
    key_index: int
    # Another announce of the same parent that this one-time tripwire key also authorizes: either the
    # same signature fits it (equal message bits), or it is fully signed through the same branch.
    tx: "Tx"


@dataclass(frozen=True)
class OpeningCollision:
    branch: Branch  # the opening the announce used
    path: tuple[tuple[bool, bytes], ...]
    level: int  # in codec.merkle_trace, 0 = leaf
    domain: str
    parts: tuple  # a different preimage of that level's digest


Evidence = SlotCollision | Equivocation | OpeningCollision


@dataclass(frozen=True)
class TxInput:
    outpoint: Outpoint
    branch: Branch | Veto
    path: tuple[tuple[bool, bytes], ...] = ()
    witness: tuple[Witness | Evidence, ...] = ()


@dataclass(frozen=True)
class CollisionClaim:
    alg_id: str
    first: bytes
    second: bytes
    payee: bytes | None = None


@dataclass(frozen=True)
class Tx:
    inputs: tuple[TxInput, ...]
    outputs: tuple[Output, ...]
    announce: Finalize | None = None
    coinbase_height: int | None = None
    final_outputs: tuple[Output, ...] = ()  # exact outputs of a wired announce
    claims: tuple[CollisionClaim, ...] = ()
    commitments: tuple[bytes, ...] = ()
    _added_fields = 3


@dataclass(frozen=True)
class Params:
    chain_id: str = "qbtc-research"
    difficulty: int = 5
    weight_limit: int = 4_000_000
    subsidy: int = 50
    alarm_k: int = 3
    alarm_window: int = 20
    cancel_max_fee: int = 10
    allow_toy: bool = False
    # Cancel alarms can be manufactured by anyone who cancels their own announces (experiments
    # F and J7), and SUSPECT freezes spending. So by default alarms are recorded for wallets to
    # read but do not change consensus status; only canary claims do. True restores the old rule.
    alarm_raises_suspect: bool = False
    # Issuance (docs/05 §2–4). Every default keeps the old constant-subsidy chain.
    halving_interval: int | None = None
    tail_subsidy: int = 0
    dev_fund_bps: int = 0
    dev_fund_blocks: int = 0
    dev_fund_lock: bytes | None = None
    canary_pool_bps: int = 0
    canary_weights: tuple[tuple[str, int], ...] = ()
    target_spacing: int | None = None  # seconds; set together with retarget_window
    retarget_window: int | None = None
    retarget_factor: int = 4  # target can move by at most this factor per window
    min_difficulty: int = 0
    max_future_drift: int = 120  # seconds; checked only when receiving live blocks
    tripwire_genesis: bool = False  # register the real tripwire algorithms from block 0
    claim_wait: int = 2
    _added_fields = 1


BPS = 10_000


def check_issuance(params, lock_size):
    split = (params.dev_fund_bps, params.canary_pool_bps)
    # Strictly below 100%: the miner output must stay positive on a block without fees.
    require(all(type(bps) is int and 0 <= bps <= BPS for bps in split) and sum(split) < BPS,
            "invalid issuance split")
    interval = params.halving_interval
    require(interval is None or (type(interval) is int and interval >= 1), "invalid halving interval")
    tail = params.tail_subsidy
    require(type(tail) is int and 0 <= tail <= params.subsidy, "invalid tail subsidy")
    # A halving chain with no tail would reach a zero subsidy and stop mining empty blocks.
    require(interval is None or tail >= 1, "halving requires a positive tail subsidy")
    require(type(params.dev_fund_blocks) is int and params.dev_fund_blocks >= 0,
            "invalid dev fund period")
    if params.dev_fund_bps:
        require(isinstance(params.dev_fund_lock, bytes) and len(params.dev_fund_lock) == lock_size,
                "invalid dev fund lock")
        require(params.dev_fund_blocks >= 1, "invalid dev fund period")
    weights = params.canary_weights
    require(isinstance(weights, tuple) and all(
        isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str)
        and type(item[1]) is int and item[1] >= 1 for item in weights), "invalid canary weights")
    require(len({alg_id for alg_id, _ in weights}) == len(weights), "duplicate canary weight")


def block_subsidy(params, height) -> int:
    """Heights count from 1 (genesis is 0): the first halving_interval mined blocks pay in full."""
    if params.halving_interval is None:
        return params.subsidy
    return max(params.subsidy >> ((height - 1) // params.halving_interval), params.tail_subsidy)


def subsidy_split(params, height):
    """(subsidy, dev share, canary pool share); the miner gets the rest plus all fees."""
    subsidy = block_subsidy(params, height)
    dev = subsidy * params.dev_fund_bps // BPS if 1 <= height <= params.dev_fund_blocks else 0
    return subsidy, dev, subsidy * params.canary_pool_bps // BPS


def credit_canary_pool(state, params, height):
    """Split this block's pool share among algorithms that still have an unclaimed canary and are
    not BROKEN, by weight with integer division. The remainder, or the whole share when there is no
    recipient, is never issued and is counted in pool_unissued so supply accounting stays exact."""
    _, _, pool = subsidy_split(params, height)
    weights = dict(params.canary_weights)
    recipients = sorted({canary.key.alg_id for canary in state.canaries.values()
                         if state.registry[canary.key.alg_id].status != Status.BROKEN})
    total = sum(weights.get(alg_id, 1) for alg_id in recipients)
    credited = 0
    for alg_id in recipients:
        share = pool * weights.get(alg_id, 1) // total
        if share:
            state.canary_pool[alg_id] = state.canary_pool.get(alg_id, 0) + share
            credited += share
    state.pool_unissued += pool - credited


@dataclass(frozen=True)
class Alarm:
    height: int
    owner_lock: bytes
    algorithms: tuple[str, ...]


@dataclass(frozen=True)
class Snapshot:
    suite: tuple[str, ...]
    version: int
    registry: MappingProxyType
    utxos: MappingProxyType
    used_ots: frozenset
    canaries: MappingProxyType
    alarms: tuple[Alarm, ...]
    seen_txids: frozenset
    canary_pool: MappingProxyType = MappingProxyType({})
    pool_unissued: int = 0
    next_serial: int = 0
    claim_commitments: MappingProxyType = MappingProxyType({})


class WorkingState:
    def __init__(self, suite, version, registry, utxos, used_ots=(), canaries=(),
                 alarms=(), seen_txids=(), canary_pool=(), pool_unissued=0, next_serial=0,
                 claim_commitments=()):
        self.suite = suite
        self.version = version
        self.registry = dict(registry)
        self.utxos = dict(utxos)
        self.used_ots = set(used_ots)
        self.canaries = dict(canaries)
        self.alarms = list(alarms)
        self.seen_txids = set(seen_txids)
        self.canary_pool = dict(canary_pool)  # alg_id -> claimable bounty, only positive entries
        self.pool_unissued = pool_unissued
        # Coins created by wired transactions sit at Outpoint(SERIAL, n), n counted here by value,
        # not at (txid, n): a txid is a hash, and an adversary who can collide it could otherwise
        # pre-occupy it (see validate_tx).
        self.next_serial = next_serial
        self.claim_commitments = dict(claim_commitments)

    @classmethod
    def from_snapshot(cls, state):
        return cls(state.suite, state.version, state.registry, state.utxos,
                   state.used_ots, state.canaries, state.alarms, state.seen_txids,
                   state.canary_pool, state.pool_unissued, state.next_serial, state.claim_commitments)

    def snapshot(self):
        return Snapshot(
            self.suite, self.version, MappingProxyType(self.registry.copy()),
            MappingProxyType(self.utxos.copy()), frozenset(self.used_ots),
            MappingProxyType(self.canaries.copy()), tuple(self.alarms),
            frozenset(self.seen_txids), MappingProxyType(self.canary_pool.copy()),
            self.pool_unissued, self.next_serial, MappingProxyType(self.claim_commitments.copy()),
        )

    def raise_status(self, alg_id, status):
        require(alg_id in self.registry, "unknown status algorithm")
        require(type(status) is Status, "invalid status")
        entry = self.registry[alg_id]
        if status > entry.status:
            self.registry[alg_id] = replace(entry, status=status)


def lock_root(suite, branches) -> bytes:
    return merkle_root(suite, "lock", branches)


def lock_path(suite, branches, index):
    return merkle_path(suite, "lock", branches, index)


def txid(suite, tx: Tx) -> bytes:
    stripped = replace(tx, inputs=tuple(replace(item, witness=()) for item in tx.inputs))
    return digest(suite, "tx", stripped)


def wtxid(suite, tx: Tx) -> bytes:
    return digest(suite, "wtx", tx)


def outputs_hash(suite, outputs) -> bytes:
    return digest(suite, "outputs", outputs)


def serial_coins(utxos, outpoints):
    """What a signature over serial outpoints also has to cover. A serial outpoint is a position in
    block order, not a commitment to a coin: a reorg can put another coin of the same owner there,
    and a signature that named only the position would spend it. So the coins are signed by value.
    Other outpoints commit to their coin through the txid; every legacy message is unchanged."""
    return tuple((utxos[point].output, utxos[point].lock_suite) for point in outpoints
                 if point.txid == SERIAL)


def veto_spent(veto):
    """serial_coins() of the announce that a Veto branch was made for."""
    return ((veto.origin, veto.origin_suite),) if veto.parent.txid == SERIAL else ()


def sighash(suite, chain_id, version, tx, index, alg_id, spent=()) -> bytes:
    return signed_digest(suite, chain_id, version, alg_id, index,
                         tuple(item.outpoint for item in tx.inputs),
                         digest(suite, "branch", tx.inputs[index].branch), tx.outputs,
                         tx.announce, tx.final_outputs, spent)


def signed_digest(suite, chain_id, version, alg_id, index, outpoints, branch_hash, outputs,
                  announce, final_outputs, spent=()):
    # A wired announce also signs its commitment and final outputs directly. Otherwise a copy of
    # an honest announce with another `announce` field has the same message, and would pass as an
    # Equivocation that anyone can build.
    wired = (announce, final_outputs) if final_outputs else ()
    # `spent`: see serial_coins. One extra item; the wired pair is two, so the cases stay apart.
    return digest(suite, "sighash", chain_id, version, alg_id, index, outpoints, branch_hash,
                  outputs, *wired, *((spent,) if spent else ()))


@lru_cache(maxsize=8192)
def _utxo_leaf(suite, point, coin):
    return digest(suite, "utxo/leaf", (point, coin))


@lru_cache(maxsize=16384)
def _utxo_parent(suite, left, right):
    return digest(suite, "utxo/odd", left) if right is None else digest(suite, "utxo/node", left, right)


def utxo_root(suite, state) -> bytes:
    # Same ordered tree as codec.merkle_root. Adjacent blocks typically retain
    # almost every leaf and many subtrees, so reuse their hashes during replay.
    level = [_utxo_leaf(suite, point, coin) for point, coin in sorted(state.utxos.items())]
    if not level:
        return digest(suite, "utxo/empty")
    while len(level) > 1:
        level = [_utxo_parent(suite, left, right) for left, right in
                 zip(level[::2], (*level[1::2], None))]
    return level[0]


def state_commitment(state) -> bytes:
    suite = state.suite
    return digest(
        suite, "state", state.version, suite, tuple(sorted(state.registry.items())),
        utxo_root(suite, state), tuple(sorted(state.used_ots)),
        tuple(sorted(state.canaries.items())), tuple(state.alarms),
        tuple(sorted(state.seen_txids)), tuple(sorted(state.canary_pool.items())),
        state.pool_unissued, *((state.next_serial,) if state.next_serial else ()),
        *((tuple(sorted(state.claim_commitments.items())),) if state.claim_commitments else ()),
    )


def check_outputs(outputs, suite):
    require(isinstance(outputs, tuple) and len(outputs) > 0, "no outputs")
    for output in outputs:
        require(isinstance(output, Output), "invalid output")
        require(type(output.value) is int and output.value > 0, "invalid output value")
        check_root(output.lock_root, suite, "invalid output lock length")
        require(output.fallback is None or type(output.fallback) is tuple, "invalid fallback")
        for root in output.fallback or ():
            check_root(root, suite, "invalid fallback lock length")
        if output.fallback is None:
            require(output.delay == 0 and type(output.delay) is int, "delay on an unwired output")
        else:
            require(type(output.delay) is int and output.delay >= WIRED_MIN_DELAY,
                    "wired output requires a delay")
        if output.pace is not None:
            require(output.fallback is not None and type(output.pace) is tuple
                    and len(output.pace) == len(output.fallback)
                    and all(type(pair) is tuple and len(pair) == 2
                            and all(type(count) is int for count in pair)
                            and WIRED_MIN_DELAY <= pair[0] <= MAX_PACE_BLOCKS
                            and 0 <= pair[1] <= MAX_PACE_BLOCKS for pair in output.pace),
                    "invalid pace")


def check_root(root, suite, reason):
    require(isinstance(root, bytes) and len(root) == digest_size(suite), reason)


def check_keys(keys, registry):
    require(isinstance(keys, tuple) and len(keys) > 0, "missing keys")
    require(all(isinstance(key, Key) and isinstance(key.public, bytes) for key in keys),
            "invalid key")
    require(len(set(keys)) == len(keys), "duplicate key")
    for key in keys:
        require(key.alg_id in registry, "unknown key algorithm")
        require(len(key.public) == registry[key.alg_id].algorithm.public_bytes,
                "invalid public key size")


def check_alg_set(alg_ids, registry):
    require(isinstance(alg_ids, tuple) and bool(alg_ids), "empty algorithm set")
    require(len(alg_ids) == len(set(alg_ids)), "duplicate algorithm")
    require(all(alg_id in registry for alg_id in alg_ids), "unknown branch algorithm")


def signature_valid(suite, chain_id, version, tx, index, key, spent, signature):
    return type(signature) is bytes and verify(
        key.alg_id, key.public, sighash(suite, chain_id, version, tx, index, key.alg_id, spent), signature)


def fully_signed(suite, chain_id, version, tx, index, keys, spent):
    """Every key of `keys`, live or not, has a valid signature on input `index` of `tx`. The one
    predicate behind rule 12 (admission of a wired announce) and the fully signed Equivocation
    evidence, so an announce the ledger accepted is always usable as that evidence."""
    provided = {item.key_index: item.signature for item in tx.inputs[index].witness
                if isinstance(item, Witness)}
    return all(signature_valid(suite, chain_id, version, tx, index, key, spent, provided.get(position))
               for position, key in enumerate(keys))


def verify_witness(state, params, tx, index, keys, live_indexes, new_used):
    witness = tx.inputs[index].witness
    require(all(isinstance(item, Witness) for item in witness), "invalid witness")
    indexes = tuple(item.key_index for item in witness)
    require(all(type(i) is int and 0 <= i < len(keys) for i in indexes)
            and indexes == tuple(sorted(set(indexes))), "invalid witness indexes")
    provided = {item.key_index: item.signature for item in witness}
    spent = serial_coins(state.utxos, tuple(item.outpoint for item in tx.inputs))
    for key_index in live_indexes:
        require(key_index in provided, "missing live signature")
        key = keys[key_index]
        require(signature_valid(state.suite, params.chain_id, state.version, tx, index, key, spent,
                                provided[key_index]), "invalid signature")
        if key.alg_id in ONE_TIME:
            require(key not in state.used_ots and key not in new_used, "one-time key reused")
            new_used.add(key)


def live_key_indexes(state, keys):
    return tuple(i for i, key in enumerate(keys)
                 if state.registry[key.alg_id].status != Status.BROKEN
                 and not (key.alg_id in ONE_TIME and key in state.used_ots))


def announce_branches(parent, final, parent_suite, live_indexes):
    cancel = Cancel(
        parent.cancel_keys, parent.cancel_lock,
        tuple(sorted({parent.keys[index].alg_id for index in live_indexes})), parent_suite,
    )
    return final, cancel


WIRED_MIN_DELAY = 2  # see wired-coin rules in validate_tx
MAX_PACE_BLOCKS = 1_000_000
SERIAL = b""  # txid of serial outpoints: never equal to a digest of any suite


def wired_branches(state, point, coin, branch, path, final, final_outputs):
    """(Finalize, Cancel, Veto) of a wired announce of `coin` through SigAll `branch`."""
    indexes = live_key_indexes(state, branch.keys)
    veto = Veto(point, coin.output, coin.lock_suite, state.version,
                digest(state.suite, "opening", branch, path),
                tuple(branch.keys[i] for i in indexes if branch.keys[i].alg_id in tripwire.ALGORITHMS),
                digest(state.suite, "branch", branch), final_outputs)
    return (*announce_branches(branch, final, coin.lock_suite, indexes), veto)


def knock_output(origin, value):
    if not origin.fallback:
        return replace(origin, value=value)
    delay, pace = origin.delay, None
    if origin.pace is not None:
        delay, pace = origin.pace[0][0], origin.pace[1:]
    return Output(value, origin.fallback[0], origin.fallback[1:], delay, pace)


def knock(tx, value, origin, suite, cap, height):
    """Where a knocked-off wired coin goes, whoever knocks it and with whatever evidence: the next
    lock its owner wrote in the clear on the coin, or frozen in place after the last one.
    Returns (suite, frozen, not_before) of the new coin."""
    require(len(tx.inputs) == 1, "branch requires exactly one input")
    require(len(tx.outputs) == 1, "branch requires exactly one output")
    output = tx.outputs[0]
    require(0 <= value - output.value <= cap, "fee outside cap")
    require(output == knock_output(origin, output.value), "wrong destination")
    not_before = height + origin.pace[0][1] if origin.pace else 0
    return suite, not origin.fallback, not_before


def veto_evidence(state, params, coin, veto, witness):
    """Accept a Veto input's witness or reject it. Returns the evidence (None: voided announce)."""
    if not witness:
        require(any(state.registry[key.alg_id].status == Status.BROKEN for key in veto.keys),
                "invalid veto evidence")
        return None
    require(len(witness) == 1, "invalid veto evidence")
    evidence = witness[0]
    try:
        holds = evidence_holds(params, coin, veto, evidence)
    except TypeError:  # a value codec.encode refuses, inside wire-decoded evidence
        holds = False
    require(holds, "invalid veto evidence")
    if isinstance(evidence, SlotCollision) and evidence.payee is not None:
        check_root(evidence.payee, state.suite, "invalid veto payee")
    return evidence


def evidence_holds(params, coin, veto, evidence):
    if isinstance(evidence, (SlotCollision, Equivocation)):
        index = evidence.key_index
        if not (type(index) is int and 0 <= index < len(veto.keys)):
            return False
        key = veto.keys[index]
    if isinstance(evidence, SlotCollision):
        a, b, slot = evidence.first, evidence.second, evidence.slot
        width = tripwire.ALGORITHMS[key.alg_id].secret_bytes
        return (type(slot) is int and 0 <= slot < 2 * tripwire.ALGORITHMS[key.alg_id].positions
                and type(a) is bytes and type(b) is bytes and len(a) == len(b) == width and a != b
                and tripwire.slot_hash(key.alg_id, a) == tripwire.slot_hash(key.alg_id, b)
                == tripwire.public_slot(key.alg_id, key.public, slot))
    if isinstance(evidence, Equivocation):
        alt = evidence.tx
        if not (isinstance(alt, Tx) and type(alt.inputs) is tuple and len(alt.inputs) == 1
                and isinstance(alt.inputs[0], TxInput) and isinstance(alt.inputs[0].outpoint, Outpoint)
                and type(alt.outputs) is tuple and len(alt.outputs) == 1):
            return False
        same_parent = alt.inputs[0].outpoint == veto.parent
        spent = veto_spent(veto)
        signed = signed_digest(coin.lock_suite, params.chain_id, veto.version, key.alg_id, 0,
                               (veto.parent,), veto.branch_hash, (coin.output,), coin.announce[0],
                               veto.outputs, spent)
        other = sighash(coin.lock_suite, params.chain_id, veto.version, alt, 0, key.alg_id, spent)
        if (encode((alt.outputs[0], alt.announce, alt.final_outputs))
                == encode((coin.output, coin.announce[0], veto.outputs))):
            return False
        if same_parent and tripwire.bits(key.alg_id, other) == tripwire.bits(key.alg_id, signed):
            return True
        # The key is one-time. Once its owner's signature is public, an unbounded forger needs new
        # preimages only where its message bits differ, and may differ in one position that no
        # partial watcher holds. A second fully signed announce through the same branch is evidence
        # whatever the bits are. Every key of the branch must have signed it, not the tripwire key
        # alone: a watcher knows both values at its positions and can piece together a tripwire
        # signature for a message that differs from the owner's only there.
        # The other announce may name another serial number: a reorg renumbers the coin while a
        # signature published on the old history stays public, and the message binds the coin by
        # value (`spent`), which is checked here against this pending coin's origin.
        branch, witness = alt.inputs[0].branch, alt.inputs[0].witness
        if not (same_parent or alt.inputs[0].outpoint.txid == SERIAL == veto.parent.txid):
            return False
        if not (isinstance(branch, SigAll) and type(witness) is tuple
                and digest(coin.lock_suite, "branch", branch) == veto.branch_hash
                and type(branch.keys) is tuple and key in branch.keys
                and all(isinstance(item, Key) and item.alg_id in ALGORITHMS for item in branch.keys)):
            return False
        return fully_signed(coin.lock_suite, params.chain_id, veto.version, alt, 0, branch.keys, spent)
    if isinstance(evidence, OpeningCollision):
        if digest(coin.lock_suite, "opening", evidence.branch, evidence.path) != veto.opening:
            return False
        trace = merkle_trace(veto.origin_suite, "lock", evidence.branch, evidence.path)
        level, domain, parts = evidence.level, evidence.domain, evidence.parts
        if trace is None or trace[-1][2] != veto.origin.lock_root:
            return False
        # Compared as hash inputs, not as Python values: two encodings that differ are what a
        # collision is.
        return (type(level) is int and 0 <= level < len(trace)
                and domain in ("lock/leaf", "lock/node", "lock/odd") and type(parts) is tuple
                and digest(veto.origin_suite, domain, *parts) == trace[level][2]
                and encode((domain, parts)) != encode(trace[level][:2]))
    return False


def guardian_keys(branch):
    return tuple(key for member in branch.members for key in member)


def guardian_members(state, branch, signed):
    """Split members into approving ones and ones that signed only part of their live keys."""
    keys = guardian_keys(branch)
    live = set(live_key_indexes(state, keys))
    approving, incomplete, offset = [], [], 0
    for member in branch.members:
        member_live = tuple(i for i in range(offset, offset + len(member)) if i in live)
        provided = tuple(i for i in member_live if i in signed)
        offset += len(member)
        if provided and provided != member_live:
            incomplete.append(member_live)
        elif provided and any(state.registry[keys[i].alg_id].status == Status.ACTIVE
                              for i in member_live):
            approving.append(member_live)
    return tuple(approving), tuple(incomplete)


def guardian_cancel(branch, origin_root, origin_suite, approving):
    keys = guardian_keys(branch)
    algs = tuple(sorted({keys[i].alg_id for member in approving for i in member}))
    return Cancel(branch.veto_keys, origin_root, algs, origin_suite, True)


def check_guardian(state, branch):
    members = branch.members
    require(isinstance(members, tuple) and bool(members)
            and all(isinstance(member, tuple) and bool(member) for member in members),
            "invalid guardian members")
    for member in members:
        check_keys(member, state.registry)
        families = {state.registry[key.alg_id].algorithm.family for key in member}
        require(len(families) == len(member), "guardian keys share a family")
    keys = guardian_keys(branch)
    require(len(set(keys)) == len(keys), "duplicate key")
    require(type(branch.threshold) is int and 1 <= branch.threshold <= len(members),
            "invalid guardian threshold")
    require(type(branch.delay) is int and branch.delay >= 1, "guardian branch requires a delay")
    require(isinstance(branch.trigger_algs, tuple) and type(branch.min_broken) is int
            and 0 <= branch.min_broken <= len(branch.trigger_algs), "invalid guardian trigger")
    if branch.trigger_algs:
        check_alg_set(branch.trigger_algs, state.registry)
    if branch.veto_keys != ():
        check_keys(branch.veto_keys, state.registry)
    # Only canary-proven BROKEN counts; SUSPECT can be manufactured cheaply (experiment F).
    broken = sum(state.registry[alg_id].status == Status.BROKEN for alg_id in branch.trigger_algs)
    require(broken >= branch.min_broken, "guardian trigger inactive")


def check_announce_shape(params, tx, coin):
    require(len(tx.inputs) == 1, "announce requires exactly one input")
    require(len(tx.outputs) == 1, "announce requires exactly one output")
    # A forged announce must not be able to burn the coin as miner fee before the
    # watchtower can cancel: the announce fee is capped like CANCEL and MIGRATE fees.
    require(0 <= coin.output.value - tx.outputs[0].value <= params.cancel_max_fee,
            "announce fee outside cap")


def announce_final(state, height, tx, delay):
    final = tx.announce
    require(isinstance(final, Finalize), "missing announce commitment")
    check_root(final.outputs_hash, state.suite, "invalid final outputs hash")
    require(type(final.mature_height) is int
            and final.mature_height >= height + delay, "announce maturity too early")
    return final


def bounded_payment(tx, input_value, dest, cap):
    require(len(tx.inputs) == 1, "branch requires exactly one input")
    require(len(tx.outputs) == 1, "branch requires exactly one output")
    output = tx.outputs[0]
    require(output.lock_root == dest, "wrong destination")
    fee = input_value - output.value
    require(0 <= fee <= cap, "fee outside cap")


@dataclass
class TxEffect:
    tx_id: bytes
    spent: tuple[Outpoint, ...]
    outputs: tuple[Coin, ...]
    fee: int
    used_ots: set
    canary_claims: tuple[str, ...]
    alarms: tuple[Alarm, ...]
    pool_taken: tuple[str, ...] = ()
    # A wired transaction (it spends a wired coin or a wired pending coin; always one input) is not
    # identified by its txid: it skips the duplicate-id rule and its coins get serial outpoints.
    wired: bool = False
    points: tuple[Outpoint, ...] = ()  # where `outputs` go; () means (tx_id, index)
    # A wired exit: a knock-off (Veto, Cancel or Migrate of a wired coin) or the Finalize of a wired
    # pending coin. Relay policy does not price these out; a wired announce still pays its way.
    exit: bool = False
    commitments: tuple[bytes, ...] = ()
    height: int = 0


def claim_commitment(suite, claim):
    return digest(suite, "claim", claim.alg_id, claim.first, claim.second, claim.payee)


def claim_is_mature(state, params, height, claim):
    recorded = state.claim_commitments.get(claim_commitment(state.suite, claim))
    return recorded is not None and height - recorded >= params.claim_wait


def validate_report(state, params, height, tx):
    """Inputless collision reports and commitments. Any payout comes only from the pool."""
    require(type(tx.inputs) is tuple and not tx.inputs and type(tx.outputs) is tuple
            and not tx.outputs and tx.announce is None and type(tx.final_outputs) is tuple
            and not tx.final_outputs, "invalid claim transaction shape")
    for commitment in tx.commitments:
        check_root(commitment, state.suite, "invalid claim commitment")
    require(len(set(tx.commitments)) == len(tx.commitments), "duplicate claim commitment")
    commitments = tuple(value for value in tx.commitments if value not in state.claim_commitments)
    require(tx.claims or commitments, "claim commitment already recorded")
    algorithms, pooled, coins = set(), [], []
    fees = 0
    for claim in tx.claims:
        require(isinstance(claim, CollisionClaim) and type(claim.alg_id) is str,
                "invalid collision claim")
        alg_id = claim.alg_id
        require(alg_id in state.registry and alg_id in tripwire.ALGORITHMS,
                "unknown claim algorithm")
        require(alg_id not in algorithms, "duplicate claim algorithm")
        require(tripwire.is_collision(claim), "invalid collision claim")
        algorithms.add(alg_id)
        if claim.payee is not None:
            check_root(claim.payee, state.suite, "invalid claim payee")
        takes_pool = (claim.payee is not None and state.canary_pool.get(alg_id, 0) > 0
                      and claim_is_mature(state, params, height, claim))
        require(state.registry[alg_id].status != Status.BROKEN or takes_pool,
                "claim algorithm already broken")
        if takes_pool:
            pooled.append(alg_id)
            payout, cut = pool_payout(state, params, (alg_id,))
            fees += cut
            if payout:
                coins.append(Coin(Output(payout, claim.payee), state.suite))
    points = tuple(Outpoint(SERIAL, state.next_serial + i) for i in range(len(coins)))
    return TxEffect(txid(state.suite, tx), (), tuple(coins), fees, set(), tuple(sorted(algorithms)),
                    (), tuple(pooled), wired=True, points=points, commitments=commitments, height=height)


def validate_tx(state, params, height, tx: Tx) -> TxEffect:
    require(isinstance(tx, Tx) and tx.coinbase_height is None, "unexpected coinbase")
    require(type(tx.claims) is tuple and type(tx.commitments) is tuple, "invalid claim fields")
    if tx.claims or tx.commitments:
        return validate_report(state, params, height, tx)
    require(isinstance(tx.inputs, tuple) and bool(tx.inputs), "no inputs")
    require(all(isinstance(item, TxInput) for item in tx.inputs), "invalid input")
    require(type(tx.outputs) is tuple and bool(tx.outputs), "no outputs")
    require(all(isinstance(o, Output) and type(o.value) is int and o.value > 0
                for o in tx.outputs), "invalid output value")
    outpoints = tuple(item.outpoint for item in tx.inputs)
    require(len(set(outpoints)) == len(outpoints), "duplicate input")
    if any(point not in state.utxos for point in outpoints):
        raise MissingInput("missing input")
    require(type(tx.final_outputs) is tuple, "invalid final outputs")
    new_used = set()
    claims, alarms, pooled = [], [], []
    input_value = 0
    output_suite = state.suite
    new_announce = None
    frozen = False
    not_before = 0
    payee = None
    wired_tx = False
    for index, item in enumerate(tx.inputs):
        coin = state.utxos[item.outpoint]
        require(not coin.frozen, "coin frozen")
        input_value += coin.output.value
        branch = item.branch
        require(isinstance(branch, (SigAll, Finalize, Cancel, Migrate, Canary, Guardian, Veto)),
                "unknown branch")
        # Wired rules (docs/07 §2.4). The adversary may open a fake branch under any lock root, so
        # nothing below takes a destination from an opening: a wired coin only ever moves to the
        # final outputs its announce fixed by value, or along the fallback chain on the coin.
        wired = coin.output.fallback is not None
        vetoed = coin.announce is not None and len(coin.announce) == 3
        wired_tx = wired_tx or wired or vetoed
        if wired:
            require(not isinstance(branch, (Guardian, Canary)), "not supported on a wired coin")
        if vetoed:
            # Its lock root is only a hash: accept nothing but the three branches held by value.
            require(isinstance(branch, (Finalize, Cancel, Veto)), "not a consensus-created announce")
        require(isinstance(item.path, tuple) and
                merkle_verify(coin.lock_suite, "lock", branch, item.path, coin.output.lock_root),
                "invalid Merkle proof")
        registered = state.canaries.get(item.outpoint)
        require(registered is None or branch == registered, "registered canary branch mismatch")
        if isinstance(branch, SigAll):
            check_keys(branch.keys, state.registry)
            indexes = live_key_indexes(state, branch.keys)
            if wired:
                require(height >= coin.not_before, "coin cooling")
                # A forged opening picks its own branch.delay; the window that counts is the one
                # written on the coin (Output.delay, checked below), never shorter than this.
                require(type(branch.delay) is int and branch.delay >= WIRED_MIN_DELAY,
                        "wired coin requires a delay")
                require(any(branch.keys[i].alg_id in tripwire.ALGORITHMS for i in indexes),
                        "tripwire unavailable")
            counted = {
                state.registry[branch.keys[i].alg_id].algorithm.family for i in indexes
                if state.registry[branch.keys[i].alg_id].status == Status.ACTIVE
            }
            require(type(branch.min_live_families) is int and branch.min_live_families >= 1,
                    "invalid live family threshold")
            require(len(counted) >= branch.min_live_families, "branch frozen")
            require(type(branch.delay) is int and branch.delay >= 0, "invalid delay")
            verify_witness(state, params, tx, index, branch.keys, indexes, new_used)
            if wired:
                # Rule 12. Every key of the branch signs, live or not; a broken key's signature
                # counts toward nothing above, but without it the owner's announce would not be
                # evidence against a competing one (fully signed Equivocation), and a party holding
                # most tripwire positions could piece together an announce of its own. A one-time key
                # already spent would need a second signature from the owner: the stage cannot
                # announce (docs/07 §2.4 rule 12; its Migrate still works when triggered).
                for position, key in enumerate(branch.keys):
                    if position not in indexes and key.alg_id in ONE_TIME:
                        require(key not in state.used_ots and key not in new_used, "one-time key reused")
                        new_used.add(key)
                require(fully_signed(state.suite, params.chain_id, state.version, tx, index, branch.keys,
                                     serial_coins(state.utxos, outpoints)), "missing branch signature")
            if branch.delay:
                check_announce_shape(params, tx, coin)
                check_keys(branch.cancel_keys, state.registry)
                check_root(branch.cancel_lock, coin.lock_suite, "invalid cancel lock")
                final = announce_final(state, height, tx,
                                       max(branch.delay, coin.output.delay) if wired else branch.delay)
                new_announce = announce_branches(branch, final, coin.lock_suite, indexes)
                if wired:
                    require(tx.outputs[0].fallback is None, "pending output must be unwired")
                    require(bool(tx.final_outputs), "missing final outputs")
                    check_outputs(tx.final_outputs, state.suite)
                    require(final.outputs_hash == outputs_hash(state.suite, tx.final_outputs),
                            "final outputs mismatch")
                    # Otherwise the announce is accepted and can never be finalized (formal/T7.md).
                    require(sum(output.value for output in tx.final_outputs) <= tx.outputs[0].value,
                            "final outputs exceed the pending coin")
                    new_announce = wired_branches(state, item.outpoint, coin, branch, item.path,
                                                  final, tx.final_outputs)
                require(tx.outputs[0].lock_root == lock_root(state.suite, new_announce),
                        "wrong announce lock")
        elif isinstance(branch, Guardian):
            check_guardian(state, branch)
            keys = guardian_keys(branch)
            live = live_key_indexes(state, keys)
            signed = tuple(entry.key_index for entry in item.witness
                           if isinstance(entry, Witness))
            # A signature on a broken or spent one-time key is never part of an approval.
            require(all(i in live for i in signed), "invalid witness indexes")
            verify_witness(state, params, tx, index, keys, signed, new_used)
            approving, incomplete = guardian_members(state, branch, set(signed))
            require(not incomplete, "incomplete guardian signature")
            require(len(approving) >= branch.threshold, "guardian threshold not met")
            check_announce_shape(params, tx, coin)
            final = announce_final(state, height, tx, branch.delay)
            cancel = guardian_cancel(branch, coin.output.lock_root, coin.lock_suite, approving)
            new_announce = (final, cancel)
            require(tx.outputs[0].lock_root == lock_root(state.suite, new_announce),
                    "wrong announce lock")
        elif isinstance(branch, Finalize):
            require(len(tx.inputs) == 1, "branch requires exactly one input")
            require(coin.announce is not None and branch == coin.announce[0],
                    "not a consensus-created announce")
            require(not item.witness, "unexpected witness")
            require(height >= branch.mature_height, "finalize immature")
            require(outputs_hash(coin.lock_suite, tx.outputs) == branch.outputs_hash,
                    "finalize outputs mismatch")
            require(not vetoed or tx.outputs == coin.announce[2].outputs, "finalize outputs mismatch")
            output_suite = coin.lock_suite
        elif isinstance(branch, Cancel):
            require(coin.announce is not None and branch == coin.announce[1],
                    "not a consensus-created announce")
            if vetoed:  # the branch's cancel_lock came from an opening: ignored
                veto = coin.announce[2]
                output_suite, frozen, not_before = knock(
                    tx, coin.output.value, veto.origin, veto.origin_suite, params.cancel_max_fee, height)
            else:
                bounded_payment(tx, coin.output.value, branch.cancel_lock, params.cancel_max_fee)
                output_suite = branch.cancel_suite
            cancel_live = live_key_indexes(state, branch.cancel_keys)
            require(not vetoed or bool(cancel_live), "cancel unavailable")
            require(not branch.need_live or bool(cancel_live), "veto unavailable")
            verify_witness(state, params, tx, index, branch.cancel_keys, cancel_live, new_used)
            alarms.append(Alarm(height, branch.cancel_lock, branch.announce_algs))
        elif isinstance(branch, Veto):
            require(vetoed and branch == coin.announce[2], "not a consensus-created announce")
            output_suite, frozen, not_before = knock(
                tx, coin.output.value, branch.origin, branch.origin_suite, params.cancel_max_fee, height)
            evidence = veto_evidence(state, params, coin, branch, item.witness)
            if isinstance(evidence, SlotCollision):
                # A tripwire collision is a canary claim that nobody had to plant.
                alg_id = branch.keys[evidence.key_index].alg_id
                claims.append(alg_id)
                if evidence.payee is not None and alg_id not in pooled:
                    pooled.append(alg_id)
                    payee = (evidence.payee, state.suite)
        elif isinstance(branch, Migrate):
            require(type(branch.max_fee) is int and branch.max_fee >= 0, "invalid migration fee cap")
            if wired:  # the branch's dest_lock came from an opening: ignored
                require(bool(coin.output.fallback), "no fallback stage")
                output_suite, frozen, not_before = knock(
                    tx, coin.output.value, coin.output, coin.lock_suite,
                    min(branch.max_fee, params.cancel_max_fee), height)
            else:
                bounded_payment(tx, coin.output.value, branch.dest_lock, branch.max_fee)
                output_suite = coin.lock_suite
            require(not item.witness, "unexpected witness")
            check_alg_set(branch.trigger_algs, state.registry)
            require(type(branch.trigger_level) is Status
                    and branch.trigger_level in (Status.SUSPECT, Status.BROKEN), "invalid trigger level")
            require(any(state.registry[alg_id].status >= branch.trigger_level
                        for alg_id in branch.trigger_algs), "migration trigger inactive")
        else:
            require(registered == branch, "unauthorized canary")
            verify_witness(state, params, tx, index, (branch.key,), (0,), new_used)
            alg_id = branch.key.alg_id
            claims.append(alg_id)
            # The first claim of an algorithm takes its whole pool balance: within one tx it is
            # counted once, and apply_effect deletes the entry, so a later claim of a second canary
            # of the same algorithm (same block or later) gets only that canary's coin.
            if alg_id not in pooled:
                pooled.append(alg_id)
    require((tx.announce is None) == (new_announce is None), "unexpected announce commitment")
    require(not tx.final_outputs or (new_announce is not None and len(new_announce) == 3),
            "unexpected final outputs")
    check_outputs(tx.outputs, output_suite)
    fee = input_value - sum(output.value for output in tx.outputs)
    require(fee >= 0, "output value exceeds inputs")
    identifier = txid(state.suite, tx)
    # A wired transaction consumes its single input, so it cannot be replayed; and its txid is a
    # hash an adversary may have pre-occupied with some other transaction. So it is exempt.
    require(wired_tx or identifier not in state.seen_txids, "duplicate transaction id")
    coins = tuple(Coin(output, output_suite, new_announce, frozen, not_before) for output in tx.outputs)
    payout, cut = pool_payout(state, params, pooled)
    if payout:
        # Only a Canary branch or a SlotCollision veto fills `pooled`. The payout is one extra coin
        # after the real outputs, at index len(tx.outputs), so it can never collide with an output
        # the tx signed for. It is a legacy (unwired) coin.
        root, suite = payee or (tx.outputs[0].lock_root, output_suite)
        coins += (Coin(Output(payout, root), suite),)
    points = (tuple(Outpoint(SERIAL, state.next_serial + i) for i in range(len(coins)))
              if wired_tx else ())
    return TxEffect(identifier, outpoints, coins, fee + cut, new_used, tuple(claims), tuple(alarms),
                    tuple(pooled), wired_tx, points, wired_tx and new_announce is None)


def pool_payout(state, params, alg_ids):
    """Payout is decided when the claim is applied, from the balance at that moment (this block's
    own pool credit comes after all transactions). The miner's cut is capped and does not grow with
    waiting, so delaying a claim never pays the miner more; the claimer gets all later growth."""
    payout = cut = 0
    for alg_id in alg_ids:
        balance = state.canary_pool.get(alg_id, 0)
        taken = min(balance, params.cancel_max_fee)
        payout += balance - taken
        cut += taken
    return payout, cut


def apply_effect(state, effect):
    for point in effect.spent:
        del state.utxos[point]
        state.canaries.pop(point, None)
    for alg_id in effect.pool_taken:
        state.canary_pool.pop(alg_id, None)
    for index, coin in enumerate(effect.outputs):
        state.utxos[effect.points[index] if effect.wired else Outpoint(effect.tx_id, index)] = coin
    if effect.wired:
        state.next_serial += len(effect.outputs)
    else:
        state.seen_txids.add(effect.tx_id)
    state.used_ots.update(effect.used_ots)
    for commitment in effect.commitments:
        state.claim_commitments.setdefault(commitment, effect.height)


def finish_block(state, params, height, claims, alarms):
    for alg_id in claims:
        entry = state.registry[alg_id].algorithm
        state.raise_status(alg_id, Status.BROKEN)
        for other, candidate in state.registry.items():
            if (other != alg_id and candidate.algorithm.family == entry.family
                    or other in entry.guards):
                state.raise_status(other, Status.SUSPECT)
    state.alarms = [alarm for alarm in (*state.alarms, *alarms)
                    if height - alarm.height < params.alarm_window]
    if not params.alarm_raises_suspect:
        return
    owners_by_set = {}
    for alarm in state.alarms:
        if not alarm.algorithms:
            continue
        owners_by_set.setdefault(alarm.algorithms, set()).add(alarm.owner_lock)
    for algorithms, owners in owners_by_set.items():
        if len(owners) >= params.alarm_k:
            for alg_id in algorithms:
                state.raise_status(alg_id, Status.SUSPECT)
