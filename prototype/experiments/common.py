"""Synthetic funding, public-key exposure, and measurement helpers."""

from dataclasses import dataclass
from pathlib import Path
import json

from prototype.chain import Node
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import (
    Cancel, Canary, Guardian, Invalid, Key, Params, SigAll, Status, guardian_keys, live_key_indexes,
)
from prototype.primitives import ALGORITHMS, EC_ID, generate
from prototype.wallet import Lock, Wallet, Watchtower, announce, first_output, immediate, migrate

RESULTS = Path(__file__).resolve().parents[1] / "results"
VALUE = 1000
LATTICE = "ml-dsa-44"
SHA2 = "slh-dsa-sha2-128s"
SHAKE = "slh-dsa-shake-128s"
POLICIES = ("single", "hybrid-ec-lattice", "hybrid-lattice-hash", "ratchet_vault")
OUTCOMES = ("stolen", "frozen", "safe_and_spendable", "fees")


class BreakOracle:
    def __init__(self):
        self._keys = {}
        self._exposed = set()
        self._capabilities = {}

    def register(self, key, secret):
        if not ALGORITHMS[key.alg_id].family.startswith("TOY"):  # toys are broken for real
            self._keys[key] = secret

    def make_canary(self, alg_id):
        public, secret = generate(alg_id)
        key = Key(alg_id, public)
        self.register(key, secret)
        self._exposed.add(key)
        return Canary(key)

    def declare(self, adversary, *algorithms_or_families):
        self._capabilities.setdefault(adversary, set()).update(algorithms_or_families)

    def secret(self, adversary, key):
        capabilities = self._capabilities.get(adversary, ())
        family = ALGORITHMS[key.alg_id].family
        if family.startswith("TOY") or key not in self._exposed:
            return None
        if key.alg_id in capabilities or family in capabilities:
            return self._keys.get(key)
        return None

    def publish(self, lock):
        for branch in lock.branches:
            self._exposed.update(branch_keys(branch))

    def expose(self, keys):
        self._exposed.update(keys)

    def observe(self, node):
        for block in node.blocks:
            for tx in block.transactions:
                for item in tx.inputs:
                    self._exposed.update(branch_keys(item.branch))


def branch_keys(branch):
    if isinstance(branch, SigAll):
        return (*branch.keys, *branch.cancel_keys)
    if isinstance(branch, Cancel):
        return branch.cancel_keys
    if isinstance(branch, Canary):
        return (branch.key,)
    if isinstance(branch, Guardian):
        return (*guardian_keys(branch), *branch.veto_keys)
    return ()


@dataclass
class Case:
    policy: str
    online: bool
    exposed: bool
    wallet: Wallet
    lock: Lock
    vault: object = None
    point: object = None
    value: int = VALUE
    stolen: bool = False

    def update(self, node, tx, lock, *, stolen=False):
        self.point = first_output(node.state.suite, tx)
        self.value = tx.outputs[0].value
        self.lock = lock
        self.stolen = stolen


def population(oracle, expected_canaries=(), *, single_alg=LATTICE, suite=DEFAULT_SUITE,
               extra_cohort=False, params=None, migrate_trigger=Status.BROKEN):
    roles = ((True, True), (True, False), (False, True), (False, False))
    if extra_cohort:
        roles += ((True, True), (False, False))
    cases = []
    for name in POLICIES:
        for online, exposed in roles:
            wallet = Wallet(oracle.register)
            vault = None
            if name == "single":
                lock = wallet.single(suite, single_alg)
            elif name == "hybrid-ec-lattice":
                lock = wallet.hybrid(suite, EC_ID, LATTICE)
            elif name == "hybrid-lattice-hash":
                lock = wallet.hybrid(suite, LATTICE, SHA2)
            else:
                vault = wallet.ratchet_vault(suite, migrate_trigger=migrate_trigger)
                lock = vault.lock
            if exposed:
                oracle.publish(lock)
            cases.append(Case(name, online, exposed, wallet, lock, vault=vault))
    canaries = tuple(oracle.make_canary(name) for name in expected_canaries)
    node = Node(params or Params(), suite=suite,
                allocations=tuple(case.lock.output(VALUE) for case in cases), canaries=canaries)
    for case, point in zip(cases, node.genesis_outpoints):
        case.point = point
    return node, cases


def canary_claims(node, oracle, adversary, recipient, algorithms):
    return tuple(
        immediate(node, point, Lock(node.state.utxos[point].lock_suite, (canary,)),
                  (recipient.output(node.state.utxos[point].output.value),),
                  lambda key: oracle.secret(adversary, key))
        for point, canary in node.state.canaries.items() if canary.key.alg_id in algorithms
    )


def try_tx(node, tx):
    try:
        node.preflight(tx)
    except Invalid as error:
        return str(error)
    return "accepted"


def wallet_ability(node, case):
    coin = node.state.utxos[case.point]
    recipient = case.wallet.single(node.state.suite)
    outputs = (recipient.output(coin.output.value - 1),)
    for index, branch in enumerate(case.lock.branches):
        if isinstance(branch, SigAll):
            counted = {
                ALGORITHMS[branch.keys[index].alg_id].family
                for index in live_key_indexes(node.state, branch.keys)
                if node.state.registry[branch.keys[index].alg_id].status == Status.ACTIVE
            }
            if len(counted) < branch.min_live_families:
                continue
            if branch.delay:
                tx, _ = announce(node, case.point, case.lock, outputs, case.wallet.secret)
            else:
                tx = immediate(node, case.point, case.lock, outputs, case.wallet.secret,
                               branch_index=index)
            if try_tx(node, tx) == "accepted":
                return True
        elif index == 2:
            if try_tx(node, migrate(node, case.point, case.lock)) == "accepted":
                return True
    return False


def outcome_table(node, cases):
    tables = {}
    for case in cases:
        row = tables.setdefault(case.policy, {"initial_value": 0, "wallets": 0,
                                               **{key: 0 for key in OUTCOMES}})
        row["initial_value"] += VALUE
        row["wallets"] += 1
        row["fees"] += VALUE - case.value
        status = ("stolen" if case.stolen else
                  "safe_and_spendable" if wallet_ability(node, case) else "frozen")
        row[status] += case.value
    for row in tables.values():
        row["fractions_of_initial_value"] = {key: row[key] / row["initial_value"] for key in OUTCOMES}
        assert sum(row[key] for key in OUTCOMES) == row["initial_value"]
    return tables


def steal_immediate(node, cases, oracle, adversary, recipient):
    steals = []
    for case in cases:
        if case.stolen or case.vault:
            continue
        tx = immediate(node, case.point, case.lock, (recipient.output(case.value - 1),),
                       lambda key: oracle.secret(adversary, key))
        if try_tx(node, tx) == "accepted":
            steals.append((case, tx))
    return steals


def alarm_vaults(suite, count=3):
    result = []
    for _ in range(count):
        owner = Wallet()
        vault = owner.ratchet_vault(suite)
        tower = Watchtower(vault.cancel_key, owner.secret(vault.cancel_key))
        result.append((owner, vault, tower))
    return result


def raise_cancel_alarm(node, owners, points):
    for (owner, vault, _), point in zip(owners, points):
        # Model unauthorized announcements with owner-supplied signatures for setup.
        tx, _ = announce(node, point, vault.lock, (vault.cold.output(VALUE - 2),), owner.secret)
        node.mine((tx,))
    cancel_blocks = []
    for _, _, tower in owners:
        tx, = tower.cancellations(node)
        cancel_blocks.append(node.mine((tx,)).header.height)
    expected = "SUSPECT" if node.params.alarm_raises_suspect else "ACTIVE"
    assert node.state.registry[LATTICE].status.name == expected
    assert node.state.registry[SHA2].status.name == expected
    return cancel_blocks


def write_result(letter, result, summary):
    destination = RESULTS / f"exp_{letter.lower()}.json"
    destination.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"实验 {letter.upper()}：{summary}", flush=True)
    return result
