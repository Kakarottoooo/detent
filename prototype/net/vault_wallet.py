"""Tripwire vault addresses, owner announce records and CLI transaction builders."""

from itertools import cycle, islice
from random import SystemRandom
from types import SimpleNamespace

from .. import tripwire
from ..codec import digest_size
from ..consensus import (
    Migrate, Outpoint, Output, SigAll, Status, Tx, WIRED_MIN_DELAY, check_outputs, live_key_indexes, txid,
)
from ..primitives import ONE_TIME, TRIPWIRE_ALGORITHMS
from ..wallet import Lock, TripwireVault, Wallet, announce, immediate
from . import local_wallet
from .client import hex_id, post
from .files import lease, read_json, write_json
from .server import VAULT_KEY_LIMIT


def create(suite, genesis, count, delay, standard=False):
    if not 1 <= count <= VAULT_KEY_LIMIT:
        raise ValueError(f"stages must be between 1 and {VAULT_KEY_LIMIT}")
    if not WIRED_MIN_DELAY <= delay <= 1_000_000:
        raise ValueError(f"delay must be between {WIRED_MIN_DELAY} and 1000000 blocks")
    secrets = {}
    wallet = Wallet(secrets.__setitem__)
    if standard:
        # Six stages over four families, the later ones slow (docs/08). The default below puts
        # ML-DSA-44 on every stage, and one mark on the lattice family strands such a coin.
        vault = wallet.standard_vault(suite, fast_delay=delay, slow_delay=4 * delay, slow_rest=8 * delay)
    else:
        vault = wallet.tripwire_vault(suite, tuple(islice(cycle(TRIPWIRE_ALGORITHMS), count)), delay=delay)
    record = {"kind": "tripwire", "genesis": genesis, "delay": delay,
              "stages": tuple((lock.suite, lock.branches) for lock in vault.stages), "secrets": secrets}
    if vault.pace is not None:
        record["pace"] = vault.pace
    return record


def from_record(record):
    if record["kind"] != "tripwire":
        raise ValueError("wallet is not a tripwire vault")
    return TripwireVault(tuple(Lock(*stage) for stage in record["stages"]), record["delay"],
                         record.get("pace"))


def address(vault):
    return output_address(vault.output(1))


def output_address(output):
    address = {"address": output.lock_root.hex(), "fallback": [root.hex() for root in output.fallback],
               "delay": output.delay}
    if output.pace is not None:
        address["pace"] = output.pace
    return address


def owner_file(directory, vault):
    return directory / f"vault-{vault.stages[0].root.hex()}.announces.json"


def read_owner_announces(path):
    entries = read_json(path)
    if (type(entries) is not dict or any(type(tx) is not Tx or tx.announce is None
                                         or not tx.final_outputs or len(tx.inputs) != 1
                                         for tx in entries.values())):
        raise ValueError(f"invalid owner announce file: {path}")
    return entries


def export_watch(path, name, record, count):
    vault = from_record(record)
    rng = SystemRandom()
    values = []
    for index, _ in enumerate(vault.stages):
        _, key, _ = vault.keys(index)
        positions = tripwire.ALGORITHMS[key.alg_id].positions
        if not 1 <= count < positions:
            raise ValueError(f"watch positions must be between 1 and {positions - 1}")
        watch = tripwire.watch_key(key.alg_id, record["secrets"][key], rng.sample(range(positions), count))
        values.append(watch.positions)
    with lease(path.with_name(path.name + ".lock")):
        if path.exists():
            raise ValueError("watch file already exists")
        saved = {"name": name, "genesis": record["genesis"], "stages": record["stages"],
                 "delay": record["delay"], "positions": tuple(values)}
        if vault.pace is not None:
            saved["pace"] = vault.pace
        write_json(path, saved)
    return {"watch_file": str(path), "name": name, "positions_per_stage": count}


def load_watch(path):
    saved = read_json(path)
    if (type(saved) is not dict or saved.keys() - {"pace"} != {"name", "genesis", "stages", "delay", "positions"}
            or type(saved["name"]) is not str or type(saved["genesis"]) is not bytes
            or type(saved["delay"]) is not int or saved["delay"] < WIRED_MIN_DELAY
            or type(saved["stages"]) is not tuple or not 1 <= len(saved["stages"]) <= VAULT_KEY_LIMIT
            or type(saved["positions"]) is not tuple or len(saved["positions"]) != len(saved["stages"])):
        raise ValueError(f"invalid watch file: {path}")
    locks, keys = [], {}
    for stage, slots in zip(saved["stages"], saved["positions"]):
        if (type(stage) is not tuple or len(stage) != 2 or type(stage[0]) is not tuple
                or type(stage[1]) is not tuple or len(stage[1]) != 2
                or type(stage[1][0]) is not SigAll or type(stage[1][1]) is not Migrate
                or len(stage[1][0].keys) != 2):
            raise ValueError(f"invalid stage in watch file: {path}")
        lock = Lock(*stage)
        key = lock.branches[0].keys[1]
        spec = tripwire.ALGORITHMS.get(key.alg_id)
        if spec is None or type(slots) is not tuple or not 1 <= len(slots) < spec.positions:
            raise ValueError(f"invalid watch positions: {path}")
        previous = -1
        for slot in slots:
            if (type(slot) is not tuple or len(slot) != 3 or type(slot[0]) is not int
                    or not previous < slot[0] < spec.positions
                    or any(type(value) is not bytes or len(value) != spec.secret_bytes
                           or tripwire.slot_hash(key.alg_id, value)
                           != tripwire.public_slot(key.alg_id, key.public, 2 * slot[0] + bit)
                           for bit, value in enumerate(slot[1:]))):
                raise ValueError(f"invalid watch value: {path}")
            previous = slot[0]
        locks.append(lock)
        keys[key] = tripwire.WatchKey(key.alg_id, slots)
    vault = TripwireVault(tuple(locks), saved["delay"], saved.get("pace"))
    check_outputs((vault.output(1),), locks[0].suite)
    if any(lock.branches[0].delay != vault.output(1, index).delay
           for index, lock in enumerate(locks)):
        raise ValueError(f"invalid stage delay in watch file: {path}")
    return saved["name"], saved["genesis"], vault, keys


def view(url, roots, *, at=None, keys=(), commitments=()):
    query = {"roots": tuple(roots), "at": at, "keys": tuple(keys)}
    if commitments:
        query["commitments"] = tuple(commitments)
    return post(url, "/vault-view", query)


def vault_view(url, record, vault, *, signing=False):
    keys = tuple(vault.keys(index)[1] for index in range(len(vault.stages))) if signing else ()
    state = view(url, (lock.root for lock in vault.stages), keys=keys)
    if state["genesis"] != record["genesis"]:
        raise ValueError("vault belongs to a different genesis")
    return state


def node_view(view):
    state = SimpleNamespace(suite=view["suite"], version=view["version"], registry=view["registry"],
                            used_ots=view["used_ots"], utxos=dict(view["coins"]))
    params = SimpleNamespace(chain_id=view["chain_id"], cancel_max_fee=view["cancel_max_fee"])
    return SimpleNamespace(state=state, height=view["height"], params=params)


def outpoint_text(point):
    return f"{point.txid.hex()}:{point.index}"


def parse_point(value):
    identifier, separator, index = value.partition(":")
    if separator != ":" or not index.isascii() or not index.isdecimal() or len(index) > 19:
        raise ValueError("expected an outpoint as txid:index or :index for a serial coin")
    return Outpoint(hex_id(identifier) if identifier else b"", int(index))


def vault_coins(vault, view):
    roots = tuple(lock.root for lock in vault.stages)
    stages = {root: index for index, root in enumerate(roots)}
    expected = tuple(vault.output(1, index) for index in range(len(roots)))
    reserved = set(view["reserved"])
    for point, coin in view["coins"]:
        pending = coin.announce is not None and len(coin.announce) == 3
        origin = coin.announce[2].origin if pending else coin.output
        suite = coin.announce[2].origin_suite if pending else coin.lock_suite
        stage = stages.get(origin.lock_root)
        if stage is None:
            continue
        maturity = coin.announce[0].mature_height if pending else None
        yield point, coin, {**output_address(origin), "outpoint": outpoint_text(point),
                            "stage": stage + 1, "value": coin.output.value, "reserved": point in reserved,
                            "matches_vault": (origin.fallback, origin.delay, origin.pace, suite) ==
                            (expected[stage].fallback, expected[stage].delay, expected[stage].pace,
                             vault.stages[stage].suite),
                            "frozen": coin.frozen, "pending": pending, "mature_height": maturity,
                            "not_before": coin.not_before,
                            "blocks_until_maturity": max(0, maturity - view["height"]) if pending else None,
                            "finalizable_next_block": pending and view["height"] + 1 >= maturity}


def owner_tx(coin, recorded):
    final, _, branch = coin.announce
    tx = recorded.get(branch.origin.lock_root.hex())
    if (tx is not None and tx.inputs[0].outpoint == branch.parent and tx.announce == final
            and tx.outputs == (coin.output,) and tx.final_outputs == branch.outputs):
        return tx
    return None


def status(url, record, vault, recorded):
    current = vault_view(url, record, vault, signing=True)
    result = []
    for _, coin, info in vault_coins(vault, current):
        stage = info["stage"] - 1
        info["stage_key_used"] = vault.keys(stage)[1] in current["used_ots"]
        if info["pending"]:
            tx = owner_tx(coin, recorded)
            info["announce_id"] = txid(coin.lock_suite, tx).hex() if tx is not None else None
            info["announce_parent"] = outpoint_text(coin.announce[2].parent)
        result.append(info)
    return {"height": current["height"], "tip": current["tip"].hex(), "coins": result}


def fund(url, source, destination, amount, fee):
    if source["kind"] != "single":
        raise ValueError("funding requires a single-signature wallet")
    if amount <= 0 or fee < 0:
        raise ValueError("amount must be positive and fee must be nonnegative")
    if (type(destination) is not dict or not {"address", "fallback", "delay"} <= destination.keys()
            or type(destination["fallback"]) is not list or type(destination["delay"]) is not int):
        raise ValueError("expected a vault address with its fallback list and delay")
    lock, node, value, point = local_wallet.payment_source(url, source, amount + fee)
    pace = destination.get("pace")
    if isinstance(pace, list):
        pace = tuple(tuple(pair) if isinstance(pair, list) else pair for pair in pace)
    output = Output(amount, hex_id(destination["address"]),
                    tuple(hex_id(root) for root in destination["fallback"]), destination["delay"], pace)
    check_outputs((output,), node.state.suite)
    outputs = (output,)
    if value > amount + fee:
        outputs += (lock.output(value - amount - fee),)
    result = post(url, "/tx", immediate(node, point, lock, outputs, source["secrets"].get))
    return {**result, **output_address(output), "value": amount, "outpoint": f"{result['id']}:0"}


def make_announce(url, record, vault, log_path, destination, chosen, fee, finalize_fee):
    current = vault_view(url, record, vault, signing=True)
    node = node_view(current)
    if fee is None:
        fee = node.params.cancel_max_fee
    if not 0 <= fee <= node.params.cancel_max_fee or finalize_fee < 0:
        raise ValueError("announce fee outside consensus cap or negative finalize fee")
    if len(destination) != digest_size(current["suite"]):
        raise ValueError("destination length does not match the active hash suite")
    recorded = read_owner_announces(log_path)
    choices = []
    for point, coin, info in vault_coins(vault, current):
        if ((chosen is not None and point != chosen) or info["pending"] or info["frozen"]
                or not info["matches_vault"] or coin.output.value <= fee + finalize_fee
                or current["height"] + 1 < coin.not_before):
            continue
        lock = vault.stages[info["stage"] - 1]
        prior = recorded.get(lock.root.hex())
        outputs = (Output(coin.output.value - fee - finalize_fee, destination),)
        retry = (prior is not None and prior.inputs[0].outpoint == point
                 and prior.final_outputs == outputs and prior.outputs[0].value == coin.output.value - fee)
        if retry or (prior is None and not info["reserved"]):
            choices.append((point, lock, outputs, prior))
    if len(choices) != 1:
        raise ValueError("select one available vault coin with --coin; each stage can sign only once")
    point, lock, outputs, tx = choices[0]
    if tx is None:
        branch = lock.branches[0]
        registry = current["registry"]
        if any(key.alg_id not in registry for key in (*branch.keys, *branch.cancel_keys)):
            raise ValueError("stage keys unavailable, already used or inactive")
        live = tuple(branch.keys[i] for i in live_key_indexes(node.state, branch.keys))
        families = {registry[key.alg_id].algorithm.family for key in live
                    if registry[key.alg_id].status == Status.ACTIVE}
        if not any(key.alg_id in tripwire.ALGORITHMS for key in live) or len(families) < branch.min_live_families:
            raise ValueError("stage keys unavailable, already used or inactive")
        # Rule 12: every key signs, so a one-time key already spent elsewhere blocks the stage.
        if any(key.alg_id in ONE_TIME and key in node.state.used_ots for key in branch.keys):
            raise ValueError("stage keys unavailable, already used or inactive")
        maturity = current["height"] + 1 + max(branch.delay, node.state.utxos[point].output.delay) + 2
        tx, _ = announce(node, point, lock, outputs, record["secrets"].get, fee=fee, mature_height=maturity)
        # Retain the exact bytes before broadcast, including when the HTTP response is lost.
        recorded[lock.root.hex()] = tx
        write_json(log_path, recorded)
    result = post(url, "/tx", tx)
    return {**result, "mature_height": tx.announce.mature_height, "coin": outpoint_text(point)}


def finalize(url, record, vault, recorded, chosen, identifier):
    current = vault_view(url, record, vault)
    choices = []
    for point, coin, info in vault_coins(vault, current):
        if not info["matches_vault"] or not info["pending"] or (chosen is not None and point != chosen):
            continue
        original = owner_tx(coin, recorded)
        if original is not None and (identifier is None or txid(coin.lock_suite, original) == identifier):
            choices.append((point, coin))
    if len(choices) != 1:
        raise ValueError("select one confirmed owner announce with --coin or --announce")
    point, coin = choices[0]
    maturity = coin.announce[0].mature_height
    if current["height"] + 1 < maturity:
        raise ValueError(f"finalize immature: next height is {current['height'] + 1}, requires {maturity}")
    tx = Tx((Lock(coin.lock_suite, coin.announce).input(point),), coin.announce[2].outputs)
    return post(url, "/tx", tx)
