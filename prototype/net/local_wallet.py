"""Local demo wallet storage and builders for the CLI."""

import sys
from types import SimpleNamespace

from ..codec import DEFAULT_SUITE, digest_size
from ..consensus import Outpoint, Output, Tx, txid
from ..wallet import Lock, Wallet, announce, immediate
from .client import HTTPError, hex_id, post, request
from .files import read_json, write_json


WALLET_FILE = "wallets.json"


def warning():
    print("Demo only, keys are stored unencrypted.", file=sys.stderr)


def create_wallet(kind, suite=DEFAULT_SUITE):
    secrets = {}
    wallet = Wallet(secrets.__setitem__)
    lock = wallet.single(suite) if kind == "single" else wallet.ratchet_vault(suite).lock
    return {"kind": kind, "suite": suite, "branches": lock.branches, "secrets": secrets, "pending": {}}


def wallet_lock(record):
    return Lock(record["suite"], record["branches"])


def read_wallets(directory):
    path = directory / WALLET_FILE
    return read_json(path) if path.exists() else {}


def write_wallets(directory, wallets):
    write_json(directory / WALLET_FILE, wallets)


def outpoint_coin(url, point):
    try:
        return request(url, f"/utxo/{point.txid.hex()}/{point.index}")
    except HTTPError as exc:
        if exc.status != 404:
            raise
        return None


def balance(url, record):
    view = request(url, f"/utxos/{wallet_lock(record).root.hex()}")
    reserved = set(view["reserved"])
    suite = record["suite"]
    coins = [(point, coin) for point, coin in view["coins"]
             if coin.lock_suite == suite and coin.output.fallback is None]
    wired = [{"outpoint": f"{point.txid.hex()}:{point.index}", "value": coin.output.value,
              "fallback": [root.hex() for root in coin.output.fallback], "delay": coin.output.delay,
              "frozen": coin.frozen, "matches_vault": False}
             for point, coin in view["coins"] if coin.output.fallback is not None]
    pending = {}
    for identifier, payment in record["pending"].items():
        coin = outpoint_coin(url, Outpoint(hex_id(identifier), 0))
        if coin is not None:
            pending[identifier] = {"value": coin.output.value, "mature_height": payment["mature_height"]}
    result = {"height": view["height"], "confirmed": sum(coin.output.value for _, coin in coins),
              "available": sum(coin.output.value for point, coin in coins if point not in reserved),
              "pending": pending}
    if wired:
        result["wired"] = wired
    return result


def payment_source(url, record, required_value):
    lock = wallet_lock(record)
    view = request(url, f"/utxos/{lock.root.hex()}")
    if view["suite"] != lock.suite:
        raise ValueError("wallet spending requires the wallet suite to match the active suite")
    reserved = set(view["reserved"])
    coins = dict(view["coins"])
    eligible = ((coin.output.value, point) for point, coin in coins.items()
                if point not in reserved and coin.lock_suite == lock.suite
                and coin.output.fallback is None
                and coin.announce is None and coin.output.value >= required_value)
    match = min(eligible, default=None)
    if match is None:
        raise ValueError("no single confirmed wallet output can cover the amount and fees")
    value, point = match
    state = SimpleNamespace(suite=view["suite"], version=view["version"], registry=view["registry"],
                            used_ots=view["used_ots"], utxos=coins)
    node = SimpleNamespace(state=state, height=view["height"],
                           params=SimpleNamespace(chain_id=view["chain_id"]))
    return lock, node, value, point


def send(url, directory, wallets, name, address, amount, fee):
    record = wallets[name]
    dest = hex_id(address)
    if amount <= 0 or fee < 0:
        raise ValueError("amount must be positive and fee must be nonnegative")
    vault = record["kind"] == "vault"
    required_value = amount + fee * (2 if vault else 1)
    lock, node, value, point = payment_source(url, record, required_value)
    if len(dest) != digest_size(lock.suite):
        raise ValueError("destination length does not match the active hash suite")
    outputs = (Output(amount, dest),)
    if value > required_value:
        outputs += (lock.output(value - required_value),)
    secret_for = record["secrets"].get
    if vault:
        maturity = node.height + 1 + lock.branches[0].delay + 2
        tx, _ = announce(node, point, lock, outputs, secret_for, fee=fee, mature_height=maturity)
        identifier = txid(node.state.suite, tx).hex()
        # Keep the committed outputs even if the submit response is lost.
        record["pending"][identifier] = {"outputs": outputs, "mature_height": maturity}
        write_wallets(directory, wallets)
        try:
            result = post(url, "/tx", tx)
        except HTTPError as exc:
            if exc.status == 400:
                del record["pending"][identifier]
                write_wallets(directory, wallets)
            raise
        return {**result, "mature_height": maturity}
    return post(url, "/tx", immediate(node, point, lock, outputs, secret_for))


def finalize(url, directory, wallets, name, identifier):
    point = Outpoint(hex_id(identifier), 0)
    payment = wallets[name]["pending"].get(point.txid.hex())
    if payment is None:
        raise ValueError("announce was not created by this wallet")
    coin = outpoint_coin(url, point)
    if coin is None:
        final_id = payment.get("finalize_id")
        if final_id is not None and outpoint_coin(url, Outpoint(final_id, 0)) is not None:
            return {"id": final_id.hex(), "confirmed": True}
        raise ValueError("announce output is not confirmed or has already been spent")
    if coin.announce is None:
        raise ValueError("output is not a consensus-created announce")
    status = request(url, "/status")
    maturity = coin.announce[0].mature_height
    if status["height"] + 1 < maturity:
        raise ValueError(f"finalize immature: next height is {status['height'] + 1}, requires {maturity}")
    lock = Lock(coin.lock_suite, coin.announce)
    tx = Tx((lock.input(point),), payment["outputs"])
    suite = tuple(request(url, "/registry")["suite"])
    payment["finalize_id"] = txid(suite, tx)
    write_wallets(directory, wallets)
    return post(url, "/tx", tx)
