"""Command line for Detent research networks."""

import argparse
from fractions import Fraction
import logging
import math
from pathlib import Path
import re
import sqlite3
import sys

from ..codec import DEFAULT_SUITE, digest
from ..canary_keys import derive_canaries
from ..presets import detent_public_testnet_params, detent_testnet_params
from ..primitives import GENESIS_ALGORITHMS, TRIPWIRE_ALGORITHMS
from . import local_wallet, vault_wallet, watch, wire
from .client import hex_id, request
from .files import lease, read_json, write_json
from .genesis import configuration, load_genesis, node_from_configuration
from .server import MAX_POOL_BYTES, run


DEFAULT_URL = "http://127.0.0.1:18401"


def new_genesis(path, difficulty):
    if not 0 <= difficulty <= 16:
        raise ValueError("difficulty must be between 0 and 16")
    keys_path = path.with_suffix(".wallets.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    with lease(path.with_suffix(".genesis.lock")):
        if path.exists() or keys_path.exists():
            raise ValueError("genesis or its demo wallet file already exists")
        local_wallet.warning()
        wallets = {name: local_wallet.create_wallet(kind) for name, kind in
                   (("alice", "single"), ("bob", "single"), ("vault", "vault"))}
        allocations = tuple(local_wallet.wallet_lock(record).output(1000) for record in wallets.values())
        # The devnet runs the planned Detent issuance (docs/05): halving schedule, dev fund output,
        # canary pool. The dev fund pays a demo wallet. Canary public keys are hash outputs of a
        # public string (prototype/canary_keys.py): no secret ever exists and anyone can recompute them.
        wallets["devfund"] = local_wallet.create_wallet("single")
        canaries = derive_canaries(GENESIS_ALGORITHMS, "detent-devnet")
        params = detent_testnet_params(local_wallet.wallet_lock(wallets["devfund"]).root,
                                       chain_id="detent-devnet", difficulty=difficulty, tripwire_genesis=True)
        config = configuration(params, allocations=allocations, canaries=canaries)
        node = node_from_configuration(config)
        write_json(keys_path, wallets)
        try:
            write_json(path, config)
        except OSError:
            keys_path.unlink(missing_ok=True)
            raise
    return {"genesis": node.genesis_id.hex(), "path": str(path), "wallets": str(keys_path),
            "addresses": {name: local_wallet.wallet_lock(record).root.hex() for name, record in wallets.items()}}


def new_public_genesis(path, difficulty, chain_id, dev_fund_lock, canaries_path=None):
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", chain_id):
        raise ValueError("chain id must contain 1 to 100 letters, digits, dots, dashes or underscores")
    if dev_fund_lock is None:
        dev_fund_lock = digest(DEFAULT_SUITE, "unclaimed-public-dev-fund", chain_id)
    overrides = {} if difficulty is None else {"difficulty": difficulty}
    params = detent_public_testnet_params(dev_fund_lock, chain_id=chain_id, **overrides)
    # Default: one hash-derived canary per genesis algorithm, tagged with the chain id.
    canaries = (derive_canaries(GENESIS_ALGORITHMS + TRIPWIRE_ALGORITHMS, chain_id) if canaries_path is None
                else read_json(canaries_path))
    config = configuration(params, canaries=canaries)
    node = node_from_configuration(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    with lease(path.with_suffix(".genesis.lock")):
        if path.exists():
            raise ValueError("genesis file already exists")
        write_json(path, config)
    return {"genesis": node.genesis_id.hex(), "path": str(path), "dev_fund_lock": dev_fund_lock.hex(),
            "canaries": len(canaries)}


def fee_rate(value):
    try:
        if len(value) <= 40 and re.fullmatch(r"[0-9]+(?:[./][0-9]+)?", value):
            rate = Fraction(value)
            if 0 <= rate <= 1_000_000_000 and rate.denominator <= 1_000_000_000:
                return rate
    except (ValueError, ZeroDivisionError):
        pass
    raise argparse.ArgumentTypeError("expected a nonnegative fee per byte, e.g. 1/1000")


def init(directory, genesis_path, keys_path=None, names=()):
    config = read_json(genesis_path)
    node = node_from_configuration(config)
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / "genesis.json"
    with lease(directory / ".node.lock"), lease(directory / ".wallets.lock"):
        if target.exists() and load_genesis(target).genesis_id != node.genesis_id:
            raise ValueError("directory already initialized with a different genesis")
        if names and keys_path is None:
            raise ValueError("--import-wallet requires --wallets")
        if keys_path is not None:
            local_wallet.warning()
            wallets = local_wallet.read_wallets(directory)
            incoming = read_json(keys_path)
            for name in names or incoming:
                if name not in incoming:
                    raise ValueError(f"wallet {name!r} not found in the import file")
                if name in wallets and wallets[name]["secrets"] != incoming[name]["secrets"]:
                    raise ValueError(f"wallet {name!r} already exists")
                wallets.setdefault(name, incoming[name])
            local_wallet.write_wallets(directory, wallets)
        if not target.exists():
            write_json(target, config)
    return {"genesis": node.genesis_id.hex(), "directory": str(directory)}


def wallet_command(args):
    local_wallet.warning()
    if not (args.dir / "genesis.json").is_file():
        raise ValueError("initialize the node directory first")
    with lease(args.dir / ".wallets.lock"):
        wallets = local_wallet.read_wallets(args.dir)
        if args.action.startswith("vault-"):
            return vault_command(args, wallets)
        if args.action == "new":
            if args.name in wallets:
                raise ValueError(f"wallet {args.name!r} already exists")
            suite = load_genesis(args.dir / "genesis.json").state.suite
            wallets[args.name] = local_wallet.create_wallet(args.kind, suite)
            local_wallet.write_wallets(args.dir, wallets)
        if args.name not in wallets:
            raise ValueError(f"wallet {args.name!r} not found")
        record = wallets[args.name]
        if record["kind"] == "tripwire":
            vault = vault_wallet.from_record(record)
            if args.action == "balance":
                recorded = vault_wallet.read_owner_announces(vault_wallet.owner_file(args.dir, vault))
                return vault_wallet.status(args.url, record, vault, recorded)
            if args.action != "address":
                raise ValueError("use vault-announce or vault-finalize for a tripwire vault")
            return {"name": args.name, "kind": record["kind"], "genesis": record["genesis"].hex(),
                    **vault_wallet.address(vault)}
        if args.action == "balance":
            return local_wallet.balance(args.url, record)
        if args.action == "send":
            return local_wallet.send(args.url, args.dir, wallets, args.name, args.to, args.amount, args.fee)
        if args.action == "finalize":
            return local_wallet.finalize(args.url, args.dir, wallets, args.name, args.announce)
        return {"name": args.name, "kind": record["kind"],
                "address": local_wallet.wallet_lock(record).root.hex()}


def vault_command(args, wallets):
    record = wallets.get(args.name)
    if args.action == "vault-new":
        if record is not None:
            raise ValueError(f"wallet {args.name!r} already exists")
        node = load_genesis(args.dir / "genesis.json")
        suite, registry = node.state.suite, node.state.registry
        if args.url is not None:
            if hex_id(request(args.url, "/status")["genesis"]) != node.genesis_id:
                raise ValueError("node and wallet directory have different genesis blocks")
            active = request(args.url, "/registry")
            suite, registry = tuple(active["suite"]), active["algorithms"]
        if any(algorithm not in registry for algorithm in TRIPWIRE_ALGORITHMS):
            raise ValueError("tripwire algorithms are not registered on this chain")
        record = vault_wallet.create(suite, node.genesis_id, args.stages, args.delay, args.standard)
        vault = vault_wallet.from_record(record)
        if any(key.alg_id not in registry for lock in vault.stages
               for key in (*lock.branches[0].keys, *lock.branches[0].cancel_keys)):
            raise ValueError("vault algorithms are not registered on this chain")
        owner_log = vault_wallet.owner_file(args.dir, vault)
        write_json(owner_log, {})
        wallets[args.name] = record
        local_wallet.write_wallets(args.dir, wallets)
        return {"name": args.name, "genesis": record["genesis"].hex(), **vault_wallet.address(vault),
                "owner_file": str(owner_log.resolve())}
    if args.action == "vault-fund":
        source = wallets.get(args.source)
        if source is None:
            raise ValueError(f"funding wallet {args.source!r} not found")
        if args.address_file is not None:
            destination = read_json(args.address_file)
        elif record is not None:
            destination = {"genesis": record["genesis"].hex(),
                           **vault_wallet.address(vault_wallet.from_record(record))}
        else:
            raise ValueError(f"vault {args.name!r} not found; provide --address-file to fund an external vault")
        if type(destination) is dict and "genesis" in destination:
            if request(args.url, "/status")["genesis"] != destination["genesis"]:
                raise ValueError("vault belongs to a different genesis")
        return vault_wallet.fund(args.url, source, destination, args.amount, args.fee)
    if record is None:
        raise ValueError(f"wallet {args.name!r} not found")
    vault = vault_wallet.from_record(record)
    if args.action == "vault-export-watch":
        return vault_wallet.export_watch(args.watch_file, args.name, record, args.positions)
    owner_log = vault_wallet.owner_file(args.dir, vault)
    if args.action == "vault-announce":
        return vault_wallet.make_announce(args.url, record, vault, owner_log, args.to, args.coin,
                                          args.fee, args.finalize_fee)
    recorded = vault_wallet.read_owner_announces(owner_log)
    if args.action == "vault-finalize":
        return vault_wallet.finalize(args.url, record, vault, recorded, args.coin, args.announce)
    return vault_wallet.status(args.url, record, vault, recorded)


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)
    genesis = commands.add_parser("genesis").add_subparsers(dest="action", required=True)
    new_genesis_parser = genesis.add_parser("new")
    new_genesis_parser.add_argument("path", type=Path)
    new_genesis_parser.add_argument("--difficulty", type=int, default=4)
    public = genesis.add_parser("public", help="create a public testnet genesis")
    public.add_argument("path", type=Path)
    public.add_argument("--difficulty", type=int)
    public.add_argument("--chain-id", default="detent-public-testnet")
    public.add_argument("--dev-fund-lock", type=hex_id)
    public.add_argument("--canaries", type=Path, help="wire JSON tuple of audited public canary keys")

    init_parser = commands.add_parser("init")
    init_parser.add_argument("--dir", type=Path, required=True)
    init_parser.add_argument("--genesis", type=Path, required=True)
    init_parser.add_argument("--wallets", type=Path, help="demo wallet file to import")
    init_parser.add_argument("--import-wallet", action="append", default=[], help="import only this name, repeatable")

    run_parser = commands.add_parser("run")
    run_parser.add_argument("--dir", type=Path, required=True)
    run_parser.add_argument("--port", type=int, default=18401)
    run_parser.add_argument("--host", default="127.0.0.1")
    run_parser.add_argument("--public", action="store_true", help="enable public peer policy and discovery")
    run_parser.add_argument("--public-url", help="HTTP(S) address to announce to other nodes")
    run_parser.add_argument("--seed", action="append", default=[], help="starting peer URL, repeatable")
    run_parser.add_argument("--allow-loopback-peers-for-tests", action="store_true",
                            help="public-mode localhost testing only, forbids non-loopback peers")
    run_parser.add_argument("--peer", action="append", default=[])
    run_parser.add_argument("--mine", action="store_true")
    run_parser.add_argument("--block-time", type=float, default=2)
    run_parser.add_argument("--miner-lock", type=hex_id)
    run_parser.add_argument("--mempool-bytes", type=int)
    run_parser.add_argument("--exit-reserve-bytes", type=int, help="maximum bytes available to pooled exits")
    run_parser.add_argument("--min-relay-fee-rate", type=fee_rate)
    run_parser.add_argument("--verbose", action="store_true")

    status = commands.add_parser("status")
    status.add_argument("--url", default=DEFAULT_URL)
    wallet = commands.add_parser("wallet").add_subparsers(dest="action", required=True)
    for action in ("new", "address", "balance", "send", "finalize", "vault-new", "vault-export-watch",
                   "vault-fund", "vault-announce", "vault-finalize", "vault-status"):
        sub = wallet.add_parser(action)
        sub.add_argument("--dir", type=Path, required=True)
        sub.add_argument("--name", default="default")
        if action == "new":
            sub.add_argument("kind", nargs="?", choices=("single", "vault"), default="single")
        if action in ("balance", "send", "finalize"):
            sub.add_argument("--url", default=DEFAULT_URL)
        if action == "send":
            sub.add_argument("--to", required=True)
            sub.add_argument("--amount", type=int, required=True)
            sub.add_argument("--fee", type=int, default=1, help="fee per transaction")
        if action == "finalize":
            sub.add_argument("--announce", required=True, help="announce transaction id")
        if action == "vault-new":
            sub.add_argument("--stages", type=int, default=len(TRIPWIRE_ALGORITHMS))
            sub.add_argument("--delay", type=int, default=3)
            sub.add_argument("--standard", action="store_true",
                             help="six stages over four algorithm families, the last three slow; "
                                  "--stages is ignored")
            sub.add_argument("--url", help="use the active hash suite and registry at this node")
        if action == "vault-export-watch":
            sub.add_argument("--watch-file", type=Path, required=True)
            sub.add_argument("-k", "--positions", type=int, default=8)
        if action in ("vault-fund", "vault-announce", "vault-finalize", "vault-status"):
            sub.add_argument("--url", default=DEFAULT_URL)
        if action == "vault-fund":
            sub.add_argument("--from", dest="source", required=True)
            sub.add_argument("--address-file", type=Path)
            sub.add_argument("--amount", type=int, required=True)
            sub.add_argument("--fee", type=int, default=1)
        if action in ("vault-announce", "vault-finalize"):
            sub.add_argument("--coin", type=vault_wallet.parse_point, help="outpoint as txid:index or :index")
        if action == "vault-announce":
            sub.add_argument("--to", type=hex_id, required=True)
            sub.add_argument("--fee", type=int, help="announce fee; defaults to its consensus cap")
            sub.add_argument("--finalize-fee", type=int, default=1)
        if action == "vault-finalize":
            sub.add_argument("--announce", type=hex_id, help="owner announce transaction id")

    follow = commands.add_parser("watch", help="follow the active chain and submit tripwire vetoes")
    follow.add_argument("--node", action="append", required=True, help="node URL, repeatable")
    follow.add_argument("--watch-file", action="append", type=Path, required=True, help="repeatable")
    follow.add_argument("--owner-file", action="append", type=Path, default=[], help="repeatable")
    follow.add_argument("--state", type=Path)
    follow.add_argument("--payee", type=hex_id)
    watch_status = commands.add_parser("watch-status")
    status_source = watch_status.add_mutually_exclusive_group(required=True)
    status_source.add_argument("--watch-file", type=Path)
    status_source.add_argument("--state", type=Path)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "genesis":
            if args.action == "public":
                result = new_public_genesis(args.path, args.difficulty, args.chain_id, args.dev_fund_lock, args.canaries)
            else:
                result = new_genesis(args.path, args.difficulty)
        elif args.command == "init":
            result = init(args.dir, args.genesis, args.wallets, args.import_wallet)
        elif args.command == "run":
            if not 0 <= args.port <= 65535 or not math.isfinite(args.block_time) or args.block_time <= 0:
                raise ValueError("invalid port or block time")
            if args.mempool_bytes is not None and not 1 <= args.mempool_bytes <= MAX_POOL_BYTES:
                raise ValueError(f"mempool byte limit must be between 1 and {MAX_POOL_BYTES}")
            if args.exit_reserve_bytes is not None and not 0 <= args.exit_reserve_bytes <= MAX_POOL_BYTES:
                raise ValueError(f"exit reserve must be between 0 and {MAX_POOL_BYTES} bytes")
            logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
            run(args.dir, args.port, args.peer, mine=args.mine, block_time=args.block_time,
                miner_lock=args.miner_lock, host=args.host, public=args.public, public_url=args.public_url,
                seeds=args.seed, test_loopback=args.allow_loopback_peers_for_tests,
                mempool_bytes=args.mempool_bytes, relay_fee_rate=args.min_relay_fee_rate,
                exit_reserve_bytes=args.exit_reserve_bytes)
            return 0
        elif args.command == "status":
            result = request(args.url, "/status")
        elif args.command == "watch":
            state_path = args.state or watch.default_state(args.watch_file[0])
            watch.run(args.node, args.watch_file, state_path, owner_files=args.owner_file, payee=args.payee)
            return 0
        elif args.command == "watch-status":
            result = watch.watch_status(args.state or watch.default_state(args.watch_file))
        else:
            result = wallet_command(args)
        print(wire.dumps(result).decode("utf-8"))
        return 0
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f"Detent: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
