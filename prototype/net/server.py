"""Detent HTTP node and local operating policy."""

from collections import OrderedDict
from dataclasses import dataclass
from fractions import Fraction
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BufferedReader
import logging
from queue import Full, Queue
import re
from secrets import randbits
import signal
import socket
import sqlite3
from threading import Event, Lock, Thread
from time import monotonic, time
from urllib.parse import parse_qs, urlsplit

from ..chain import Block, FutureBlock, KnownBlock, OrphanBlock, PoolPolicy, held_supply, issued_supply, search_nonce
from ..codec import digest_size
from ..consensus import Cancel, Finalize, Invalid, Key, Migrate, MissingInput, Outpoint, Tx, Veto, subsidy_split, txid
from . import wire
from .client import DeadlineReader, HTTPError, LIST_LIMIT, PEER_LIST_LIMIT, hex_id, source_ip, wire_limit
from .files import lease, read_json, write_json
from .genesis import load_genesis
from .peers import BAD_INPUT, COOL_OFF, HEADER_BATCH, STRIKE_LIMIT, PeerNetwork
from .store import BlockStore


LOG = logging.getLogger(__name__)
_DECIMAL = re.compile(r"(?:0|[1-9][0-9]{0,18})")
WORKERS = 8
QUEUE_SIZE = 16
REQUEST_DEADLINE = 3
RATE = 48
BURST = 96
MAX_ADDRESSES = 4096
MAX_POOL_BYTES = 2_000_000
DEFAULT_RELAY_RATE = Fraction(1, 1000)
VAULT_ROOT_LIMIT = 128
VAULT_KEY_LIMIT = 16


class StorageError(RuntimeError):
    pass


def number(value):
    if not _DECIMAL.fullmatch(value):
        raise ValueError("expected a nonnegative integer")
    return int(value)


@dataclass
class Budget:
    tokens: float
    updated: float
    strikes: int = 0
    expires: float = 0


class RequestLimits:
    def __init__(self, clock=monotonic):
        self.lock = Lock()
        self.clock = clock
        self.addresses = OrderedDict()

    def allow(self, address, cost):
        with self.lock:
            now = self.clock()
            budget = self.addresses.get(address)
            if budget is None:
                if len(self.addresses) >= MAX_ADDRESSES:
                    oldest = next(iter(self.addresses.values()))
                    if now - oldest.updated < 2 * COOL_OFF or oldest.expires > now:
                        return "request address table full"
                    self.addresses.popitem(last=False)
                budget = self.addresses[address] = Budget(BURST, now)
            self.addresses.move_to_end(address)
            if budget.expires <= now:
                budget.strikes = 0
            if budget.strikes >= STRIKE_LIMIT:
                return "peer is in cool-off for invalid consensus objects"
            budget.tokens = min(BURST, budget.tokens + (now - budget.updated) * RATE)
            budget.updated = now
            if budget.tokens < cost:
                return "request rate limit exceeded"
            budget.tokens -= cost
        return None

    def strike(self, address):
        with self.lock:
            budget = self.addresses.get(address)
            if budget is not None:
                now = self.clock()
                budget.strikes = (budget.strikes if budget.expires > now else 0) + 1
                budget.expires = now + COOL_OFF


class NodeService:
    def __init__(self, node, store, reload_genesis, *, directory=None, public=False, test_loopback=False,
                 seeds=(), mempool_bytes=None, relay_fee_rate=None, exit_reserve_bytes=None, clock=time):
        self.store = store
        self.reload_genesis = reload_genesis
        self.clock = clock
        self.lock = Lock()
        self.url = None
        self.halted = Event()
        self.initial_sync = Event()
        self.tip_changed = Event()
        self.threads = []
        self.storage_failure = False
        self.header_sync_blocks = 0
        self.header_sync_batches = 0
        self.mempool_path = directory / "mempool.json" if directory is not None else None
        self.mempool_limit = min(4 * node.params.weight_limit, MAX_POOL_BYTES) if mempool_bytes is None else mempool_bytes
        self.exit_reserve_bytes = node.exit_reserve_bytes if exit_reserve_bytes is None else exit_reserve_bytes
        self.public = public
        self.relay_fee_rate = (DEFAULT_RELAY_RATE if public else Fraction(0)) if relay_fee_rate is None else relay_fee_rate
        self.object_limit = wire_limit(node.params.weight_limit)
        self.node = self._replay(node)
        self.network = PeerNetwork(self, public=public, test_loopback=test_loopback, directory=directory, seeds=seeds)
        self._load_mempool()

    def _replay(self, node):
        node.mempool_limit = self.mempool_limit
        node.exit_reserve_bytes = self.exit_reserve_bytes
        node.relay_fee_rate = self.relay_fee_rate
        node.snapshot_limit = 24 if self.public else None
        return self.store.replay(node)

    def _load_mempool(self):
        try:
            exits = self.store.load_exits()
            if exits is not None:
                if type(exits) is not tuple or any(type(tx) is not Tx for tx in exits):
                    raise ValueError("invalid persisted exits")
                self.node._reset_mempool((*exits, *self.node.pooled_ordinary))
        except ValueError as exc:
            LOG.warning("Could not load exits: %s", exc)
        if self.mempool_path is None or not self.mempool_path.exists():
            return
        try:
            pending = read_json(self.mempool_path)
            if type(pending) is not list:
                raise ValueError("invalid persisted mempool")
            for tx in pending:
                if type(tx) is Tx:
                    try:
                        self.node.submit(tx)
                    except BAD_INPUT:
                        continue
        except (ValueError, OSError) as exc:
            LOG.warning("Could not load mempool: %s", exc)

    def _available(self):
        if self.storage_failure:
            raise StorageError("block store unavailable, restart required")

    def set_peer(self, value, *, add=True):
        return self.network.add(value, add=add)

    def sync_peer(self, url):
        return self.network.sync_peer(url)

    def record_header_sync(self, *, blocks=0, batches=0):
        with self.lock:
            self.header_sync_blocks += blocks
            self.header_sync_batches += batches

    def _restore(self, pending):
        self.storage_failure = True
        try:
            fresh = self.reload_genesis()
            if fresh.genesis_id != self.node.genesis_id:
                raise ValueError("genesis changed while node was running")
            self.node = self._replay(fresh)
            self.node._reset_mempool(pending)
        except (sqlite3.Error, OSError, ValueError):
            LOG.exception("Cannot restore node from the block store")
        else:
            self.storage_failure = False
        self.tip_changed.set()
        self.tip_changed = Event()

    def _accept_block(self, block, *, relay):
        self._available()
        if type(block) is not Block:
            raise ValueError("expected a Block")
        payload = wire.dumps(block)
        pending, old_tip = self.node.mempool, self.node.tip
        before_exits = self.node.pooled_exits
        identifier = self.node.add_block(block, now=self.clock())
        try:
            exits = self.node.pooled_exits
            self.store.append(identifier, block, payload, exits=exits if exits != before_exits else None)
        except (sqlite3.Error, OSError, ValueError) as exc:
            LOG.exception("Could not persist the accepted block")
            self._restore(pending)
            raise StorageError("could not persist block") from exc
        if self.node.tip != old_tip:
            self.tip_changed.set()
            self.tip_changed = Event()
        if relay:
            self.network.notify("/block", payload)
        return identifier

    def accept_block(self, block):
        with self.lock:
            return self._accept_block(block, relay=True)

    def accept_synced(self, block):
        with self.lock:
            try:
                return self._accept_block(block, relay=False)
            except KnownBlock:
                return None

    def accept_tx(self, tx):
        with self.lock:
            self._available()
            if type(tx) is not Tx:
                raise ValueError("expected a Tx")
            identifier = txid(self.node.state.suite, tx)
            if self.node.known(tx, identifier):
                return identifier
            before_exits = self.node.pooled_exits
            may_exit = tx.inputs and isinstance(getattr(tx.inputs[0], "branch", None),
                                                (Veto, Cancel, Finalize, Migrate))
            pending = self.node.mempool if may_exit else ()
            identifier = self.node.submit(tx)
            exits = self.node.pooled_exits
            if exits != before_exits:
                try:
                    self.store.save_exits(exits)
                except (sqlite3.Error, OSError, ValueError) as exc:
                    self._restore(pending)
                    raise StorageError("could not persist exit") from exc
            self.network.notify("/tx", wire.dumps(tx))
            return identifier

    def _mine(self, interval, miner_lock):
        adjustable = self.node.retargeting
        if self.public:
            while not self.initial_sync.wait(0.2):
                if self.halted.is_set():
                    return
        while not self.halted.is_set():
            if not adjustable and self.halted.wait(interval):
                return
            try:
                with self.lock:
                    self._available()
                    template = self.node.block_template(miner_lock=miner_lock, clock=self.clock)
                    changed = self.tip_changed
                    params = self.node.params
                block = search_nonce(template, params, cancelled=lambda: changed.is_set() or self.halted.is_set(),
                                     clock=self.clock, start=randbits(64) if adjustable else 0)
                with self.lock:
                    if block is not None and not changed.is_set() and not self.halted.is_set():
                        self._accept_block(block, relay=True)
            except (ValueError, StorageError) as exc:
                LOG.warning("Mining failed: %s", exc)
                self.halted.wait(0.25)

    def start(self, *, block_time=None, miner_lock=None):
        if self.network.public:
            # A stalled OS resolver cannot keep the process alive at shutdown.
            for _ in range(2):
                Thread(target=self.network.resolve, name="peer-dns", daemon=True).start()
        jobs = [(self.network.gossip, ()), (self.network.sync, ())]
        if block_time is not None:
            jobs.append((self._mine, (block_time, miner_lock)))
        for target, args in jobs:
            thread = Thread(target=target, args=args, name=target.__name__)
            thread.start()
            self.threads.append(thread)

    def stop(self):
        self.halted.set()
        for thread in self.threads:
            thread.join()
        if self.mempool_path is not None:
            write_json(self.mempool_path, list(self.node.pooled_ordinary))
        self.network.persist()
        self.store.flush()

    def vault_view(self, query):
        if type(query) is not dict or query.keys() - {"commitments"} != {"roots", "at", "keys"}:
            raise ValueError("expected vault roots, block anchor, signing keys and optional commitments")
        roots, anchor, keys = query["roots"], query["at"], query["keys"]
        commitments = query.get("commitments", ())
        if (type(roots) is not tuple or not 1 <= len(roots) <= VAULT_ROOT_LIMIT
                or any(type(root) is not bytes or not 1 <= len(root) <= 128 for root in roots)
                or type(keys) is not tuple or len(keys) > VAULT_KEY_LIMIT
                or any(type(key) is not Key for key in keys)
                or type(commitments) is not tuple or len(commitments) > VAULT_KEY_LIMIT
                or any(type(value) is not bytes or not 1 <= len(value) <= 128 for value in commitments)
                or (anchor is not None and type(anchor) is not bytes)):
            raise ValueError("invalid vault view request")
        roots = set(roots)
        with self.lock:
            self._available()
            node = self.node
            identifier = node.tip if anchor is None else anchor
            height = node._height(identifier)
            if node.active_id(height) != identifier:
                raise HTTPError(409, "vault view block is no longer active")
            state = node._state_at(identifier)
            coins = []
            for point, coin in state.utxos.items():
                origin = coin.announce[2].origin if coin.announce and len(coin.announce) == 3 else coin.output
                if origin.fallback is not None and origin.lock_root in roots:
                    coins.append((point, coin))
                    if len(coins) > 2048:
                        raise HTTPError(413, "vault view exceeds response limit")
            return {"height": height, "tip": identifier, "genesis": node.genesis_id,
                    "chain_work": node._work[identifier],
                    "suite": state.suite, "version": state.version, "registry": dict(state.registry),
                    "chain_id": node.params.chain_id, "cancel_max_fee": node.params.cancel_max_fee,
                    "claim_wait": node.params.claim_wait, "canary_pool": dict(state.canary_pool),
                    "claim_commitments": {value: state.claim_commitments[value] for value in commitments
                                          if value in state.claim_commitments},
                    "used_ots": set(keys).intersection(state.used_ots), "coins": coins,
                    "reserved": [point for point, _ in coins if identifier == node.tip and point in node._pool_inputs]}

    def read(self, path, query):
        with self.lock:
            self._available()
            node = self.node
            state = node.state
            if path == "/status":
                return {"height": node.height, "tip": node.tip.hex(), "genesis": node.genesis_id.hex(),
                        "version": state.version, "peers": self.network.urls(),
                        "mempool_size": len(node.mempool), "mempool_bytes": node.mempool_bytes,
                        "exit_mempool_bytes": node.exit_bytes, "exit_mempool_limit": node.exit_limit,
                        "chain_work": node._work[node.tip], "header_sync_blocks": self.header_sync_blocks,
                        "header_sync_batches": self.header_sync_batches}
            if path == "/peers":
                return {"peers": self.network.urls(announce=True)}
            if path == "/headers":
                start, count = self._range(query, minimum=1, extra={"tip"})
                stop = node.height + 1
                if "tip" in query:
                    anchor = hex_id(query["tip"][0])
                    height = node._height(anchor)
                    if height > node.height or node.active_id(height) != anchor:
                        raise HTTPError(409, "advertised tip is no longer on the active chain")
                    stop = height + 1
                return [node._header(node.active_id(h)) for h in range(start, min(start + count, stop))]
            if path == "/mempool":
                start, count = self._range(query, minimum=0)
                return list(node.mempool[start:start + count])
            if path == "/supply":
                return {"issued_supply": issued_supply(node), "held_supply": held_supply(state),
                        "dev_fund_received": sum(subsidy_split(node.params, height)[1]
                                                 for height in range(1, min(node.height, node.params.dev_fund_blocks) + 1)),
                        "canary_pool_total": sum(state.canary_pool.values()),
                        "unissued_remainder": state.pool_unissued}
            if path == "/registry":
                return {"version": state.version, "suite": list(state.suite),
                        "algorithms": {name: entry.status.name for name, entry in state.registry.items()},
                        "utxos": len(state.utxos), "canaries": len(state.canaries), "alarms": len(state.alarms),
                        "canary_pool": dict(state.canary_pool), "pool_unissued": state.pool_unissued}
            parts = path.split("/")[1:]
            if len(parts) == 2 and parts[0] == "block":
                key = parts[1]
                if query not in ({}, {"by": ["id"]}):
                    raise ValueError("expected by=id or no block query")
                if not query and _DECIMAL.fullmatch(key):
                    height = number(key)
                    if height == 0:
                        return self._genesis_record()
                    if height <= node.height:
                        return node._blocks[node.active_id(height)]
                    if len(key) % 2:
                        raise HTTPError(404, "block not found")
                identifier = hex_id(key)
                if identifier == node.genesis_id:
                    return self._genesis_record()
                if identifier in node._blocks:
                    return node._blocks[identifier]
                raise HTTPError(404, "block not found")
            if len(parts) == 3 and parts[0] == "utxo":
                point = Outpoint(hex_id(parts[1]), number(parts[2]))
                if point not in state.utxos:
                    raise HTTPError(404, "unspent output not found")
                return state.utxos[point]
            if len(parts) == 2 and parts[0] == "utxos":
                root = hex_id(parts[1])
                if len(state.used_ots) > 4096:
                    raise HTTPError(413, "wallet view exceeds response limit")
                coins = []
                for point, coin in state.utxos.items():
                    if coin.output.lock_root == root:
                        coins.append((point, coin))
                        if len(coins) > 2048:
                            raise HTTPError(413, "wallet view exceeds response limit")
                return {"height": node.height, "suite": state.suite, "version": state.version,
                        "chain_id": node.params.chain_id, "registry": dict(state.registry),
                        "used_ots": state.used_ots, "coins": coins,
                        "reserved": [point for point, _ in coins if point in node._pool_inputs]}
            raise HTTPError(404, "unknown endpoint")

    @staticmethod
    def _range(query, *, minimum, extra=frozenset()):
        if query.keys() - ({"from", "count"} | extra) or any(len(vals) != 1 for vals in query.values()):
            raise ValueError("expected one value per range parameter")
        start = max(minimum, number(query.get("from", [str(minimum)])[0]))
        count = number(query.get("count", ["100"])[0])
        if count > HEADER_BATCH:
            raise ValueError(f"count cannot exceed {HEADER_BATCH}")
        return start, count

    def _genesis_record(self):
        return {"height": 0, "id": self.node.genesis_id.hex(), "genesis": True}


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(REQUEST_DEADLINE)
        super().setup()
        self.rfile.close()
        self.reader = DeadlineReader(self.request, monotonic() + REQUEST_DEADLINE, 24 * 1024)
        self.rfile = BufferedReader(self.reader)

    def log_message(self, message, *args):
        LOG.debug(message, *args)

    def parse_request(self):
        if not super().parse_request():
            return False
        self.address = source_ip(self.client_address[0])
        penalty = self.server.limits.allow(self.address, 1 if self.command in ("GET", "HEAD") else 2)
        if penalty is not None:
            self._respond(429, wire.dumps({"error": penalty}))
            return False
        return True

    def _body(self, limit):
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or self.headers.get("Transfer-Encoding") is not None:
            raise ValueError("a single Content-Length is required")
        size = number(lengths[0])
        if size > limit:
            raise ValueError("request body exceeds size limit")
        self.reader.byte_limit = None
        try:
            body = self.rfile.read(size)
        except TimeoutError as exc:
            raise ValueError("request body timed out") from exc
        if len(body) != size:
            raise ValueError("truncated request body")
        return wire.loads(body)

    def _dispatch(self, path, query, address):
        service = self.server.service
        if self.command == "GET":
            reply = service.read(path, parse_qs(query, keep_blank_values=True, max_num_fields=8))
            if path == "/status":
                service.network.offer(self.headers.get("X-Detent-Peer"))
            return reply
        if path == "/peers":
            if not address.is_loopback:
                raise HTTPError(403, "peer configuration is only available on loopback")
            value = self._body(1024)
            if type(value) is not dict or value.keys() != {"url"}:
                raise ValueError("expected a peer JSON object with url")
            return service.set_peer(value["url"], add=self.command == "POST")
        if self.command == "POST" and path in ("/block", "/tx"):
            value = self._body(service.object_limit)
            identifier = service.accept_block(value) if path == "/block" else service.accept_tx(value)
            return {"id": identifier.hex()}
        if self.command == "POST" and path == "/vault-view":
            return service.vault_view(self._body(1024 * 1024))
        raise HTTPError(404, "unknown endpoint")

    def _handle(self):
        status = 200
        path = ""
        try:
            url = urlsplit(self.path)
            path = url.path
            result = self._dispatch(path, url.query, self.address)
            limit = self.server.service.object_limit if path.startswith("/block/") else LIST_LIMIT
            if path in ("/peers", "/status"):
                limit = PEER_LIST_LIMIT
            try:
                payload = wire.dumps(result)
            except ValueError as exc:
                raise HTTPError(413, "response exceeds size limit") from exc
            if len(payload) > limit:
                raise HTTPError(413, "response exceeds size limit")
        except HTTPError as exc:
            status, payload = exc.status, wire.dumps({"error": str(exc)})
        except Invalid as exc:
            non_strike = isinstance(exc, (FutureBlock, KnownBlock, OrphanBlock, PoolPolicy))
            non_strike |= path == "/tx" and isinstance(exc, MissingInput)
            if not non_strike and path in ("/block", "/tx"):
                self.server.limits.strike(self.address)
            status, payload = 400, wire.dumps({"error": str(exc)[:512]})
        except BAD_INPUT as exc:
            status, payload = 400, wire.dumps({"error": str(exc)[:512] or "invalid request"})
        except StorageError as exc:
            status, payload = 503, wire.dumps({"error": str(exc)})
        self._respond(status, payload)

    def _respond(self, status, payload):
        try:
            self.connection.settimeout(REQUEST_DEADLINE)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            if status == 429:
                self.send_header("Retry-After", "1")
            self.end_headers()
            self.wfile.write(payload)
        except OSError:
            pass

    do_GET = do_POST = do_DELETE = _handle


class Server(HTTPServer):
    request_queue_size = 32
    timeout = 0.2

    def __init__(self, port, service, *, host="127.0.0.1", public_url=None):
        if ":" in host:
            self.address_family = socket.AF_INET6
        super().__init__((host, port), Handler)
        self.service = service
        self.limits = RequestLimits()
        actual_host = f"[{self.server_address[0]}]" if self.address_family == socket.AF_INET6 else self.server_address[0]
        service.url = f"http://{actual_host}:{self.server_port}"
        service.network.advertised = public_url
        self.jobs = Queue(maxsize=QUEUE_SIZE)
        self.in_flight = {}
        self.guard = Lock()
        self.closing = Event()
        self.workers = [Thread(target=self._worker, name=f"http-{i}") for i in range(WORKERS)]
        for worker in self.workers:
            worker.start()

    def process_request(self, sock, address):
        ip = source_ip(address[0])
        with self.guard:
            count = self.in_flight.get(ip, 0)
            if count < 3:
                try:
                    self.jobs.put_nowait((sock, address, ip, monotonic() + REQUEST_DEADLINE))
                except Full:
                    pass
                else:
                    self.in_flight[ip] = count + 1
                    return
        try:
            sock.settimeout(0.05)
            sock.sendall(b'HTTP/1.0 503 Service Unavailable\r\nConnection: close\r\n'
                         b'Content-Type: application/json\r\nContent-Length: 23\r\n\r\n{"error":"server busy"}')
        except OSError:
            pass
        self.shutdown_request(sock)

    def _worker(self):
        while True:
            job = self.jobs.get()
            if job is None:
                return
            sock, address, ip, deadline = job
            try:
                if not self.closing.is_set() and monotonic() < deadline:
                    self.finish_request(sock, address)
            except (OSError, TimeoutError):
                pass
            except Exception:
                self.handle_error(sock, address)
            finally:
                self.shutdown_request(sock)
                with self.guard:
                    self.in_flight[ip] -= 1
                    if self.in_flight[ip] == 0:
                        del self.in_flight[ip]

    def server_close(self):
        super().server_close()
        if hasattr(self, "closing") and not self.closing.is_set():
            self.closing.set()
            for _ in self.workers:
                self.jobs.put(None)
            for worker in self.workers:
                worker.join()


def run(directory, port, peers, *, mine=False, block_time=2, miner_lock=None, host="127.0.0.1",
        public=False, public_url=None, seeds=(), test_loopback=False, mempool_bytes=None,
        relay_fee_rate=None, exit_reserve_bytes=None):
    genesis_path = directory / "genesis.json"
    node = load_genesis(genesis_path)
    public = bool(public or public_url or seeds or host not in ("127.0.0.1", "::1"))
    if test_loopback and (not public or host not in ("127.0.0.1", "::1")):
        raise ValueError("test-only loopback peers require public mode and a loopback bind")
    if public and (node.params.allow_toy or node.params.weight_limit > 4_000_000):
        raise ValueError("public mode requires real hashes and a bounded block weight")
    if miner_lock is not None and len(miner_lock) != digest_size(node.state.suite):
        raise ValueError("miner address has the wrong length for this genesis")
    with lease(directory / ".node.lock"), BlockStore(directory, node.genesis_id) as store:
        service = NodeService(node, store, lambda: load_genesis(genesis_path), directory=directory,
                              public=public, test_loopback=test_loopback, seeds=(*peers, *seeds) if public else (),
                              mempool_bytes=mempool_bytes, relay_fee_rate=relay_fee_rate,
                              exit_reserve_bytes=exit_reserve_bytes)
        advertised = service.network.canonical(public_url) if public_url is not None else None
        signals = (signal.SIGINT, signal.SIGTERM, *([signal.SIGBREAK] if hasattr(signal, "SIGBREAK") else []))
        previous = {sig: signal.signal(sig, lambda *_: service.halted.set()) for sig in signals}
        try:
            with Server(port, service, host=host, public_url=advertised) as httpd:
                if not public:
                    for peer in peers:
                        service.set_peer(peer)
                service.start(block_time=block_time if mine else None, miner_lock=miner_lock)
                print(service.url, flush=True)
                while not service.halted.is_set():
                    httpd.handle_request()
        finally:
            try:
                service.stop()
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
