"""Peer discovery, asynchronous relay, and header-first catch-up."""

import logging
from queue import Empty, Full, Queue
from threading import Lock, Thread
from time import monotonic

from ..chain import Block, FutureBlock, Header, header_id, target_work
from ..codec import HASHES, check_suite
from ..consensus import Invalid
from .client import HTTPError, LIST_LIMIT, PEER_LIST_LIMIT, hex_id, peer_url, request, resolve_peer, wire_limit
from .files import read_json, write_json


LOG = logging.getLogger(__name__)
HEADER_BATCH = 256
SHORT_FORK = 16
MAX_HEADER_BRANCH = 8192
SYNC_SLICE_SECONDS = 45
MAX_PEERS = 16
COOL_OFF = 30
STRIKE_LIMIT = 3
BAD_INPUT = (ValueError, TypeError, KeyError, IndexError, OverflowError)


def peer_header_id(header):
    # Bound work done on remote fork probes before full contextual validation.
    if len(header.suite) > len(HASHES):
        raise Invalid("invalid peer header suite")
    check_suite(header.suite, allow_toy=True)
    return header_id(header)


class PeerNetwork:
    def __init__(self, service, *, public, test_loopback, directory, seeds):
        self.service = service
        self.halted = service.halted
        self.public = public
        self.test_loopback = test_loopback
        self.path = directory / "peers.json" if directory is not None and public else None
        self.lock = Lock()
        self.peers = {}
        self.advertised = None
        self.candidates = {}
        self.seeds = set(self.canonical(url) for url in seeds)
        if len(self.seeds) > MAX_PEERS:
            raise ValueError("seed limit reached")
        self.next_retry = {}
        self.invalid = {}
        self.unreachable = {}
        self.outbox = Queue(maxsize=32)
        self.resolve_jobs = Queue(maxsize=4)
        if self.path is not None and self.path.exists():
            try:
                saved = read_json(self.path)
                if type(saved) is not list or len(saved) > MAX_PEERS:
                    raise ValueError("invalid persisted peer list")
                for url in saved:
                    self.offer(url)
            except (ValueError, OSError) as exc:
                LOG.warning("Could not load peers: %s", exc)

    def canonical(self, value):
        return peer_url(value, public=self.public)

    def urls(self, *, announce=False):
        with self.lock:
            urls = set(self.peers)
            if announce and self.advertised:
                urls.add(self.advertised)
        return sorted(urls)

    def offer(self, raw):
        if not self.public:
            return
        try:
            url = self.canonical(raw)
        except ValueError:
            return
        with self.lock:
            if (url not in self.peers and url not in self.seeds and url != self.advertised
                    and len(self.candidates) < MAX_PEERS * 2):
                self.candidates.setdefault(url, None)

    def resolve(self):
        while not self.halted.is_set():
            try:
                url, result = self.resolve_jobs.get(timeout=0.2)
            except Empty:
                continue
            try:
                result.put(resolve_peer(url, public=True, loopback_test=self.test_loopback))
            except (ValueError, OSError) as exc:
                result.put(exc)

    def endpoint(self, url):
        if not self.public:
            return resolve_peer(url)
        with self.lock:
            cached = self.peers.get(url)
        if cached and cached[1] > monotonic():
            return cached[0]
        result = Queue(maxsize=1)
        try:
            self.resolve_jobs.put_nowait((url, result))
            endpoint = result.get(timeout=2)
        except (Empty, Full) as exc:
            raise ValueError("peer DNS service is busy or timed out") from exc
        if isinstance(endpoint, Exception):
            raise endpoint
        if cached is not None:
            self.status(endpoint)
        with self.lock:
            if url in self.peers:
                self.peers[url] = (endpoint, monotonic() + 30)
        return endpoint

    def status(self, endpoint):
        status = request(endpoint, "/status", limit=PEER_LIST_LIMIT, advertised=self.advertised)
        node = self.service.node
        if type(status) is not dict or status.get("genesis") != node.genesis_id.hex():
            raise ValueError("peer has a different genesis")
        height = status.get("height")
        tip = hex_id(status.get("tip"))
        if type(height) is not int or not 0 <= height < 10**19 or (height == 0 and tip != node.genesis_id):
            raise ValueError("invalid peer tip or height")
        score = status.get("chain_work") if node.retargeting else height
        if type(score) is not int or not height <= score <= height * (1 << 64):
            raise ValueError("invalid peer chain work")
        return height, tip, score

    def add(self, raw, *, add=True):
        url = self.canonical(raw)
        if not add:
            with self.lock:
                self.peers.pop(url, None)
                self.seeds.discard(url)
                self.candidates.pop(url, None)
                self.next_retry.pop(url, None)
                self.invalid.pop(url, None)
                self.unreachable.pop(url, None)
            return {"peers": self.urls()}
        if url == self.advertised or url == self.service.url:
            raise ValueError("cannot add this node as its own peer")
        with self.lock:
            if url not in self.peers and len(self.peers) >= MAX_PEERS:
                raise ValueError("peer limit reached")
        endpoint = self.endpoint(url) if self.public else None
        if endpoint is not None:
            self.status(endpoint)
        with self.lock:
            if url not in self.peers and len(self.peers) >= MAX_PEERS:
                raise ValueError("peer limit reached")
            self.peers[url] = (endpoint, monotonic() + 30)
            self.candidates.pop(url, None)
            self.next_retry.pop(url, None)
        return {"peers": self.urls()}

    def discover(self):
        with self.lock:
            waiting = dict.fromkeys((*sorted(self.seeds), *self.candidates))
            waiting = [url for url in waiting if url not in self.peers
                       and self.next_retry.get(url, 0) <= monotonic()][:4]
        for url in waiting:
            if self.halted.is_set():
                return
            try:
                self.add(url)
            except ValueError as exc:
                with self.lock:
                    if url in self.seeds:
                        self.next_retry[url] = monotonic() + 10
                    else:
                        self.candidates.pop(url, None)
                LOG.debug("Peer handshake with %s: %s", url, exc)

    def persist(self):
        if self.path is not None:
            write_json(self.path, self.urls())

    def notify(self, path, payload):
        if self.peers:
            try:
                self.outbox.put_nowait((path, payload))
            except Full:
                LOG.debug("Gossip queue full for %s", path)

    def cooling(self, url):
        with self.lock:
            state = self.invalid.get(url)
            return bool(state and state[0] >= STRIKE_LIMIT and state[1] > monotonic())

    def strike(self, url):
        with self.lock:
            if url in self.peers:
                count, expires = self.invalid.get(url, (0, 0))
                count = count + 1 if expires > monotonic() else 1
                self.invalid[url] = (count, monotonic() + COOL_OFF)

    def gossip(self):
        while not self.halted.is_set():
            try:
                path, payload = self.outbox.get(timeout=0.2)
            except Empty:
                continue
            for url in self.urls():
                if self.halted.is_set():
                    return
                if self.cooling(url):
                    continue
                try:
                    request(self.endpoint(url), path, method="POST", body=payload, limit=PEER_LIST_LIMIT)
                except ValueError as exc:
                    LOG.debug("Gossip %s to %s: %s", path, url, exc)

    def fetch(self, endpoint, path, limit, deadline):
        for delay in (0.1, 0.25, 0.5, 1):
            if self.halted.is_set():
                raise ValueError("sync stopped")
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise HTTPError(408, "sync time slice elapsed")
            try:
                return request(endpoint, path, limit=limit, timeout=min(2, remaining))
            except HTTPError as exc:
                if exc.status not in (429, 503) or delay == 1 or self.halted.wait(delay):
                    raise

    def body(self, fetch, identifier):
        limit = wire_limit(self.service.node.params.weight_limit)
        block = fetch(f"/block/{identifier.hex()}?by=id", limit)
        if type(block) is not Block or peer_header_id(block.header) != identifier:
            raise ValueError("peer returned the wrong block")
        return block

    def headers(self, fetch, anchor, start, count):
        path = f"/headers?from={start}&count={count}&tip={anchor.hex()}"
        headers = fetch(path, LIST_LIMIT)
        if (type(headers) is not list or len(headers) != count
                or any(type(h) is not Header or h.height != start + i for i, h in enumerate(headers))):
            raise ValueError("peer returned the wrong header range")
        return headers

    def walk(self, fetch, node, tip):
        reverse = []
        while tip not in node._work:
            if len(reverse) >= SHORT_FORK:
                return False
            block = self.body(fetch, tip)
            reverse.append(block)
            tip = block.header.prev_id
        for block in reversed(reverse):
            if self.halted.is_set():
                break
            self.service.accept_synced(block)
        return True

    def header_sync(self, fetch, node, active, height, tip, advertised_score):
        # Match heights on the immutable prefix of the remote advertised tip. If it
        # reorganizes during this pass, its HTTP server returns 409 and we retry later.
        low, high = 0, min(len(active) - 1, height)
        while low < high:
            middle = (low + high + 1) // 2
            header, = self.headers(fetch, tip, middle, 1)
            if peer_header_id(header) == active[middle]:
                low = middle
            else:
                high = middle - 1
        fork = active[low]
        downloaded = {}

        def lookup(identifier):
            return downloaded[identifier] if identifier in downloaded else node._header(identifier)

        cursor = fork
        score = node.chain_score(fork)
        end = min(height, low + MAX_HEADER_BRANCH)
        now = self.service.clock()
        batches = 0
        for start in range(low + 1, end + 1, HEADER_BATCH):
            for header in self.headers(fetch, tip, start, min(HEADER_BATCH, end - start + 1)):
                identifier = node.validate_header(header, cursor, lookup(cursor), lookup, now=now)
                downloaded[identifier] = header
                cursor = identifier
                score += target_work(header.target) if node.retargeting else 1
            batches += 1
        if end == height and (cursor != tip or score != advertised_score):
            raise ValueError("headers do not match the advertised tip and work")
        if score <= node.chain_score():
            return
        self.service.record_header_sync(batches=batches)
        for identifier in downloaded:
            if self.halted.is_set():
                return
            if identifier not in node._work and self.service.accept_synced(self.body(fetch, identifier)):
                self.service.record_header_sync(blocks=1)

    def sync_peer(self, url):
        endpoint = self.endpoint(url)
        height, tip, score = self.status(endpoint)
        deadline = monotonic() + SYNC_SLICE_SECONDS

        def fetch(path, limit):
            return self.fetch(endpoint, path, limit, deadline)

        with self.service.lock:
            self.service._available()
            node = self.service.node
            active = tuple(node._active)
            local_score = node.chain_score()
            needed = tip not in node._work and (score > local_score or not node.retargeting and score == local_score)
        if needed:
            probe = height - SHORT_FORK
            short = probe <= 0
            if 0 < probe < len(active):
                header, = self.headers(fetch, tip, probe, 1)
                short = peer_header_id(header) == active[probe]
            if not short or not self.walk(fetch, node, tip):
                self.header_sync(fetch, node, active, height, tip, score)
        if self.public and not self.halted.is_set():
            listing = request(endpoint, "/peers", limit=PEER_LIST_LIMIT)
            if (type(listing) is dict and type(listing.get("peers")) is list
                    and len(listing["peers"]) <= MAX_PEERS + 1):
                for candidate in listing["peers"]:
                    self.offer(candidate)

    def sync(self):
        while not self.halted.is_set():
            if self.public:
                self.discover()
            for url in self.urls():
                if self.halted.is_set():
                    return
                if self.cooling(url):
                    continue
                try:
                    self.sync_peer(url)
                except FutureBlock:
                    pass
                except Invalid as exc:
                    self.strike(url)
                    LOG.debug("Invalid chain from %s: %s", url, exc)
                except (*BAD_INPUT, RuntimeError) as exc:
                    LOG.debug("Sync from %s: %s", url, exc)
                    if self.public and not isinstance(exc, HTTPError):
                        with self.lock:
                            if url in self.peers:
                                errors = self.unreachable.get(url, 0) + 1
                                if errors >= 4:
                                    self.peers.pop(url, None)
                                    self.invalid.pop(url, None)
                                    self.unreachable.pop(url, None)
                                else:
                                    self.unreachable[url] = errors
                else:
                    with self.lock:
                        self.unreachable.pop(url, None)
            self.service.initial_sync.set()
            self.halted.wait(1 if self.public else 2)
