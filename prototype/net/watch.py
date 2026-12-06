"""Resumable HTTP tripwire watcher. Its only signing-related data are watch positions."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from threading import Event
from time import monotonic

from ..chain import Block, header_id
from ..codec import digest_size
from ..consensus import Status, Tx, claim_commitment
from ..wallet import Watcher
from . import vault_wallet, wire
from .client import HTTPError, hex_id, peer_url, post, request
from .files import lease
from .server import VAULT_KEY_LIMIT, VAULT_ROOT_LIMIT


SCAN_BATCH = 32
MAX_BACKOFF = 30


def default_state(watch_file):
    return watch_file.with_name(watch_file.name + ".state.sqlite3")


def watch_status(path):
    if not path.is_file():
        raise ValueError(f"watch state does not exist: {path}")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN")
        height, identifier = db.execute("SELECT height, id FROM checkpoint ORDER BY height DESC LIMIT 1").fetchone()
        row = db.execute("SELECT payload FROM summary WHERE slot = 1").fetchone()
        summary = wire.loads(row[0]) if row is not None else {"height": None, "vaults": []}
        for vault in summary["vaults"]:
            for coin in vault["coins"]:
                source = coin.pop("veto_source")
                coin["overdue"] = source is not None and coin["blocks_until_maturity"] == 0
                coin["last_veto"] = None
                if source is not None:
                    row = db.execute("SELECT outcomes FROM vetoes WHERE height = ? AND point = ?",
                                     (source, coin["outpoint"])).fetchone()
                    if row is not None:
                        coin["last_veto"] = wire.loads(row[0]) or None
        recent = [{"outpoint": point, "announce_height": height, "last_veto": wire.loads(outcomes)}
                  for height, point, outcomes in db.execute(
                      "SELECT height, point, outcomes FROM vetoes ORDER BY height DESC, point LIMIT 20")]
        return {"processed_height": height, "processed_block": identifier.hex(),
                "height": summary["height"], "vaults": summary["vaults"], "recent_vetoes": recent}


class WatchService:
    """Inject a Watcher-compatible object with saw(tx) and vetoes(node_view, block)."""

    def __init__(self, nodes, watch_files, state_path, *, watcher=None, owner_files=(), payee=None, log=print):
        self.nodes = tuple(dict.fromkeys(map(peer_url, nodes)))
        if not self.nodes or not watch_files:
            raise ValueError("at least one node and watch file are required")
        vaults = [vault_wallet.load_watch(path) for path in watch_files]
        self.genesis = vaults[0][1]
        if any(genesis != self.genesis for _, genesis, _, _ in vaults):
            raise ValueError("watch files must share a genesis")
        self.vaults = {vault.stages[0].root: (name, vault) for name, _, vault, _ in vaults}
        locks, keys = {}, {}
        for _, _, vault, watched in vaults:
            locks.update((lock.root, lock) for lock in vault.stages)
            for key, watch_key in watched.items():
                # The same vault may have been shared in several files with different positions.
                slots = set(keys[key].positions).union(watch_key.positions) if key in keys else watch_key.positions
                keys[key] = type(watch_key)(key.alg_id, tuple(sorted(slots)))
        self.roots = tuple(sorted(locks))
        if len(self.roots) > VAULT_ROOT_LIMIT:
            raise ValueError(f"watch service supports up to {VAULT_ROOT_LIMIT} distinct stage roots")
        self.watcher = (Watcher(locks.values(), keys, payee=payee, veto_payee=False)
                        if watcher is None else watcher)
        self.owner_files = tuple(map(Path, owner_files))
        self.state_path = Path(state_path)
        self.log = log
        self.approved = set()
        self.backoff = {}
        self.sent = set()
        self.sent_tip = None
        self.active_vetoes = set()

    def __enter__(self):
        self.db = sqlite3.connect(self.state_path)
        try:
            self.db.execute("PRAGMA journal_mode = WAL")
            self.db.execute("PRAGMA synchronous = FULL")
            with self.db:
                self.db.execute("CREATE TABLE IF NOT EXISTS config (slot INTEGER PRIMARY KEY, identity BLOB)")
                self.db.execute("CREATE TABLE IF NOT EXISTS checkpoint (height INTEGER PRIMARY KEY, id BLOB, work TEXT)")
                self.db.execute("""CREATE TABLE IF NOT EXISTS vetoes (
                    height INTEGER, point TEXT, coin BLOB, tx BLOB, outcomes BLOB, PRIMARY KEY (point, height))""")
                self.db.execute("""CREATE TABLE IF NOT EXISTS claims (
                    algorithm TEXT PRIMARY KEY, height INTEGER NOT NULL, payload BLOB NOT NULL)""")
                self.db.execute("CREATE TABLE IF NOT EXISTS summary (slot INTEGER PRIMARY KEY, payload BLOB)")
                identity = wire.dumps((self.genesis, self.roots))
                self.db.execute("INSERT OR IGNORE INTO config VALUES (1, ?)", (identity,))
                if self.db.execute("SELECT identity FROM config WHERE slot = 1").fetchone() != (identity,):
                    raise ValueError("watch state belongs to a different genesis or set of vault locks")
                self.db.execute("INSERT OR IGNORE INTO checkpoint VALUES (0, ?, '0')", (self.genesis,))
            self.workers = ThreadPoolExecutor(max_workers=min(len(self.nodes), 8))
            height, identifier, _ = self.checkpoint()
            self.event("watch_started", height=height, block=identifier.hex(), nodes=list(self.nodes))
            return self
        except BaseException:
            self.db.close()
            raise

    def __exit__(self, *_):
        self.workers.shutdown()
        self.db.close()

    def event(self, name, **details):
        line = wire.dumps({"event": name, **details}).decode()
        if self.log is print:
            print(line, flush=True)
        else:
            self.log(line)

    def checkpoint(self):
        height, identifier, work = self.db.execute(
            "SELECT height, id, work FROM checkpoint ORDER BY height DESC LIMIT 1").fetchone()
        return height, identifier, int(work)

    def _approve(self):
        for path in self.owner_files:
            for tx in vault_wallet.read_owner_announces(path).values():
                encoded = wire.dumps(tx)
                if encoded not in self.approved:
                    self.watcher.saw(tx)
                    self.approved.add(encoded)

    def _submit(self, url, tx):
        try:
            result = post(url, "/tx", tx)
            return True, result["id"], None
        except ValueError as exc:
            return False, str(exc), exc.status if isinstance(exc, HTTPError) else None

    def _retry(self, url, reason):
        delay = min(MAX_BACKOFF, self.backoff.get(url, (0, 0))[1] * 2 or 1)
        self.backoff[url] = (monotonic() + delay, delay)
        self.event("node_retry", node=url, reason=reason, retry_seconds=delay)

    def _sources(self):
        candidates = [url for url in self.nodes if self.backoff.get(url, (0, 0))[0] <= monotonic()]
        jobs = {url: self.workers.submit(request, url, "/status") for url in candidates}
        sources = []
        for url, result in jobs.items():
            try:
                status = result.result()
                if hex_id(status["genesis"]) != self.genesis:
                    raise ValueError("node has a different genesis")
                if type(status["height"]) is not int or type(status["chain_work"]) is not int:
                    raise ValueError("invalid node status")
                status["tip"] = hex_id(status["tip"])
            except (KeyError, TypeError, ValueError) as exc:
                self._retry(url, str(exc))
                continue
            if self.backoff.pop(url, None) is not None:
                self.event("node_recovered", node=url, height=status["height"])
            sources.append((url, status))
        return sources

    def _header_id(self, url, target, height):
        if height == 0:
            return self.genesis
        headers = request(url, f"/headers?from={height}&count=1&tip={target.hex()}")
        if len(headers) != 1 or headers[0].height != height:
            raise ValueError("active header missing")
        return header_id(headers[0])

    def _rewind(self, url, target, height, identifier, remote_height):
        limit = min(height, remote_height)
        if limit == height and self._header_id(url, target, height) == identifier:
            return height, identifier
        # Prefix agreement is monotone, so even a deep reorg needs few HTTP requests.
        low, high = 0, limit + 1
        while low + 1 < high:
            middle = (low + high) // 2
            old = self.db.execute("SELECT id FROM checkpoint WHERE height = ?", (middle,)).fetchone()[0]
            if old == self._header_id(url, target, middle):
                low = middle
            else:
                high = middle
        fork = self.db.execute("SELECT id FROM checkpoint WHERE height = ?", (low,)).fetchone()[0]
        with self.db:
            self.db.execute("DELETE FROM checkpoint WHERE height > ?", (low,))
            self.db.execute("DELETE FROM vetoes WHERE height > ?", (low,))
            self.db.execute("DELETE FROM claims WHERE height > ?", (low,))
            self.db.execute("DELETE FROM summary")
        self.event("reorg", node=url, old_height=height, fork_height=low, fork=fork.hex())
        return low, fork

    def _coins(self, view):
        return {point: coin for _, vault in self.vaults.values()
                for point, coin, info in vault_wallet.vault_coins(vault, view) if info["matches_vault"]}

    def _block(self, url, height, previous):
        block = request(url, f"/block/{height}")
        if type(block) is not Block or block.header.height != height or block.header.prev_id != previous:
            raise ValueError("active branch changed during block scan")
        identifier = block.identifier
        current = vault_wallet.view(url, self.roots, at=identifier)
        if current["tip"] != identifier or current["height"] != height or current["genesis"] != self.genesis:
            raise ValueError("block and vault view disagree")
        coins = self._coins(current)
        adapter = vault_wallet.node_view(current)
        adapter.state.utxos = coins
        if any(tx.final_outputs for tx in block.transactions):
            # The owner may have signed after this poll began. Read the record after seeing the block.
            self._approve()
        objections = self.watcher.vetoes(adapter, block)
        inspect_claims = getattr(self.watcher, "claims", None)
        claims = inspect_claims(block) if inspect_claims is not None else ()
        queued = []
        with self.db:
            self.db.execute("INSERT INTO checkpoint VALUES (?, ?, ?)", (height, identifier, str(current["chain_work"])))
            self.db.executemany("INSERT OR IGNORE INTO claims VALUES (?, ?, ?)",
                                ((claim.alg_id, height, wire.dumps(claim)) for claim in claims))
            for tx in objections:
                point = tx.inputs[0].outpoint
                coin = coins.get(point)
                if coin is None or coin.announce is None:
                    self.event("veto_skipped", outpoint=vault_wallet.outpoint_text(point), reason="pending coin absent")
                    continue
                outpoint = vault_wallet.outpoint_text(point)
                encoded_coin = wire.dumps(coin)
                if self._flight(outpoint, encoded_coin) is not None:
                    continue
                self.db.execute("INSERT INTO vetoes VALUES (?, ?, ?, ?, ?)",
                                (height, outpoint, encoded_coin, wire.dumps(tx), wire.dumps({})))
                queued.append(outpoint)
        self.event("block", node=url, height=height, block=identifier.hex(), vetoes=len(queued))
        for outpoint in queued:
            self.event("veto_queued", height=height, outpoint=outpoint)
        for point, coin in coins.items():
            if coin.announce is not None and height >= coin.announce[0].mature_height:
                outpoint = vault_wallet.outpoint_text(point)
                if self._flight(outpoint, wire.dumps(coin)) is not None:
                    self.event("overdue", height=height, block=identifier.hex(), outpoint=outpoint,
                               mature_height=coin.announce[0].mature_height)
        return current

    def _flight(self, point, coin):
        return self.db.execute("SELECT height, tx, outcomes FROM vetoes WHERE point = ? AND coin = ? "
                               "ORDER BY height DESC LIMIT 1", (point, coin)).fetchone()

    def _send(self, point, flight, urls, height):
        source, payload, outcome_data = flight
        tx, outcomes = wire.loads(payload), wire.loads(outcome_data)
        jobs = {}
        for url in urls:
            if (point, url) not in self.sent and self.backoff.get(url, (0, 0))[0] <= monotonic():
                self.event("veto_submit", node=url, height=height, outpoint=point,
                           reason="retry while pending" if url in outcomes else "first attempt to node")
                jobs[url] = self.workers.submit(self._submit, url, tx)
        for url, result in jobs.items():
            accepted, response, code = result.result()
            outcome = {"height": height, "block": self.sent_tip.hex(),
                       "at": datetime.now(timezone.utc).isoformat(), "accepted": accepted}
            outcome.update({"id": response} if accepted else {"reason": response})
            outcomes[url] = outcome
            with self.db:
                self.db.execute("UPDATE vetoes SET outcomes = ? WHERE height = ? AND point = ?",
                                (wire.dumps(outcomes), source, point))
            self.event("veto_result", node=url, outpoint=point, **outcome)
            if not accepted and (code is None or code in (408, 429) or code >= 500):
                self._retry(url, response)
            else:
                self.sent.add((point, url))

    def _update_status(self, current, urls):
        height, identifier = current["height"], current["tip"]
        if identifier != self.sent_tip:
            self.sent.clear()
            self.sent_tip = identifier
        summary = {"height": height, "vaults": []}
        active = set()
        for name, vault in self.vaults.values():
            coins = []
            for _, coin, info in vault_wallet.vault_coins(vault, current):
                point = info["outpoint"]
                flight = self._flight(point, wire.dumps(coin)) if info["pending"] and info["matches_vault"] else None
                info["veto_source"] = flight[0] if flight is not None else None
                if flight is not None:
                    active.add(point)
                    self._send(point, flight, urls, height)
                coins.append(info)
            summary["vaults"].append({"name": name, **vault_wallet.address(vault), "coins": coins})
        encoded = wire.dumps(summary)
        with self.db:
            self.db.execute("INSERT INTO summary VALUES (1, ?) ON CONFLICT(slot) DO UPDATE SET payload = excluded.payload "
                            "WHERE summary.payload != excluded.payload", (encoded,))
        for point in sorted(self.active_vetoes - active):
            self.event("veto_stopped", height=height, outpoint=point, reason="pending coin left the active chain")
        self.active_vetoes = active

    def _send_claims(self, source, current, urls):
        suite, height = current["suite"], current["height"]
        waiting = {}
        ready = {}
        for algorithm, payload in self.db.execute("SELECT algorithm, payload FROM claims ORDER BY algorithm"):
            claim = wire.loads(payload)
            if claim.payee is not None and len(claim.payee) != digest_size(suite):
                claim = replace(claim, payee=None)
            broken = current["registry"][algorithm].status == Status.BROKEN
            pooled = current["canary_pool"].get(algorithm, 0)
            if claim.payee is not None and pooled:
                waiting[claim_commitment(suite, claim)] = claim
            elif not broken:
                ready[algorithm] = Tx((), (), claims=(claim,))
        digests = tuple(waiting)
        for start in range(0, len(digests), VAULT_KEY_LIMIT):
            batch = digests[start:start + VAULT_KEY_LIMIT]
            view = vault_wallet.view(source, self.roots, at=current["tip"], commitments=batch)
            for commitment in batch:
                claim = waiting[commitment]
                recorded = view["claim_commitments"].get(commitment)
                if recorded is None:
                    ready[claim.alg_id] = Tx((), (), commitments=(commitment,))
                elif height + 1 - recorded >= current["claim_wait"]:
                    ready[claim.alg_id] = Tx((), (), claims=(claim,))
        for algorithm, tx in ready.items():
            payload = wire.dumps(tx)
            for url in urls:
                if (payload, url) in self.sent or self.backoff.get(url, (0, 0))[0] > monotonic():
                    continue
                accepted, response, code = self._submit(url, tx)
                self.event("claim_result", node=url, height=height, algorithm=algorithm,
                           phase="commit" if tx.commitments else "reveal", accepted=accepted)
                if not accepted and (code is None or code in (408, 429) or code >= 500):
                    self._retry(url, response)
                else:
                    self.sent.add((payload, url))

    def poll(self, *, halted=None):
        """Process a bounded batch. Return True if there is more history ready to scan."""
        self._approve()
        sources = self._sources()
        if not sources:
            return False
        height, previous, work = self.checkpoint()
        url, status = max(sources, key=lambda entry: (entry[1]["chain_work"], entry[1]["tip"] == previous))
        target, target_height = status["tip"], status["height"]
        if status["chain_work"] < work or (status["chain_work"] == work and target != previous):
            return False
        try:
            if target != previous:
                height, previous = self._rewind(url, target, height, previous, target_height)
            current = None
            for next_height in range(height + 1, min(height + SCAN_BATCH, target_height) + 1):
                if halted is not None and halted.is_set():
                    return False
                current = self._block(url, next_height, previous)
                previous = current["tip"]
            if previous != target:
                return True
            if current is None:
                current = vault_wallet.view(url, self.roots, at=target)
            urls = [source for source, _ in sources]
            self._update_status(current, urls)
            self._send_claims(url, current, urls)
        except ValueError as exc:
            self._retry(url, str(exc))
        return False


def run(nodes, watch_files, state_path, *, owner_files=(), payee=None, interval=0.5):
    halted = Event()
    with lease(state_path.with_name(state_path.name + ".lock")), WatchService(
            nodes, watch_files, state_path, owner_files=owner_files, payee=payee) as service:
        try:
            while not halted.is_set():
                try:
                    catching_up = service.poll(halted=halted)
                except (OSError, ValueError) as exc:
                    service.event("watch_retry", reason=str(exc), retry_seconds=2)
                    halted.wait(2)
                else:
                    halted.wait(0.05 if catching_up else interval)
        except KeyboardInterrupt:
            halted.set()
        finally:
            service.event("watch_stopped")
