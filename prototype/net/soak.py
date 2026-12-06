"""Exercise three independent public-mode node processes over loopback only."""

from contextlib import ExitStack
from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import signal
from socket import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, time

from ..chain import check_supply, target_work
from ..codec import DEFAULT_SUITE, digest, encode
from ..consensus import Canary, txid
from ..presets import detent_public_testnet_params
from ..wallet import Wallet, immediate
from . import cli, wire
from .client import HTTPError, request
from .devnet import at_least, common_tip, until
from .files import read_json, write_json
from .genesis import configuration, load_genesis
from .store import BlockStore


REPORT = Path(__file__).resolve().parents[1] / "results" / "testnet_soak.json"
PREFIX = 1024
SPACING = 1
WINDOW = 12
MAX_RUNTIME = 570  # Keep time for force-cleanup before the ten minute limit.
SECOND_CLIENT = ("127.0.0.2", 0)
CONTROL_CLIENT = ("127.0.0.4", 0)


class SoakNode:
    def __init__(self, directory, port, end):
        self.directory = directory
        self.url = f"http://127.0.0.1:{port}"
        self.port = port
        self.end = end
        self.child = None
        self.log = directory / "node.log"

    def start(self, *, seed=None, miner=None, pool_bytes=None):
        args = ["run", "--dir", str(self.directory), "--port", str(self.port), "--host", "127.0.0.1",
                "--public", "--public-url", self.url, "--allow-loopback-peers-for-tests"]
        if seed is not None:
            args += ["--seed", seed]
        if miner is not None:
            args += ["--mine", "--miner-lock", miner.hex()]
        if pool_bytes is not None:
            args += ["--mempool-bytes", str(pool_bytes)]
        interpreter = sys.executable
        launch = {}
        entry = ["-m", "prototype.net.cli"]
        if os.name == "nt":
            if sys.prefix != sys.base_prefix:
                interpreter = sys._base_executable
                launch["env"] = dict(os.environ, __PYVENV_LAUNCHER__=sys.executable)
            # A Windows CI runner may have no shared console. Deliver Python's
            # SIGBREAK in the real node process when the orchestrator writes to it.
            entry = ["-c", "from prototype.net.soak import windows_child; windows_child()"]
            launch["creationflags"] = subprocess.CREATE_NO_WINDOW
        with self.log.open("ab") as output:
            self.child = subprocess.Popen([interpreter, "-B", *entry, *args], stdin=subprocess.PIPE,
                                          stdout=output, stderr=subprocess.STDOUT, **launch)

        def ready():
            if self.child.poll() is not None:
                lines = self.log.read_text(encoding="utf-8", errors="replace").splitlines()
                raise AssertionError(f"{self.directory.name} exited on startup: {lines[-8:]}")
            return self.status()

        return wait(self.end, f"{self.directory.name} startup", ready, 120)

    def status(self):
        return self.read("/status")

    def read(self, path):
        return request(self.url, path, source_address=CONTROL_CLIENT)

    def stop(self):
        child = self.child
        if child is None:
            return
        try:
            if child.poll() is None:
                if os.name == "nt":
                    child.stdin.write(b"q")
                    child.stdin.flush()
                else:
                    child.send_signal(signal.SIGTERM)
            assert child.wait(timeout=10) == 0, f"{self.directory.name} did not shut down cleanly"
        finally:
            self.close()

    def close(self):
        if self.child is not None:
            if self.child.poll() is None:
                self.child.kill()
                self.child.wait(timeout=5)
            self.child.stdin.close()
            self.child = None


def windows_child():
    def signal_on_command():
        if sys.stdin.buffer.read(1) == b"q":
            signal.raise_signal(signal.SIGBREAK)

    Thread(target=signal_on_command, daemon=True).start()
    raise SystemExit(cli.main())


def wait(end, label, read, cap=150):
    return until(label, read, timeout=min(cap, max(0, end - monotonic())))


def ports():
    with ExitStack() as cleanup:
        sockets = [cleanup.enter_context(socket()) for _ in range(3)]
        for reserved in sockets:
            reserved.bind(("127.0.0.1", 0))
        return [reserved.getsockname()[1] for reserved in sockets]


def prefix(directory, nodes, end):
    wallet = Wallet()
    lock = wallet.single(DEFAULT_SUITE)
    params = detent_public_testnet_params(lock.root, chain_id="detent-soak", difficulty=0, min_difficulty=0,
                                         target_spacing=SPACING, retarget_window=WINDOW, weight_limit=32_000)
    canaries = (Canary(wallet.key("ecdsa-secp256k1")),)
    path = directory / "soak-genesis.json"
    write_json(path, configuration(params, allocations=(lock.output(100_000),) * 3, canaries=canaries))
    for process in nodes:
        cli.init(process.directory, path)
    node = load_genesis(path)
    low, middle, high = node.genesis_outpoints
    txs = (
        immediate(node, low, lock, (lock.output(99_964),) + (lock.output(1),) * 16, wallet.secret),
        immediate(node, middle, lock, (lock.output(99_990),), wallet.secret),
        immediate(node, high, lock, (lock.output(99_900),), wallet.secret),
    )
    sizes = [len(encode(tx)) for tx in txs]
    assert 20 * sizes[1] < 10 * sizes[0] and sizes[2] <= sizes[0]
    node.snapshot_limit = 4
    stamp = (int(time()) - 3600 - PREFIX * SPACING) * 1000
    with BlockStore(nodes[0].directory, node.genesis_id) as store:
        for i in range(1, PREFIX + 1):
            assert monotonic() < end, "prefix generation exceeded the soak deadline"
            block = node.mine(timestamp=stamp + i * SPACING * 1000)
            store.append(node.tip, block, wire.dumps(block))
        store.flush()
    shutil.copyfile(nodes[0].directory / "blocks.sqlite3", nodes[1].directory / "blocks.sqlite3")
    supply = check_supply(node)
    return node.genesis_id.hex(), node.tip.hex(), (txs, sizes, supply)


def intervals(a, base, count):
    headers = a.read(f"/headers?from={base}&count={count + 1}")
    assert len(headers) == count + 1
    elapsed = (headers[-1].timestamp - headers[0].timestamp) / 1000
    assert elapsed > 0
    return {"from_height": base, "to_height": base + count, "blocks": count, "mean_s": elapsed / count,
            "work_per_s": sum(target_work(h.target) for h in headers[1:]) / elapsed,
            "targets": list(dict.fromkeys(h.target for h in headers[1:]))}


def observe(a, end, label, base, *, changed=True):
    settled_base = base + 2 * WINDOW if changed else base
    wait(end, f"{label} first settled intervals", lambda: at_least(a, settled_base + 3 * WINDOW))
    if not changed:
        settled = intervals(a, settled_base, 3 * WINDOW)
        assert abs(settled["mean_s"] - SPACING) <= 0.40 * SPACING, (label, settled)
        return {"settled": settled}
    early = intervals(a, base, WINDOW)
    early_error = abs(early["mean_s"] - SPACING)
    samples = []
    # Inspect predetermined cumulative samples. Every extra window is included
    # in the next mean, and no later range can replace the first settled blocks.
    for windows in (3, 5, 7):
        count = windows * WINDOW
        wait(end, f"{label} {windows}-window mean", lambda: at_least(a, settled_base + count))
        settled = intervals(a, settled_base, count)
        samples.append(settled)
        settled_error = abs(settled["mean_s"] - SPACING)
        if settled_error <= 0.40 * SPACING and settled_error < early_error:
            break
    else:
        raise AssertionError((label, "mean did not converge toward the target", early, samples))
    assert len(set(early["targets"] + settled["targets"])) > 1, (label, "work target never changed")
    return {"early": early, "settled": settled, "settled_samples": samples}


def first_mined(a, start, miner):
    cursor = start

    def find():
        nonlocal cursor
        height = a.status()["height"]
        while cursor <= height:
            if a.read(f"/block/{cursor}").transactions[0].outputs[0].lock_root == miner:
                return cursor
            cursor += 1
        return None

    return find


def request_controls(node):
    accepted, limited, honest = 0, 0, 0
    for i in range(240):
        try:
            request(node.url, "/status", source_address=SECOND_CLIENT)
            accepted += 1
        except HTTPError as exc:
            assert exc.status == 429 and "rate limit" in str(exc), (exc.status, str(exc))
            limited += 1
        if i % 12 == 0:
            assert node.status()["height"] >= PREFIX
            honest += 1
    assert accepted > 0 and limited > 0 and honest == 20, (accepted, limited, honest)

    # A loopback address independent of the previous token bucket.
    bad_address = ("127.0.0.3", 0)
    block = node.read(f"/block/{node.status()['height']}")
    malformed = replace(block, header=replace(block.header, prev_id=block.identifier, height=block.header.height + 1,
                                               timestamp=block.header.timestamp + 1, target=None))
    orphan = replace(malformed, header=replace(malformed.header, prev_id=bytes(len(block.identifier))))

    def rejected(value, message):
        try:
            request(node.url, "/block", method="POST", body=wire.dumps(value), source_address=bad_address)
        except HTTPError as exc:
            assert exc.status == 400 and message in str(exc), (exc.status, str(exc))
        else:
            raise AssertionError("bad block submission was accepted")

    for _ in range(4):
        rejected(block, "duplicate")
        rejected(orphan, "unknown previous")
    assert request(node.url, "/status", source_address=bad_address)["height"] == block.header.height
    for _ in range(3):
        rejected(malformed, "claimed work target")
    try:
        request(node.url, "/status", source_address=bad_address)
    except HTTPError as exc:
        assert exc.status == 429 and "cool-off" in str(exc), (exc.status, str(exc))
    else:
        raise AssertionError("invalid blocks did not trigger a cool-off")
    assert node.status()["tip"] == block.identifier.hex()
    return {"budget": {"normal_responses": accepted, "http_429": limited, "honest_client_successes": honest},
            "cool_off": {"invalid_blocks": 3, "duplicates_exempt": 4, "orphans_exempt": 4, "http_status": 429}}


def pool_check(a, c, txs, sizes):
    limit = sizes[0] + sizes[1]
    identifiers = [txid(DEFAULT_SUITE, tx).hex() for tx in txs]
    for identifier, tx in zip(identifiers, txs):
        assert request(c.url, "/tx", method="POST", body=wire.dumps(tx), source_address=CONTROL_CLIENT)["id"] == identifier

    def pending():
        return {txid(DEFAULT_SUITE, tx).hex() for tx in c.read("/mempool")}

    assert pending() == set(identifiers[1:])
    assert c.status()["mempool_bytes"] == sum(sizes[1:]) <= limit
    c.stop()
    saved = read_json(c.directory / "mempool.json")
    assert {txid(DEFAULT_SUITE, tx).hex() for tx in saved} == set(identifiers[1:])
    peers = read_json(c.directory / "peers.json")
    assert a.url in peers
    restarted = c.start(pool_bytes=limit)  # use only the persisted peers on startup
    assert restarted["mempool_size"] == 2 and pending() == set(identifiers[1:])
    wait(c.end, "persisted peer re-handshake", lambda: a.url in c.status()["peers"])
    return {"capacity_bytes": limit, "before_restart_bytes": sum(sizes[1:]), "after_restart": len(pending()),
            "evicted": {"fee": 20, "bytes": sizes[0], "txid": identifiers[0]},
            "retained_fees": [10, 100], "retained_txids": identifiers[1:], "persisted_peers": len(peers)}


def exercise(directory, start, results):
    end = start + MAX_RUNTIME
    with ExitStack() as cleanup:
        a, b, c = nodes = [SoakNode(directory / name, port, end) for name, port in zip("abc", ports())]
        for process in nodes:
            cleanup.callback(process.close)
        genesis, prefix_tip, (txs, sizes, prefix_supply) = prefix(directory, nodes, end)
        results.update(genesis=genesis, target_seconds=SPACING, window_blocks=WINDOW, prefix_supply=prefix_supply)
        print(f"Pre-generated {PREFIX} blocks in {monotonic() - start:.1f}s.", flush=True)
        miner_a, miner_b = (digest(DEFAULT_SUITE, f"soak-miner-{name}") for name in "ab")
        a.start(miner=miner_a)
        b.start(seed=a.url)
        assert not (c.directory / "blocks.sqlite3").exists()
        catch_start = monotonic()
        c.start(seed=a.url, pool_bytes=sum(sizes[:2]))

        def caught_up():
            status = c.status()
            return status if status["header_sync_blocks"] >= PREFIX else None

        d = wait(end, "late node header-first sync", caught_up)
        assert c.read(f"/block/{PREFIX}").identifier.hex() == prefix_tip
        assert d["genesis"] == genesis and d["header_sync_batches"] >= 4
        results["catch_up"] = {"started_at": 0, "confirmed_prefix_height": PREFIX, "height_at_check": d["height"],
                               "header_sync_blocks": d["header_sync_blocks"], "batches": d["header_sync_batches"],
                               "seconds": monotonic() - catch_start}
        wait(end, "peer discovery", lambda: all(len(process.status()["peers"]) == 2 for process in nodes))
        results["discovered_neighbors_per_node"] = [2, 2, 2]
        print(f"Late node verified {d['header_sync_blocks']} bodies after headers.", flush=True)

        def warmed():
            status = a.status()
            header, = a.read(f"/headers?from={status['height']}&count=1&tip={status['tip']}")
            return status["height"] if target_work(header.target) >= 1 << 12 else None

        base = wait(end, "one miner warming up", warmed)
        results["one_miner"] = observe(a, end, "one miner", base, changed=False)
        print(f"One miner: {results['one_miner']['settled']['mean_s']:.3f}s.", flush=True)

        b.stop()
        marker_start = a.status()["height"] + 1
        b.start(seed=a.url, miner=miner_b)
        marker = wait(end, "second miner's first accepted block", first_mined(a, marker_start, miner_b))
        results["two_miners"] = {"first_second_miner_height": marker,
                                 **observe(a, end, "two miners", marker - 1)}
        settled = results["two_miners"]["settled"]
        winners = {a.read(f"/block/{h}").transactions[0].outputs[0].lock_root
                   for h in range(settled["from_height"] + 1, settled["to_height"] + 1)}
        assert {miner_a, miner_b} <= winners, "both real miners must appear in the settled sample"
        print(f"Two miners: {settled['mean_s']:.3f}s.", flush=True)

        b.stop()
        base = a.status()["height"]
        results["after_removal"] = observe(a, end, "after miner removal", base)
        last = a.read(f"/block/{results['after_removal']['settled']['to_height']}")
        assert last.transactions[0].outputs[0].lock_root == miner_a
        a.stop()
        a.start()
        b.start(seed=a.url)
        final = wait(end, "stable common tip", lambda: common_tip(a, b, c, minimum=base + 5 * WINDOW))
        print(f"One miner again: {results['after_removal']['settled']['mean_s']:.3f}s, height {final['height']}.",
              flush=True)
        results.update(request_controls(c))
        results["mempool"] = pool_check(a, c, txs, sizes)
        final = wait(end, "stable tip after restart", lambda: common_tip(a, b, c, minimum=final["height"]))
        supplies = [process.read("/supply") for process in nodes]
        assert supplies[0] == supplies[1] == supplies[2]
        assert supplies[0]["issued_supply"] == supplies[0]["held_supply"]
        results["final"] = {"height": final["height"], "tip": final["tip"], "chain_work": final["chain_work"],
                            "supply": supplies[0], "nodes_agree": 3}
        for process in nodes:
            process.stop()
        results["graceful_shutdown"] = "Python SIGBREAK over a child pipe" if os.name == "nt" else "SIGTERM"


def main():
    if not __debug__:
        raise RuntimeError("run the soak without Python optimization so assertions stay enabled")
    start = monotonic()
    results = {}
    try:
        with TemporaryDirectory(prefix="detent-soak-") as directory:
            exercise(Path(directory), start, results)
        assert monotonic() - start < 600, "soak ran longer than ten minutes"
        results["passed"] = True
    except BaseException as exc:
        results.update(passed=False, error=f"{type(exc).__name__}: {exc}")
        raise
    finally:
        results["elapsed_seconds"] = round(monotonic() - start, 3)
        REPORT.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Detent testnet soak passed in {results['elapsed_seconds']:.1f}s. {REPORT}")


if __name__ == "__main__":
    main()
