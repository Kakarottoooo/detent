"""Run the three-process Detent scenario and save the observed results."""

from contextlib import ExitStack, closing
from dataclasses import replace
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from ..chain import has_work
from ..consensus import Outpoint, Output, SigAll, Tx, TxInput, subsidy_split, txid
from . import cli, watch, wire
from .client import HTTPError, post, request
from .genesis import load_genesis


REPORT = Path(__file__).resolve().parents[1] / "results" / "devnet.json"


def until(label, read, timeout=25):
    deadline = monotonic() + timeout
    last_error = None
    while monotonic() < deadline:
        try:
            result = read()
            if result:
                return result
        except ValueError as exc:
            last_error = str(exc)
        sleep(0.1)
    raise AssertionError(f"timed out waiting for {label}; last error: {last_error}")


class Process:
    def __init__(self, directory):
        self.directory = directory
        self.port = 0
        self.url = None
        self.child = None
        self.log = directory / "node.log"

    def start(self, *, miner=None, interval=0.7):
        args = ["run", "--dir", str(self.directory), "--port", str(self.port)]
        if miner is not None:
            args.extend(["--mine", "--block-time", str(interval), "--miner-lock", miner])
        self.launch(args)

        def ready():
            lines = self.log.read_text(encoding="utf-8", errors="replace").splitlines()
            if self.child.poll() is not None:
                raise AssertionError(f"{self.directory.name} exited on startup: {lines[-10:]}")
            address = next((line for line in lines if line.startswith("http://127.0.0.1:")), None)
            if address is None:
                return None
            request(address, "/status")
            return address

        self.url = until(f"{self.directory.name} startup", ready)
        self.port = int(self.url.rsplit(":", 1)[1])

    def launch(self, args):
        launch = {}
        if os.name == "nt" and sys.prefix != sys.base_prefix:
            # Own the real interpreter process instead of the Windows venv redirector.
            launch = {"executable": sys._base_executable,
                      "env": dict(os.environ, __PYVENV_LAUNCHER__=sys.executable)}
        with self.log.open("wb") as output:
            self.child = subprocess.Popen(
                [sys.executable, "-m", "prototype.net.cli", *args],
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, **launch,
            )

    def stop(self):
        if self.child is None:
            return
        if self.child.poll() is None:
            self.child.terminate()
            try:
                self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait(timeout=5)
        self.child = None

    def status(self):
        return request(self.url, "/status")


def mesh(*nodes):
    for node in nodes:
        for peer in nodes:
            if node is not peer:
                result = post(node.url, "/peers", {"url": peer.url})
                assert peer.url in result["peers"]


def at_least(node, height):
    status = node.status()
    return status if status["height"] >= height else None


def common_tip(*nodes, minimum=0):
    statuses = [node.status() for node in nodes]
    if statuses[0]["height"] >= minimum and len({status["tip"] for status in statuses}) == 1:
        return statuses[0]
    return None


def active_id(node, height):
    return request(node.url, f"/block/{height}").identifier.hex()


def rejected(call, expected):
    try:
        call()
    except HTTPError as exc:
        assert exc.status == 400, (exc.status, str(exc))
        assert expected in str(exc), str(exc)
        return {"status": exc.status, "reason": str(exc)}
    raise AssertionError(f"request was accepted; expected {expected!r}")


def oversized(url):
    # A declared oversize upload must be refused before the server reads its payload.
    with closing(HTTPConnection("127.0.0.1", int(url.rsplit(":", 1)[1]), timeout=2)) as connection:
        connection.putrequest("POST", "/tx")
        connection.putheader("Content-Length", str(wire.MAX_BYTES + 1))
        connection.putheader("Expect", "100-continue")
        connection.endheaders()
        response = connection.getresponse()
        body = wire.loads(response.read(wire.MAX_BYTES + 1))
        if response.status != 200:
            raise HTTPError(response.status, body["error"])


def send_from_cli(node, address):
    result = subprocess.run(
        [sys.executable, "-m", "prototype.net.cli", "wallet", "send", "--dir", str(node.directory),
         "--name", "alice", "--url", node.url, "--to", address, "--amount", "25"],
        capture_output=True, check=True, timeout=10,
    )
    assert b"keys are stored unencrypted" in result.stderr
    return wire.loads(result.stdout)["id"]


def check_rejections(node, genesis_path, tip):
    reference = load_genesis(genesis_path)
    for height in range(1, tip["height"] + 1):
        reference.add_block(request(node.url, f"/block/{height}"))
    candidate = reference.make_block()
    for nonce in range(1 << 16):
        invalid = replace(candidate, header=replace(candidate.header, nonce=nonce.to_bytes(8, "big")))
        if not has_work(invalid.identifier, reference.params.difficulty):
            break
    else:
        raise AssertionError("could not construct the ordinary invalid-PoW fixture")
    missing = Outpoint(bytes(len(reference.genesis_id)), 0)
    assert missing not in reference.state.utxos
    invalid_tx = Tx((TxInput(missing, SigAll(())),), candidate.transactions[0].outputs)
    cases = {
        "garbage": rejected(lambda: request(node.url, "/tx", method="POST", body=b"garbage"),
                            "Expecting value"),
        "oversized": rejected(lambda: oversized(node.url), "request body exceeds size limit"),
        "bad_proof_of_work": rejected(lambda: post(node.url, "/block", invalid), "proof of work"),
        "missing_output": rejected(lambda: post(node.url, "/tx", invalid_tx), "missing input"),
    }
    assert node.status()["tip"] == tip["tip"]
    return {"cases": cases, "oversized_declared_bytes": wire.MAX_BYTES + 1,
            "height_after": tip["height"], "tip_after": tip["tip"]}


def check_issuance(nodes, genesis_path, dev_address, height):
    """Every node, rebuilt from its own disk, holds the same issuance ledger the rules prescribe."""
    params = load_genesis(genesis_path).params
    views = [request(node.url, "/registry") for node in nodes]
    assert all(view == views[0] for view in views)
    pool = views[0]["canary_pool"]
    expected_pool = sum(subsidy_split(params, h)[2] for h in range(1, height + 1))
    assert pool and sum(pool.values()) + views[0]["pool_unissued"] == expected_pool
    dev_total = 0
    for h in range(1, height + 1):
        subsidy, dev, share = subsidy_split(params, h)
        coinbase = request(nodes[-1].url, f"/block/{h}").transactions[0]
        assert coinbase.outputs[1] == Output(dev, bytes.fromhex(dev_address))
        assert coinbase.outputs[0].value >= subsidy - dev - share
        dev_total += dev
    return {"height": height, "dev_fund_received": dev_total, "canary_pool": sum(pool.values()),
            "pool_unissued": views[0]["pool_unissued"], "canary_algorithms": len(pool)}


def check_tripwire(nodes, directory, recipient):
    a, b, c = nodes
    vault = "tripwire"
    watcher = Process(directory / "watcher")
    watcher.directory.mkdir()
    watch_file = watcher.directory / "vault.watch.json"
    state_file = watch.default_state(watch_file)

    def wallet(action, *args):
        completed = subprocess.run(
            [sys.executable, "-m", "prototype.net.cli", "wallet", action, "--dir", str(a.directory),
             "--name", vault, *args], capture_output=True, check=True, timeout=15,
        )
        assert b"keys are stored unencrypted" in completed.stderr
        return wire.loads(completed.stdout)

    def watcher_status():
        if watcher.child.poll() is not None:
            raise AssertionError(f"watcher exited: {watcher.log.read_text(encoding='utf-8')}")
        if '"event":"watch_started"' not in watcher.log.read_text(encoding="utf-8"):
            return None
        return watch.watch_status(state_file)

    b.stop()
    b.start(miner=recipient, interval=1.0)
    mesh(*nodes)
    address = wallet("vault-new", "--stages", "3", "--delay", "3")
    wallet("vault-export-watch", "--watch-file", str(watch_file))
    try:
        watcher.launch(["watch", "--node", a.url, "--node", b.url, "--node", c.url,
                        "--watch-file", str(watch_file), "--owner-file", address["owner_file"]])
        until("watcher catching up", lambda: watcher_status() and watcher_status()["height"] is not None)
        funded = wallet("vault-fund", "--from", "alice", "--amount", "162", "--url", a.url)
        identifier = funded["id"]
        until("vault funding on C", lambda: request(c.url, f"/utxo/{identifier}/0"))
        announced = wallet("vault-announce", "--url", a.url, "--to", recipient)

        def seen_pending():
            status = watcher_status()
            return next((coin for coin in status["vaults"][0]["coins"] if coin["pending"]), None)

        pending = until("watcher recording the owner's pending coin", seen_pending)
        assert pending["last_veto"] is None and pending["fallback"] == address["fallback"]
        until("pending coin maturing on A", lambda: at_least(a, announced["mature_height"] - 1))
        finalized = wallet("vault-finalize", "--url", a.url, "--announce", announced["id"])

        def paid(node):
            coins = request(node.url, f"/utxos/{recipient}")["coins"]
            return any(coin.output.value == 151 for _, coin in coins)

        until("finalized vault payment on A, B and C", lambda: all(paid(node) for node in nodes))
        until("watcher processing the finalized coin",
              lambda: not watcher_status()["vaults"][0]["coins"])
        events = [wire.loads(line.encode()) for line in watcher.log.read_text(encoding="utf-8").splitlines()]
        assert any(event["event"] == "block" for event in events)
        assert not any(event["event"].startswith("veto_") for event in events)
        return {"fund": identifier, "announce": announced["id"], "finalize": finalized["id"],
                "value_on_all_three_nodes": 151, "watcher_vetoes": 0,
                "watcher_height": watcher_status()["processed_height"]}
    finally:
        watcher.stop()


def exercise(directory):
    start = monotonic()
    genesis_path = directory / "detent.json"
    config = cli.new_genesis(genesis_path, difficulty=4)
    addresses = config["addresses"]
    nodes = [Process(directory / name) for name in ("a", "b", "c")]
    a, b, c = nodes
    results = {"genesis": config["genesis"], "difficulty": 4}
    with ExitStack() as cleanup:
        for node in nodes:
            cleanup.callback(node.stop)
            cli.init(node.directory, genesis_path)
        cli.init(a.directory, genesis_path, Path(config["wallets"]), ("alice",))
        a.start()
        b.start(miner=addresses["bob"])
        c.start()
        mesh(a, b, c)
        assert all(node.status()["genesis"] == config["genesis"] for node in nodes)
        results["ports"] = {node.directory.name: node.port for node in nodes}

        identifier = send_from_cli(a, addresses["bob"])
        outpoint_path = f"/utxo/{identifier}/0"
        coin_b = until("B mining A's transaction", lambda: request(b.url, outpoint_path))
        coin_c = until("C receiving B's block", lambda: request(c.url, outpoint_path))
        assert coin_c == coin_b and coin_c.output.value == 25
        assert coin_c.output.lock_root.hex() == addresses["bob"]
        headers = request(b.url, "/headers?from=1&count=256")
        mined = None
        for header in headers:
            block = request(b.url, f"/block/{header.height}")
            if identifier in {txid(block.header.suite, tx).hex() for tx in block.transactions[1:]}:
                mined = block
                break
        assert mined is not None, "B did not include the transaction in its active chain"
        assert any(output.lock_root.hex() == addresses["bob"]
                   for output in mined.transactions[0].outputs)
        assert active_id(c, mined.header.height) == mined.identifier.hex()
        results["a"] = {"txid": identifier, "value_on_c": coin_c.output.value,
                        "mined_on_b_at_height": mined.header.height, "block": mined.identifier.hex()}

        before = c.status()
        c.stop()
        until("B advancing with C offline", lambda: at_least(b, before["height"] + 4))
        b.stop()
        b.start()
        mesh(a, b)
        advanced = b.status()
        c.start()
        replayed = c.status()
        assert before["height"] <= replayed["height"] < advanced["height"], (before, replayed, advanced)
        assert active_id(c, before["height"]) == before["tip"]
        mesh(a, b, c)
        base = until("C catching up", lambda: common_tip(a, b, c, minimum=advanced["height"]))
        assert base["tip"] == advanced["tip"]
        results["b"] = {"height_before": before["height"], "tip_before": before["tip"],
                        "height_replayed": replayed["height"], "tip_replayed": replayed["tip"],
                        "height_after": base["height"], "tip_after": base["tip"],
                        "blocks_caught_up": base["height"] - replayed["height"]}

        for node in nodes:
            node.stop()
        a.start(miner=addresses["alice"], interval=0.65)
        b.start(miner=addresses["bob"], interval=0.9)
        assert a.status()["peers"] == b.status()["peers"] == []
        until("B mining its isolated fork", lambda: at_least(b, base["height"] + 2))
        b.stop()
        b.start()
        tip_b = b.status()
        until("A building the longer isolated fork", lambda: at_least(a, tip_b["height"] + 2))
        a.stop()
        a.start()
        tip_a = a.status()
        fork_height = base["height"] + 1
        assert active_id(a, fork_height) != active_id(b, fork_height)
        old_b = {h: active_id(b, h) for h in range(fork_height, tip_b["height"] + 1)}
        c.start()
        mesh(a, b, c)
        joined = until("three nodes converging after the partition", lambda: common_tip(a, b, c))
        assert joined["tip"] == tip_a["tip"] and joined["height"] == tip_a["height"]
        reorganized = sum(active_id(b, h) != old for h, old in old_b.items())
        assert reorganized == tip_b["height"] - base["height"] >= 2
        assert active_id(b, base["height"]) == base["tip"]
        assert request(b.url, f"/block/{tip_b['tip']}?by=id").identifier.hex() == tip_b["tip"]
        results["c"] = {"ancestor_height": base["height"], "ancestor": base["tip"],
                        "a_height": tip_a["height"], "a_tip": tip_a["tip"],
                        "b_height": tip_b["height"], "b_tip": tip_b["tip"],
                        "joined_height": joined["height"], "joined_tip": joined["tip"],
                        "orphaned_blocks_on_b": reorganized,
                        "replacement_blocks_on_b": joined["height"] - base["height"]}

        results["d"] = check_rejections(a, genesis_path, joined)

        for node in nodes:
            node.stop()
        for node in nodes:
            node.start()
        restarted = {node.directory.name: node.status() for node in nodes}
        assert all(status["tip"] == joined["tip"] and status["height"] == joined["height"]
                   and not status["peers"] for status in restarted.values())
        assert request(b.url, f"/block/{tip_b['tip']}?by=id").identifier.hex() == tip_b["tip"]
        results["e"] = {"heights": {name: status["height"] for name, status in restarted.items()},
                        "tips": {name: status["tip"] for name, status in restarted.items()},
                        "replayed_without_peers": True, "orphan_tip_replayed_on_b": True}
        results["f"] = check_issuance(nodes, genesis_path, addresses["devfund"], joined["height"])
        results["g"] = check_tripwire(nodes, directory, addresses["bob"])
    results["elapsed_ms"] = round((monotonic() - start) * 1000)
    return results


def main():
    if not __debug__:
        raise RuntimeError("run the devnet without Python optimization so assertions stay enabled")
    with TemporaryDirectory(prefix="detent-devnet-") as directory:
        result = exercise(Path(directory))
    report = Path(os.environ.get("DETENT_DEVNET_REPORT", REPORT))
    report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Detent devnet passed (a)-(g) in {result['elapsed_ms'] / 1000:.1f}s. {report}")


if __name__ == "__main__":
    main()
