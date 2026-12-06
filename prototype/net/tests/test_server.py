from contextlib import contextmanager
from pathlib import Path
from threading import Thread

import pytest

from prototype.consensus import Params
from prototype.net import cli, devnet, local_wallet, wire
from prototype.net.client import HTTPError, post, request
from prototype.net.files import read_json, write_json
from prototype.net.genesis import configuration, load_genesis
from prototype.net.server import NodeService, Server
from prototype.net.store import BlockStore


@contextmanager
def serving(directory, genesis_path):
    directory.mkdir(exist_ok=True)
    node = load_genesis(genesis_path)
    with BlockStore(directory, node.genesis_id) as store:
        service = NodeService(node, store, lambda: load_genesis(genesis_path))
        with Server(0, service) as http:
            thread = Thread(target=http.serve_forever, kwargs={"poll_interval": 0.05})
            thread.start()
            try:
                yield service
            finally:
                http.shutdown()
                thread.join()


def mine(service, miner=None):
    with service.lock:
        block = service.node.make_block(miner_lock=miner)
    post(service.url, "/block", block)
    return block


def test_two_node_in_process_sync_and_first_seen_equal_height(tmp_path):
    genesis = tmp_path / "detent.json"
    write_json(genesis, configuration(Params(difficulty=0)))
    with serving(tmp_path / "a", genesis) as a, serving(tmp_path / "b", genesis) as b:
        first = mine(a)
        rival = mine(b, b"r" * len(first.identifier))
        assert first.identifier != rival.identifier
        a.sync_peer(b.url)
        b.sync_peer(a.url)
        assert request(a.url, "/status")["tip"] == first.identifier.hex()
        assert request(b.url, "/status")["tip"] == rival.identifier.hex()
        assert request(b.url, f"/block/{first.identifier.hex()}?by=id") == first
        second = mine(a)
        third = mine(a)
        b.sync_peer(a.url)
        assert request(b.url, "/status")["tip"] == third.identifier.hex()
        assert request(b.url, "/headers?from=2&count=2") == [second.header, third.header]
        assert request(b.url, "/block/0")["id"] == request(a.url, "/status")["genesis"]
        assert request(b.url, "/registry")["algorithms"]
        with pytest.raises(HTTPError, match="expected a URL") as error:
            post(b.url, "/peers", {"url": f"{a.url}/redirect"})
        assert error.value.status == 400
        with pytest.raises(HTTPError, match="duplicate block id"):
            post(b.url, "/block", third)


def test_vault_cli_persists_announce_and_finalizes(tmp_path, capsys):
    genesis = tmp_path / "detent.json"
    directory = tmp_path / "a"
    config = cli.new_genesis(genesis, 0)
    cli.init(directory, genesis, Path(config["wallets"]), ("vault",))
    capsys.readouterr()

    def wallet(action, *args, name="vault", code=0):
        argv = ["wallet", action, "--dir", str(directory), "--name", name, *args]
        assert cli.main(argv) == code
        output = capsys.readouterr()
        assert "keys are stored unencrypted" in output.err
        return output.err if code else wire.loads(output.out.encode())

    with serving(directory, directory / "genesis.json") as node:
        recipient = wallet("new", "single", name="recipient")["address"]
        assert wallet("address", name="recipient")["address"] == recipient
        initial = wallet("balance", "--url", node.url)
        assert initial["confirmed"] == initial["available"] == 1000
        sent = wallet("send", "--url", node.url, "--to", recipient, "--amount", "32")
        mine(node)
        saved = read_json(directory / local_wallet.WALLET_FILE)
        assert sent["id"] in saved["vault"]["pending"]
        assert wallet("balance", "--url", node.url)["pending"][sent["id"]]["value"] == 999
        assert "immature" in wallet("finalize", "--url", node.url, "--announce", sent["id"], code=1)
        for _ in range(sent["mature_height"] - 2):
            mine(node)
        settled = wallet("finalize", "--url", node.url, "--announce", sent["id"])
        mine(node)
        assert wallet("balance", "--url", node.url, name="recipient")["confirmed"] == 32
        assert wallet("finalize", "--url", node.url, "--announce", sent["id"]) == {
            "id": settled["id"], "confirmed": True,
        }


def test_devnet_stops_all_processes_on_failure(tmp_path, monkeypatch):
    children = []
    start = devnet.Process.start

    def remember_process(node, **kwargs):
        try:
            start(node, **kwargs)
        finally:
            if node.child is not None:
                children.append(node.child)

    def fail_after_startup(*_):
        raise AssertionError("forced devnet failure")

    monkeypatch.setattr(devnet.Process, "start", remember_process)
    monkeypatch.setattr(devnet, "mesh", fail_after_startup)
    with pytest.raises(AssertionError, match="forced devnet failure"):
        devnet.exercise(tmp_path)
    assert len(children) == 3 and all(child.poll() is not None for child in children)
    for node in ("a", "b", "c"):
        # On Windows, removing this file also proves the interpreter closed its lease.
        (tmp_path / node / ".node.lock").unlink()
