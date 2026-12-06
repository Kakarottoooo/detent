from contextlib import contextmanager
from pathlib import Path
from threading import Thread

import pytest

from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Params, Tx
from prototype.net import cli, vault_wallet, watch, wire
from prototype.net.client import HTTPError, post, request
from prototype.net.devnet import until
from prototype.net.files import read_json, write_json
from prototype.net.genesis import configuration, load_genesis
from prototype.net.server import NodeService, PoolPolicy, Server
from prototype.net.store import BlockStore
from prototype.primitives import TRIPWIRE_ALGORITHMS
from prototype.wallet import Wallet, Watchtower, announce


@contextmanager
def serving(directory, genesis, *, service_type=NodeService, gossip=False, public=False):
    directory.mkdir(exist_ok=True)
    def fresh():
        return load_genesis(genesis)
    node = fresh()
    with BlockStore(directory, node.genesis_id) as store:
        service = service_type(node, store, fresh, public=public, test_loopback=public)
        with Server(0, service) as server:
            if gossip:
                service.start()
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
            thread.start()
            try:
                yield service
            finally:
                server.shutdown()
                thread.join()
                if gossip:
                    service.stop()


def mine(service, transactions=None, **options):
    with service.lock:
        block = service.node.make_block(transactions, **options)
    post(service.url, "/block", block)
    return block


def cli_result(capsys, arguments, *, code=0):
    assert cli.main(arguments) == code
    captured = capsys.readouterr()
    return wire.loads(captured.out.encode()) if code == 0 else captured.err


def test_cli_watch_export_reorg_and_restart(tmp_path, capsys):
    genesis_path = tmp_path / "testnet.json"
    created = cli.new_genesis(genesis_path, 0)
    directory = tmp_path / "alice"
    cli.init(directory, genesis_path, Path(created["wallets"]), ("alice",))
    capsys.readouterr()
    watch_file = tmp_path / "alice.watch"
    state_file = watch.default_state(watch_file)
    logs = []

    with serving(directory, genesis_path, public=True) as node:
        def wallet(action, *args, name="safe", code=0):
            return cli_result(capsys, ["wallet", action, "--dir", str(directory), "--name", name, *args], code=code)

        address = wallet("vault-new", "--stages", "4", "--delay", "2")
        assert address["delay"] == 2 and len(address["fallback"]) == 3
        owner_file = Path(address["owner_file"])
        result = wallet("vault-export-watch", "--watch-file", str(watch_file), "-k", "5")
        assert result["positions_per_stage"] == 5
        _, _, vault, watch_keys = vault_wallet.load_watch(watch_file)
        assert tuple(vault.keys(i)[1].alg_id for i in range(4)) == (*TRIPWIRE_ALGORITHMS, TRIPWIRE_ALGORITHMS[0])
        export = read_json(watch_file)
        assert set(export) == {"name", "genesis", "stages", "delay", "positions"}
        assert len(watch_keys) == 4 and all(len(key.positions) == 5 for key in watch_keys.values())

        funded = wallet("vault-fund", "--from", "alice", "--amount", "200", "--url", node.url)
        assert funded["fallback"] == address["fallback"] and funded["delay"] == address["delay"]
        funding_block = mine(node)
        point = vault_wallet.parse_point(funded["outpoint"])
        bob = created["addresses"]["bob"]
        from_export, _ = announce(node.node, point, vault.stages[0],
                                  (vault.stages[0].output(198),), export.get("secrets", {}).get)
        with pytest.raises(HTTPError, match="missing live signature"):
            post(node.url, "/tx", from_export)

        # A root match with a different fallback must be visible and excluded from spending.
        modified = tmp_path / "different.json"
        write_json(modified, {**address, "fallback": []})
        wrong = wallet("vault-fund", "--from", "alice", "--address-file", str(modified),
                       "--amount", "50", "--url", node.url, name="external")
        fork = mine(node)
        listed = wallet("vault-status", "--url", node.url)
        expected = {item["outpoint"]: item for item in listed["coins"]}
        assert expected[funded["outpoint"]]["matches_vault"]
        assert not expected[wrong["outpoint"]]["matches_vault"]
        assert expected[wrong["outpoint"]]["fallback"] == []

        with watch.WatchService([node.url], [watch_file], state_file, owner_files=[owner_file],
                                log=logs.append) as observer:
            observer.poll()
            spend = wallet("vault-announce", "--url", node.url, "--coin", funded["outpoint"], "--to", bob)
            first = mine(node)
            tx, = first.transactions[1:]
            observer.poll()
            assert wire.dumps(tx) in observer.approved
            status = cli_result(capsys, ["watch-status", "--watch-file", str(watch_file)])
            pend, = [coin for coin in status["vaults"][0]["coins"] if coin["pending"]]
            assert pend["stage"] == 1 and not pend["frozen"] and pend["blocks_until_maturity"] == 4
            assert pend["last_veto"] is None and status["processed_block"] == first.identifier.hex()
            assert "finalize immature" in wallet("vault-finalize", "--url", node.url, "--announce", spend["id"], code=1)
            assert not node.node.mempool

        with watch.WatchService([node.url], [watch_file], state_file, owner_files=[owner_file],
                                log=logs.append) as restarted:
            assert restarted.checkpoint()[:2] == (first.header.height, first.identifier)
            rival = mine(node, (), parent=fork.identifier, miner_lock=b"r" * len(first.identifier))
            replaced = mine(node, (tx,), parent=rival.identifier)
            restarted.poll()
            assert restarted.checkpoint()[:2] == (replaced.header.height, replaced.identifier)
            assert not node.node.mempool
            assert fork.header.prev_id == funding_block.identifier
            while node.node.height + 1 < spend["mature_height"]:
                mine(node, ())
                restarted.poll()
            final = wallet("vault-finalize", "--url", node.url, "--announce", spend["id"])
            block = mine(node)
            restarted.poll()
            assert len(block.transactions) == 2
            assert final["id"] and any(coin.output.value == 189 for _, coin in
                                       request(node.url, f"/utxos/{bob}")["coins"])
            assert not any(coin["pending"] for coin in
                           watch.watch_status(state_file)["vaults"][0]["coins"])

        events = [wire.loads(line.encode()) for line in logs]
        assert [(event["old_height"], event["fork_height"]) for event in events
                if event["event"] == "reorg"] == [(first.header.height, fork.header.height)]
        assert not any(event["event"].startswith("veto_") for event in events)


def owner_cancel_setup(tmp_path):
    owner = Wallet()
    vault = owner.tripwire_vault(DEFAULT_SUITE, TRIPWIRE_ALGORITHMS[:2])
    path = tmp_path / "cancel.json"
    write_json(path, configuration(Params(difficulty=0, tripwire_genesis=True), allocations=(vault.output(100),)))
    return owner, vault, path


def cancel_for(owner, vault, node):
    key = vault.keys(0)[2]
    tx, = Watchtower(key, owner.secret(key)).cancellations(node)
    return tx


def test_exit_relay_and_restart_use_durable_pool(tmp_path):
    owner, vault, genesis = owner_cancel_setup(tmp_path)
    with serving(tmp_path / "source", genesis, gossip=True) as a, serving(tmp_path / "peer", genesis) as b:
        tx, _ = announce(a.node, a.node.genesis_outpoints[0], vault.stages[0],
                         (vault.stages[1].output(98),), owner.secret)
        confirmed = mine(a, (tx,))
        post(b.url, "/block", confirmed)
        post(a.url, "/peers", {"url": b.url})
        leave = cancel_for(owner, vault, a.node)
        accepted = post(a.url, "/tx", leave)
        until("peer receiving exit", lambda: request(b.url, "/mempool?from=0&count=10") == [leave])
        assert request(a.url, "/status")["exit_mempool_bytes"] > 0
    # Neither service used the graceful mempool.json snapshot.
    with serving(tmp_path / "peer", genesis) as restarted:
        assert request(restarted.url, "/mempool?from=0&count=10") == [leave]
        assert post(restarted.url, "/tx", leave) == accepted
        block = mine(restarted)
        assert block.transactions[1:] == (leave,)
        assert request(restarted.url, "/status")["exit_mempool_bytes"] == 0
    with serving(tmp_path / "peer", genesis) as restarted:
        assert request(restarted.url, "/mempool?from=0&count=10") == []


def test_stub_veto_fanout_retries_and_resumes_after_restart(tmp_path):
    owner, vault, genesis = owner_cancel_setup(tmp_path)
    counts = {"refusing": 0, "accepting": 0}

    class RefusingNode(NodeService):
        def accept_tx(self, tx):
            counts["refusing"] += 1
            raise PoolPolicy("refusing prepared exit")

    class AcceptingNode(NodeService):
        def accept_tx(self, tx):
            counts["accepting"] += 1
            return super().accept_tx(tx)

    class PreparedWatcher:
        def __init__(self, responses):
            self.responses = responses

        def saw(self, tx):
            pass

        def vetoes(self, node, block):
            return self.responses.get(block.identifier, ())

    logs = []
    watch_file = tmp_path / "stub.watch"
    state_file = watch.default_state(watch_file)
    with (serving(tmp_path / "refusing", genesis, service_type=RefusingNode) as a,
          serving(tmp_path / "accepting", genesis, service_type=AcceptingNode) as b):
        record = {"kind": "tripwire", "genesis": a.node.genesis_id, "delay": vault.delay,
                  "stages": tuple((lock.suite, lock.branches) for lock in vault.stages),
                  "secrets": {vault.keys(i)[1]: owner.secret(vault.keys(i)[1]) for i in range(len(vault.stages))}}
        vault_wallet.export_watch(watch_file, "safe", record, 2)
        tx, _ = announce(a.node, a.node.genesis_outpoints[0], vault.stages[0],
                         (vault.stages[1].output(98),), owner.secret)
        announced = mine(a, (tx,))
        post(b.url, "/block", announced)
        prepared: Tx = cancel_for(owner, vault, a.node)
        sources = [a.url, b.url]
        with watch.WatchService(sources, [watch_file], state_file,
                                watcher=PreparedWatcher({announced.identifier: (prepared,)}), log=logs.append) as service:
            service.poll()
            status = watch.watch_status(state_file)
            pending, = status["vaults"][0]["coins"]
            assert pending["pending"] and pending["last_veto"][a.url]["accepted"] is False
            assert pending["last_veto"][b.url]["accepted"] is True
            service.poll()
            assert counts == {"refusing": 1, "accepting": 1}
            empty = mine(a, ())
            post(b.url, "/block", empty)
            service.poll()
            assert counts == {"refusing": 2, "accepting": 2}

        with watch.WatchService(sources, [watch_file], state_file, watcher=PreparedWatcher({}),
                                log=logs.append) as service:
            assert service.checkpoint()[:2] == (empty.header.height, empty.identifier)
            service.poll()
            assert counts == {"refusing": 3, "accepting": 3}
            empty = mine(a, ())
            post(b.url, "/block", empty)
            service.poll()
            assert counts == {"refusing": 4, "accepting": 4}
            mature = mine(a, ())
            post(b.url, "/block", mature)
            service.poll()
            assert counts == {"refusing": 5, "accepting": 5}
            still_pending, = watch.watch_status(state_file)["vaults"][0]["coins"]
            assert still_pending["pending"] and still_pending["blocks_until_maturity"] == 0
            assert still_pending["overdue"] and still_pending["last_veto"][b.url]["accepted"]
            service.poll()
            assert counts == {"refusing": 5, "accepting": 5}
            overdue = mine(a, ())
            post(b.url, "/block", overdue)
            service.poll()
            assert counts == {"refusing": 6, "accepting": 6}
            settled = mine(b)
            post(a.url, "/block", settled)
            service.poll()
            assert counts == {"refusing": 6, "accepting": 6}
            assert settled.transactions[1:] == (prepared,)
            coin, = watch.watch_status(state_file)["vaults"][0]["coins"]
            assert coin["stage"] == 2 and not coin["pending"] and not coin["overdue"]

    events = [wire.loads(line.encode()) for line in logs]
    assert sum(event["event"] == "veto_submit" for event in events) == 12
    assert [event["reason"] for event in events if event["event"] == "veto_result" and not event["accepted"]] == [
        "refusing prepared exit"] * 6
    assert [event["height"] for event in events if event["event"] == "overdue"] == [
        mature.header.height, overdue.header.height]
    assert [(event["height"], event["reason"]) for event in events if event["event"] == "veto_stopped"] == [
        (settled.header.height, "pending coin left the active chain")]
