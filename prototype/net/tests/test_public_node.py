from dataclasses import replace
from fractions import Fraction
from ipaddress import ip_address
import socket
from threading import Event
from time import monotonic
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from prototype.chain import Node, PoolPolicy, search_nonce
from prototype.codec import DEFAULT_SUITE, digest, encode
from prototype.consensus import Canary, Invalid, Params, Tx, TxInput, Witness, sighash, txid
from prototype.net import cli, wire
from prototype.net.client import HTTPError, resolve_peer
from prototype.net.files import write_json
from prototype.net.genesis import load_genesis
from prototype.net.server import Handler, NodeService, RequestLimits
from prototype.net.store import BlockStore
from prototype.primitives import EC_ID, sign
from prototype.wallet import Wallet, immediate


def test_public_dns_checks_all_results_and_test_flag_is_loopback_only(monkeypatch):
    def answer(ip):
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 18401))

    def mock_dns(*answers):
        monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kw: list(map(answer, answers)))

    url = "http://seed.example:18401"
    mock_dns("93.184.215.14", "2606:4700::1111")
    assert len(resolve_peer(url, public=True).addresses) == 2
    for forbidden in ("127.0.0.1", "10.3.4.5", "169.254.0.1", "100.64.0.2", "224.0.0.1",
                      "::ffff:127.0.0.1", "fe80::1", "64:ff9b::7f00:1", "2002:7f00:1::"):
        mock_dns("93.184.215.14", forbidden)
        with pytest.raises(ValueError, match="disallowed address"):
            resolve_peer(url, public=True)
    mock_dns("127.0.0.1", "::1")
    assert len(resolve_peer(url, public=True, loopback_test=True).addresses) == 2
    mock_dns("93.184.215.14")
    with pytest.raises(ValueError, match="disallowed address"):
        resolve_peer(url, public=True, loopback_test=True)


def test_peer_admin_requires_socket_loopback_and_uses_per_ip_budget():
    handler = SimpleNamespace(command="POST", server=SimpleNamespace(service=None))
    with pytest.raises(HTTPError) as rejected:
        Handler._dispatch(handler, "/peers", "", ip_address("93.184.215.14"))
    assert rejected.value.status == 403
    now = [50]
    limits = RequestLimits(lambda: now[0])
    first, second = ip_address("127.0.0.1"), ip_address("127.0.0.2")
    for _ in range(96):
        assert limits.allow(first, 1) is None
    assert "rate limit" in limits.allow(first, 1)
    assert limits.allow(second, 1) is None
    for _ in range(3):
        limits.strike(first)
    now[0] += 1
    assert "cool-off" in limits.allow(first, 1)
    now[0] += 30
    assert limits.allow(first, 1) is None


def test_public_genesis_is_deterministic_and_accepts_an_explicit_canary_list(tmp_path):
    keys = tmp_path / "public-canaries.json"
    canary = Canary(Wallet().key(EC_ID))
    write_json(keys, (canary,))
    a, b, empty = (tmp_path / name for name in ("a.json", "b.json", "empty.json"))
    first = cli.new_public_genesis(a, None, "public-fixture", None, keys)
    assert first["canaries"] == 1 and not a.with_suffix(".wallets.json").exists()
    assert cli.new_public_genesis(b, None, "public-fixture", None, keys)["genesis"] == first["genesis"]
    assert cli.new_public_genesis(empty, None, "public-fixture", None)["genesis"] != first["genesis"]
    assert a.read_bytes() == b.read_bytes()
    node = load_genesis(a)
    assert node.retargeting and node.params.target_spacing == 60
    assert list(node.state.canaries.values()) == [canary]


def test_replacement_requires_higher_fee_rate_and_canary_claim_is_exempt():
    wallet = Wallet()
    lock = wallet.single(DEFAULT_SUITE)
    canary = Canary(wallet.key(EC_ID))
    node = Node(Params(difficulty=0), allocations=(lock.output(1000),), canaries=(canary,))
    point, = node.genesis_outpoints
    low = immediate(node, point, lock, (lock.output(950),), wallet.secret)
    lower = immediate(node, point, lock, (lock.output(975),), wallet.secret)
    high = immediate(node, point, lock, (lock.output(800),), wallet.secret)
    node.mempool_limit = 4000
    node.relay_fee_rate = Fraction(1, 10)
    node.submit(low)
    node.relay_fee_rate = Fraction(0)
    with pytest.raises(PoolPolicy, match="strictly higher fee rate"):
        node.submit(lower)
    node.submit(high)
    assert node.mempool == (high,) and node.mempool_bytes == len(encode(high))
    assert node._pool_inputs[point] == txid(DEFAULT_SUITE, high)

    canary_point, = node.state.canaries
    claim = Tx((TxInput(canary_point, canary),), (lock.output(1),))
    message = sighash(DEFAULT_SUITE, node.params.chain_id, node.state.version, claim, 0, canary.key.alg_id)
    sig = sign(canary.key.alg_id, wallet.secret(canary.key), message)
    claim = replace(claim, inputs=(replace(claim.inputs[0], witness=(Witness(0, sig),)),))
    assert node.preflight(claim).fee == 0
    node.relay_fee_rate = Fraction(1, 10)
    node.submit(claim)
    assert node.mine().transactions[1:] == (high, claim)
    assert node.mempool_bytes == 0


def test_invalid_long_header_branch_fetches_no_bodies(tmp_path):
    params = Params(difficulty=0, target_spacing=1, retarget_window=4)
    source, target = Node(params), Node(params)
    for height in range(1, 25):
        source.mine(timestamp=height * 1000)
    headers = [block.header for block in source.blocks]
    headers[-1] = replace(headers[-1], target=headers[-1].target - 1)
    calls = []

    def fetch(path, limit):
        calls.append(path)
        url = urlsplit(path)
        assert url.path == "/headers"
        query = parse_qs(url.query)
        start, count = int(query["from"][0]), int(query["count"][0])
        return headers[start - 1:start - 1 + count]

    with BlockStore(tmp_path, target.genesis_id) as store:
        service = NodeService(target, store, lambda: Node(params), clock=lambda: 100)
        with pytest.raises(Invalid, match="claimed work target"):
            service.network.header_sync(fetch, target, (target.genesis_id,), source.height,
                                        source.tip, source.chain_score())
        assert calls and target.height == 0 and service.header_sync_blocks == 0


def test_mining_search_refreshes_time_and_stops_without_the_consensus_lock(tmp_path, monkeypatch):
    params = Params(difficulty=1, target_spacing=1, retarget_window=4)
    node = Node(params)
    tip = node.make_block(timestamp=1000)
    started, observed, stopped = Event(), Event(), Event()

    def blocked_search(_template, _params, *, cancelled, **_kwargs):
        started.set()
        end = monotonic() + 1
        while not cancelled() and monotonic() < end:
            if stopped.wait(0.01):
                break
        if cancelled():
            observed.set()
        return None

    monkeypatch.setattr("prototype.net.server.search_nonce", blocked_search)
    with BlockStore(tmp_path, node.genesis_id) as store:
        service = NodeService(node, store, lambda: Node(params), clock=lambda: 1)
        try:
            service.start(block_time=1)
            assert started.wait(1)
            assert service.accept_block(tip) == tip.identifier
            assert observed.wait(1)
        finally:
            stopped.set()
            service.stop()

    template = node.block_template(timestamp=1001)
    seen = []

    def proof(header):
        seen.append(header.timestamp)
        return bytes(64) if len(seen) == 257 else b"\xff" * 64

    monkeypatch.setattr("prototype.chain.header_id", proof)
    times = iter((2, 3))
    block = search_nonce(template, params, clock=lambda: next(times))
    assert seen[:256] == [2000] * 256 and block.header.timestamp == seen[-1] == 3000


def test_replay_ignores_live_future_drift(tmp_path):
    params = Params(difficulty=0, target_spacing=1, retarget_window=4, max_future_drift=0)
    node = Node(params)
    block = node.mine(timestamp=100_000)
    with BlockStore(tmp_path, node.genesis_id) as store:
        store.append(block.identifier, block, wire.dumps(block))
        service = NodeService(Node(params), store, lambda: Node(params), clock=lambda: 1)
        assert service.node.tip == block.identifier
