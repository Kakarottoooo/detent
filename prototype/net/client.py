"""Bounded HTTP transport with address validation and pinned peer connections."""

from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException
from io import BufferedReader, RawIOBase
from ipaddress import ip_address, ip_network
import re
import socket
import ssl
from time import monotonic
from urllib.parse import urlsplit

from . import wire


PEER_TIMEOUT = 2.0
LIST_LIMIT = 2 * 1024 * 1024
PEER_LIST_LIMIT = 8192
_LOCAL_URL = re.compile(r"http://127\.0\.0\.1:([0-9]{1,5})/?")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_HEX = re.compile(r"[0-9a-fA-F]+")
_SPECIAL = tuple(map(ip_network, ("192.0.0.0/24", "192.88.99.0/24", "::/96", "2001::/23",
                                 "2002::/16", "64:ff9b::/96", "64:ff9b:1::/48")))


def wire_limit(weight):
    return min(wire.MAX_BYTES, 8192 + weight * 8)


def peer_url(value, *, public=False):
    if not public:
        match = _LOCAL_URL.fullmatch(value) if type(value) is str else None
        if match is None or not 1 <= int(match[1]) <= 65535:
            raise ValueError("expected a URL like http://127.0.0.1:18401")
        return f"http://127.0.0.1:{int(match[1])}"
    if type(value) is not str or not 1 <= len(value) <= 300 or any(not 33 <= ord(c) <= 126 for c in value):
        raise ValueError("expected a public HTTP(S) peer URL")
    url = urlsplit(value)
    if (url.scheme not in ("http", "https") or url.path not in ("", "/")
            or any(c in value for c in "?#@%\\") or not url.hostname):
        raise ValueError("expected a public HTTP(S) peer URL without credentials or path")
    host = url.hostname.removesuffix(".")
    try:
        literal = ip_address(host)
    except ValueError:
        if not host or len(host) > 253 or not all(_LABEL.fullmatch(label) for label in host.split(".")):
            raise ValueError("invalid peer hostname") from None
    else:
        host = f"[{literal}]" if literal.version == 6 else str(literal)
    default = 443 if url.scheme == "https" else 80
    port = url.port
    if port == 0 or url.netloc.endswith(":"):
        raise ValueError("invalid peer port")
    return f"{url.scheme}://{host}" + (f":{port}" if port is not None and port != default else "")


def source_ip(value):
    address = ip_address(value)
    return getattr(address, "ipv4_mapped", None) or address


def routable(address):
    return (address.is_global and not address.is_multicast and not address.is_reserved
            and not getattr(address, "is_site_local", False)
            and getattr(address, "ipv4_mapped", None) is None
            and not any(address in network for network in _SPECIAL))


@dataclass(frozen=True)
class Endpoint:
    url: str
    addresses: tuple


def resolve_peer(value, *, public=False, loopback_test=False):
    url = peer_url(value, public=public)
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if not public:
        return Endpoint(url, ((socket.AF_INET, ("127.0.0.1", port)),))
    try:
        answers = socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise ValueError(f"peer DNS lookup failed: {exc}") from exc
    addresses = tuple(dict.fromkeys((family, address) for family, _, _, _, address in answers))
    if not addresses or len(addresses) > 16:
        raise ValueError("invalid number of peer addresses")
    for family, address in addresses:
        ip = ip_address(address[0])
        if family not in (socket.AF_INET, socket.AF_INET6) or not (ip.is_loopback if loopback_test else routable(ip)):
            raise ValueError("peer resolved to a disallowed address")
    return Endpoint(url, addresses)


class DeadlineReader(RawIOBase):
    """Bound elapsed read time even if bytes keep arriving before each socket timeout."""

    def __init__(self, sock, deadline, byte_limit=None):
        super().__init__()
        self.sock = sock
        self.raw = sock.makefile("rb", buffering=0)
        self.deadline = deadline
        self.byte_limit = byte_limit

    def readable(self):
        return True

    def readinto(self, buffer):
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTP read deadline exceeded")
        if self.byte_limit is not None:
            if self.byte_limit == 0:
                raise OSError("HTTP header bytes exceeded")
            buffer = memoryview(buffer)[:self.byte_limit]
        self.sock.settimeout(remaining)
        size = self.raw.readinto(buffer)
        if size and self.byte_limit is not None:
            self.byte_limit -= size
        return size

    def close(self):
        self.raw.close()
        super().close()


class _DeadlineSocket:
    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def makefile(self, _mode):
        return BufferedReader(DeadlineReader(self.sock, self.deadline))


class _PeerConnection(HTTPConnection):
    def __init__(self, endpoint, timeout, source_address):
        parts = urlsplit(endpoint.url)
        self.tls = parts.scheme == "https"
        self.default_port = 443 if self.tls else 80
        super().__init__(parts.hostname, parts.port, timeout=timeout, source_address=source_address)
        self.addresses = endpoint.addresses

    def connect(self):
        deadline = monotonic() + self.timeout
        last_error = None
        for index, (family, address) in enumerate(self.addresses):
            remaining = deadline - monotonic()
            if remaining <= 0:
                break
            sock = socket.socket(family, socket.SOCK_STREAM)
            try:
                sock.settimeout(remaining / min(3, len(self.addresses) - index))
                if self.source_address is not None:
                    sock.bind(self.source_address)
                sock.connect(address)
                sock.settimeout(max(0.001, deadline - monotonic()))
                if self.tls:
                    sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self.host)
                self.sock = _DeadlineSocket(sock, deadline)
                return
            except OSError as exc:
                sock.close()
                last_error = exc
        raise last_error or TimeoutError("peer connection deadline exceeded")


def hex_id(value):
    if type(value) is not str or len(value) > 256 or len(value) % 2 or not _HEX.fullmatch(value):
        raise ValueError("invalid hexadecimal identifier")
    return bytes.fromhex(value)


class HTTPError(ValueError):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def request(url, path, *, method="GET", body=None, timeout=PEER_TIMEOUT, limit=wire.MAX_BYTES,
            advertised=None, source_address=None):
    endpoint = url if type(url) is Endpoint else resolve_peer(url)
    connection = _PeerConnection(endpoint, timeout, source_address)
    headers = {"Content-Type": "application/json", "Connection": "close"}
    if advertised is not None:
        headers["X-Detent-Peer"] = advertised
    try:
        connection.request(method, path, body=body, headers=headers)
        with connection.getresponse() as response:
            try:
                raw = response.read(limit + 1) if response.length is None or response.length <= limit else b""
                if len(raw) > limit:
                    raise ValueError("peer response exceeds size limit")
                value = wire.loads(raw)
            except ValueError:
                if response.status == 200:
                    raise
                value = None
            if response.status != 200:
                reason = value.get("error") if type(value) is dict else None
                raise HTTPError(response.status, reason or f"HTTP {response.status}")
            if value is None:
                raise ValueError("peer response exceeds size limit or is null")
            return value
    except (OSError, HTTPException) as exc:
        raise ValueError(f"request to {endpoint.url} failed: {exc}") from exc
    finally:
        connection.close()


def post(url, path, value):
    return request(url, path, method="POST", body=wire.dumps(value))
