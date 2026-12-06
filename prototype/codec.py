"""Canonical binary encoding and domain-separated, ordered hash suites."""

from dataclasses import fields, is_dataclass
import hashlib


def varint(value: int) -> bytes:
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def encode(value) -> bytes:
    if value is None:
        return b"n"
    if type(value) is bool:
        return b"t" if value else b"f"
    if isinstance(value, int):
        return b"i" + varint(2 * value if value >= 0 else -2 * value - 1)
    if isinstance(value, bytes):
        return b"b" + varint(len(value)) + value
    if isinstance(value, str):
        data = value.encode("utf-8")
        return b"s" + varint(len(data)) + data
    if isinstance(value, tuple):
        return b"l" + varint(len(value)) + b"".join(map(encode, value))
    if is_dataclass(value):
        schema = fields(value)
        # Omit only the default suffix of fields added later, preserving earlier record shapes.
        added = getattr(type(value), "_added_fields", 0)
        for field in reversed(schema[len(schema) - added:]):
            if getattr(value, field.name) != field.default:
                break
            schema = schema[:-1]
        values = tuple(getattr(value, field.name) for field in schema)
        return b"d" + encode(type(value).__name__) + encode(values)
    raise TypeError(f"unsupported consensus value: {type(value).__name__}")


def blake2b_256(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=32).digest()


# DEMO ONLY — not production. Truncation deliberately makes these hashes weak.
def truncated_sha256(size: int):
    return lambda data: hashlib.sha256(data).digest()[:size]


HASHES = {
    "sha256": (lambda data: hashlib.sha256(data).digest(), 32),
    "sha3_256": (lambda data: hashlib.sha3_256(data).digest(), 32),
    "blake2b_256": (blake2b_256, 32),
    "toy16": (truncated_sha256(2), 2),
    "toy24": (truncated_sha256(3), 3),
}
DEFAULT_SUITE = ("sha256", "sha3_256")


def check_suite(suite, allow_toy=False):
    if (
        not isinstance(suite, tuple)
        or not suite
        or any(item not in HASHES for item in suite)
        or len(set(suite)) != len(suite)
    ):
        raise ValueError("invalid hash suite")
    if not allow_toy and any(item.startswith("toy") for item in suite):
        raise ValueError("toy hashes require a test chain")


def digest_size(suite) -> int:
    return sum(HASHES[name][1] for name in suite)


def digest(suite, domain: str, *parts) -> bytes:
    data = encode((domain, parts))
    return b"".join(HASHES[name][0](data) for name in suite)


def merkle_levels(suite, domain, values):
    level = [digest(suite, domain + "/leaf", value) for value in values]
    if not level:
        return [[digest(suite, domain + "/empty")]]
    levels = [level]
    while len(level) > 1:
        level = [
            digest(suite, domain + "/node", level[i], level[i + 1])
            if i + 1 < len(level) else digest(suite, domain + "/odd", level[i])
            for i in range(0, len(level), 2)
        ]
        levels.append(level)
    return levels


def merkle_root(suite, domain, values) -> bytes:
    return merkle_levels(suite, domain, values)[-1][0]


def merkle_path(suite, domain, values, index):
    if not 0 <= index < len(values):
        raise IndexError(index)
    path = []
    for level in merkle_levels(suite, domain, values)[:-1]:
        sibling = index ^ 1
        path.append((bool(index & 1), level[sibling] if sibling < len(level) else b""))
        index //= 2
    return tuple(path)


def merkle_trace(suite, domain, value, path):
    """Per level, the (domain string, parts, digest) that merkle_verify hashes; level 0 is the leaf.
    None for a malformed path."""
    trace = [(domain + "/leaf", (value,), digest(suite, domain + "/leaf", value))]
    for sibling_left, sibling in path:
        current = trace[-1][2]
        if type(sibling_left) is not bool or not isinstance(sibling, bytes):
            return None
        if not sibling and not sibling_left:
            parts = (domain + "/odd", (current,))
        elif len(sibling) != digest_size(suite):
            return None
        else:
            parts = (domain + "/node", (sibling, current) if sibling_left else (current, sibling))
        trace.append((*parts, digest(suite, parts[0], *parts[1])))
    return tuple(trace)


def merkle_verify(suite, domain, value, path, root) -> bool:
    trace = merkle_trace(suite, domain, value, path)
    return trace is not None and trace[-1][2] == root
