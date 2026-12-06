"""Off-chain guardian tools: one-time MACs, return tickets, proactive sharing. DEMO ONLY — not production."""

from dataclasses import dataclass
import secrets

from .backup import inverse, multiply, split
from .wallet import Wallet

P = 2**521 - 1
BLOCK = 64


def mac_keygen():
    return secrets.randbelow(P), secrets.randbelow(P)


def mac_blocks(message: bytes):
    """64-byte blocks (each < 2**512 < p), then one block holding the byte length."""
    blocks = [int.from_bytes(message[i:i + BLOCK], "big") for i in range(0, len(message), BLOCK)]
    return (*blocks, len(message))


def mac_tag(key, message: bytes) -> int:
    a, b = key
    tag, power = b, 1
    for block in mac_blocks(message):
        power = power * a % P
        tag = (tag + block * power) % P
    return tag


def mac_verify(key, message: bytes, tag) -> bool:
    # Plain comparison: a demo has no timing side channel to protect against.
    return type(tag) is int and mac_tag(key, message) == tag


@dataclass(frozen=True)
class ReturnTickets:
    """One list of one-time MAC keys shared between the owner and one guardian."""
    keys: tuple[tuple[int, int], ...]

    @classmethod
    def issue(cls, count):
        return cls(tuple(mac_keygen() for _ in range(count)))

    def tag(self, index, message: bytes):
        return mac_tag(self.keys[index], message)


class GuardianNode:
    def __init__(self, alg_ids, tickets: ReturnTickets, *, register=None):
        self._wallet = Wallet(register)
        self.keys = tuple(self._wallet.key(alg_id) for alg_id in alg_ids)
        self._tickets = tickets
        self._used = set()
        self.failures = 0

    def rotate(self, alg_ids):
        self.keys = tuple(self._wallet.key(alg_id) for alg_id in alg_ids)
        return self.keys

    def secret(self, key):
        return self._wallet.secret(key)

    def approve_return(self, ticket_index, message: bytes, tag) -> bool:
        # No lockout on failures: a lockout lets anyone shut the real owner out with garbage
        # tags, and it buys nothing. Each wrong try rules out at most (blocks+1) of ~2**521
        # candidate keys, so q tries succeed with probability about q*(blocks+1)/2**521.
        # `failures` is only a counter for the operator to look at.
        if (type(ticket_index) is not int or not 0 <= ticket_index < len(self._tickets.keys)
                or ticket_index in self._used):
            return False
        if not mac_verify(self._tickets.keys[ticket_index], message, tag):
            self.failures += 1
            return False
        self._used.add(ticket_index)
        return True


def lagrange_at_zero(indexes):
    factors = []
    for i in indexes:
        factor = 1
        for j in indexes:
            if i != j:
                factor = multiply(factor, multiply(j, inverse(i ^ j)))
        factors.append(factor)
    return factors


def refresh(shares, threshold):
    """Every holder deals a sharing of zero; each holder XOR-adds what it receives."""
    shares = tuple(shares)
    size = len(shares[0][1])
    if len({len(value) for _, value in shares}) != 1 or len({i for i, _ in shares}) != len(shares):
        raise ValueError("invalid shares")
    top = max(index for index, _ in shares)
    updated = {index: bytearray(value) for index, value in shares}
    for _ in shares:
        dealt = dict(split(bytes(size), threshold, top))
        for index, value in updated.items():
            for position, byte in enumerate(dealt[index]):
                value[position] ^= byte
    return tuple((index, bytes(value)) for index, value in updated.items())


def handoff(shares_subset, old_threshold, new_threshold, new_count):
    """Reshare to a new committee: no party ever holds the secret."""
    shares_subset = tuple(shares_subset)
    if len(shares_subset) != old_threshold or len({i for i, _ in shares_subset}) != old_threshold:
        raise ValueError("handoff needs exactly old_threshold distinct shares")
    size = len(shares_subset[0][1])
    factors = lagrange_at_zero(tuple(index for index, _ in shares_subset))
    new = [bytearray(size) for _ in range(new_count)]
    for (_, value), factor in zip(shares_subset, factors):
        for j, (_, sub) in enumerate(split(value, new_threshold, new_count)):
            for position, byte in enumerate(sub):
                new[j][position] ^= multiply(factor, byte)
    return tuple((j + 1, bytes(value)) for j, value in enumerate(new))
