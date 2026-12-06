"""Shamir over GF(256). DEMO ONLY — not production."""

from os import urandom


def multiply(a, b):
    product = 0
    while b:
        if b & 1:
            product ^= a
        b >>= 1
        a <<= 1
        if a & 256:
            a ^= 0x11B
    return product


def inverse(value):
    if not value:
        raise ValueError("zero has no inverse")
    power, result, base = 254, 1, value
    while power:
        if power & 1:
            result = multiply(result, base)
        base = multiply(base, base)
        power >>= 1
    return result


def evaluate(coefficients, x):
    result = 0
    for value in reversed(coefficients):
        result = multiply(result, x) ^ value
    return result


def split(secret: bytes, threshold: int, count: int):
    if not 1 <= threshold <= count <= 255 or not secret:
        raise ValueError("invalid share parameters")
    polynomials = [bytes([byte]) + urandom(threshold - 1) for byte in secret]
    return tuple((index, bytes(evaluate(poly, index) for poly in polynomials))
                 for index in range(1, count + 1))


def interpolate(shares, x=0):
    shares = tuple(shares)
    if (
        not shares or not 0 <= x <= 255
        or len({index for index, _ in shares}) != len(shares)
        or any(not 0 <= index <= 255 for index, _ in shares)
        or len({len(value) for _, value in shares}) != 1
    ):
        raise ValueError("invalid shares")
    factors = []
    for i, _ in shares:
        factor = 1
        for j, _ in shares:
            if i != j:
                factor = multiply(factor, multiply(x ^ j, inverse(i ^ j)))
        factors.append(factor)
    result = bytearray(len(shares[0][1]))
    for (_, share), factor in zip(shares, factors):
        for index, byte in enumerate(share):
            result[index] ^= multiply(byte, factor)
    return bytes(result)


def recover(shares, threshold):
    shares = tuple(shares)
    if threshold < 1 or len(shares) < threshold or any(not index for index, _ in shares):
        raise ValueError("insufficient or invalid shares")
    base = shares[:threshold]
    secret = interpolate(base)
    if len({index for index, _ in shares}) != len(shares):
        raise ValueError("duplicate share index")
    if any(interpolate(base, index) != value for index, value in shares[threshold:]):
        raise ValueError("inconsistent shares")
    return secret
