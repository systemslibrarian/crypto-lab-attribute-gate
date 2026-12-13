"""Independent exponent-level model of the FAME equations used by the kit.

The browser executes the same equations with real BLS12-381 points. This model
represents each group element by its exponent, so pairing is multiplication in
the scalar field. It is an independent algebraic check of the splice game, not
a production ABE implementation or a substitute for curve validation.
"""

import hashlib
import secrets

ORDER = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
MATRIX = ((1, 1), (1, 2))
GAMMA = (2, ORDER - 1)


def _mod(value):
    return value % ORDER


def _inverse(value):
    return pow(value, ORDER - 2, ORDER)


def _hash_scalar(*parts):
    digest = hashlib.sha256(b"attribute-gate-python-v1\0" + b"\0".join(str(part).encode() for part in parts)).digest()
    return int.from_bytes(digest, "big") % ORDER


class SecureRandom:
    def scalar(self, _label):
        return secrets.randbelow(ORDER)

    def non_zero_scalar(self, _label):
        return secrets.randbelow(ORDER - 1) + 1

    def bytes(self, _label, length):
        return secrets.token_bytes(length)


class SeededRandom:
    """Matches the browser fixture source's labelled SHA-256 stream."""

    def __init__(self, seed):
        self.seed = seed.encode()

    def _block(self, label, counter):
        return hashlib.sha256(self.seed + label.encode() + bytes([counter])).digest()

    def _stream(self, label, length):
        return b"".join(self._block(label, counter) for counter in range((length + 31) // 32))[:length]

    def scalar(self, label):
        return int.from_bytes(self._stream(label, 64), "big") % ORDER

    def non_zero_scalar(self, label):
        value = self.scalar(label)
        counter = 0
        while value == 0:
            counter += 1
            value = self.scalar(f"{label}#{counter}")
        return value

    def bytes(self, label, length):
        return self._stream(f"bytes:{label}", length)


def setup(rng):
    a = (rng.non_zero_scalar("a1"), rng.non_zero_scalar("a2"))
    b = (rng.non_zero_scalar("b1"), rng.non_zero_scalar("b2"))
    d = (rng.scalar("d1"), rng.scalar("d2"), rng.scalar("d3"))
    return {"a": a, "b": b, "d": d, "T": (_mod(d[0] * a[0] + d[2]), _mod(d[1] * a[1] + d[2]))}


def keygen(master, labels, rng, nonce):
    tag = f"@{nonce}" if nonce else ""
    r1, r2 = rng.scalar(f"r1{tag}"), rng.scalar(f"r2{tag}")
    br = (_mod(master["b"][0] * r1), _mod(master["b"][1] * r2), _mod(r1 + r2))
    components = {}
    for label in labels:
        sigma = rng.scalar(f"sigma:{label}{tag}")
        parts = []
        for t in range(2):
            hashed = sum(_hash_scalar("attr", label, ell + 1, t + 1) * br[ell] for ell in range(3))
            parts.append(_mod((hashed + sigma) * _inverse(master["a"][t])))
        components[label] = (parts[0], parts[1], _mod(-sigma))
    sigma_prime = rng.scalar(f"sigmaPrime{tag}")
    prime = []
    for t in range(2):
        hashed = sum(_hash_scalar("column", 1, ell + 1, t + 1) * br[ell] for ell in range(3))
        prime.append(_mod(master["d"][t] + (hashed + sigma_prime) * _inverse(master["a"][t])))
    prime.append(_mod(master["d"][2] - sigma_prime))
    return {"sk0": br, "components": components, "prime": tuple(prime)}


def encrypt(master, message, rng):
    s = (rng.scalar("s1@challenge-ciphertext"), rng.scalar("s2@challenge-ciphertext"))
    ct0 = (_mod(master["a"][0] * s[0]), _mod(master["a"][1] * s[1]), _mod(s[0] + s[1]))
    rows = []
    for label, vector in zip(("Doctor", "Cardiology"), MATRIX, strict=True):
        triple = []
        for ell in range(3):
            exponent = 0
            for t in range(2):
                term = _hash_scalar("attr", label, ell + 1, t + 1)
                term += sum(_hash_scalar("column", column + 1, ell + 1, t + 1) * coefficient for column, coefficient in enumerate(vector))
                exponent += s[t] * term
            triple.append(_mod(exponent))
        rows.append(tuple(triple))
    ct_prime = _mod(master["T"][0] * s[0] + master["T"][1] * s[1] + message)
    return {"ct0": ct0, "rows": tuple(rows), "prime": ct_prime}


def decrypt(ciphertext, spliced):
    numerator = ciphertext["prime"]
    denominator = 0
    for ell in range(3):
        row_sum = sum(ciphertext["rows"][index][ell] * GAMMA[index] for index in range(2))
        numerator += row_sum * spliced["sk0"][ell]
        key_sum = spliced["prime"][ell]
        key_sum += spliced["components"]["Doctor"][ell] * GAMMA[0]
        key_sum += spliced["components"]["Cardiology"][ell] * GAMMA[1]
        denominator += key_sum * ciphertext["ct0"][ell]
    return _mod(numerator - denominator)
