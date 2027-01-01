"""The sharings of rust/private/shares, written from docs/PRIVATE_COMPUTE_PHASE2-4.md and not from the Rust. Plain and slow, for test vectors alone: nothing here
takes the same time for all values.

    python3 ref/shares.py            checks itself and compares with ref/vectors.json
    python3 ref/shares.py --write    writes ref/vectors.json anew
"""
import hashlib
import hmac
import json
import os
import sys

SMALL = [1, 0, 1, 0, 0, 1]  # 1 + X^2 + X^5
LARGE = [1, 0, 0, 0, 1, 0, 0, 0, 0, 1]  # 1 + Y^4 + Y^9


class Ring:
    """Z_q[X] modulo SMALL. An element is a list of five numbers."""

    def __init__(self, k):
        self.k, self.q = k, 1 << k

    def num(self, n):
        return [n % self.q, 0, 0, 0, 0]

    def add(self, a, b):
        return [(x + y) % self.q for x, y in zip(a, b)]

    def sub(self, a, b):
        return [(x - y) % self.q for x, y in zip(a, b)]

    def mul(self, a, b):
        d = [0] * 9
        for i, x in enumerate(a):
            for j, y in enumerate(b):
                d[i + j] += x * y
        for top in range(8, 4, -1):  # long division by the monic polynomial
            lead = d[top]
            for i, c in enumerate(SMALL):
                d[top - 5 + i] -= lead * c
        return [x % self.q for x in d[:5]]

    def power(self, a, n):
        out = self.num(1)
        while n:
            if n & 1:
                out = self.mul(out, a)
            a, n = self.mul(a, a), n >> 1
        return out

    def inverse(self, a):
        """The units are 31 * 2^(5(k-1)) many, and each to the power of 31 * 2^(k-1) is 1."""
        out = self.power(a, 31 * (1 << (self.k - 1)) - 1)
        assert self.mul(a, out) == self.num(1)
        return out

    def point(self, seat):
        assert 0 <= seat < 32
        return [(seat >> i) & 1 for i in range(5)]

    def value(self, coefficients, x):
        out = self.num(0)
        for c in reversed(coefficients):
            out = self.add(self.mul(out, x), c)
        return out

    def polynomial(self, seats, values):
        """The coefficients of the one polynomial through these values: elimination in the matrix of powers."""
        n = len(seats)
        rows = []
        for s, v in zip(seats, values):
            p, row, x = self.num(1), [], self.point(s)
            for _ in range(n):
                row.append(p)
                p = self.mul(p, x)
            rows.append(row + [v])
        for c in range(n):
            pivot = next(r for r in range(c, n) if any(x % 2 for x in rows[r][c]))
            rows[c], rows[pivot] = rows[pivot], rows[c]
            inv = self.inverse(rows[c][c])
            rows[c] = [self.mul(inv, e) for e in rows[c]]
            for r in range(n):
                if r != c:
                    f = rows[r][c]
                    rows[r] = [self.sub(a, self.mul(f, b)) for a, b in zip(rows[r], rows[c])]
        return [row[n] for row in rows]

    def weights(self, seats, x):
        """From the definition: the polynomial that is 1 at one seat and 0 at the others, at x."""
        return [self.value(self.polynomial(seats, [self.num(int(i == j)) for j in range(len(seats))]), self.point(x)) for i in range(len(seats))]


class Tower:
    """Ring[Y] modulo LARGE. An element is nine of the ring."""

    def __init__(self, ring):
        self.r = ring

    def mul(self, a, b):
        r = self.r
        d = [r.num(0) for _ in range(17)]
        for i, x in enumerate(a):
            for j, y in enumerate(b):
                d[i + j] = r.add(d[i + j], r.mul(x, y))
        for top in range(16, 8, -1):
            lead = d[top]
            for i, c in enumerate(LARGE):
                if c:
                    d[top - 9 + i] = r.sub(d[top - 9 + i], lead)
        return d[:9]


def irreducible(f):
    """Over two elements, f as a list. Rabin's test."""
    n = len(f) - 1
    g = sum(c << i for i, c in enumerate(f))

    def rem(a, b):
        while a.bit_length() >= b.bit_length():
            a ^= b << (a.bit_length() - b.bit_length())
        return a

    def mulmod(a, b):
        out = 0
        for i in range(b.bit_length()):
            if b >> i & 1:
                out ^= a << i
        return rem(out, g)

    def frobenius(times):
        x = 2
        for _ in range(times):
            x = mulmod(x, x)
        return x

    def gcd(a, b):
        while b:
            a, b = b, rem(a, b)
        return a

    primes = [p for p in range(2, n + 1) if n % p == 0 and all(p % d for d in range(2, p))]
    return frobenius(n) == 2 and all(gcd(g, frobenius(n // p) ^ 2) == 1 for p in primes)


# ---- Streams and bytes ----

def stream(key, tag, count):
    out = b"".join(hmac.new(key, tag + b"\0" + j.to_bytes(8, "big"), hashlib.sha256).digest() for j in range((count + 3) // 4))
    return [int.from_bytes(out[8 * i:8 * i + 8], "little") for i in range(count)]


def sha(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def part_name(draft, part, key):
    return sha(b"chronolog-split-part/v1\0", draft, bytes([part]), key)


def split(words, bits, k1, k2):
    """The third part: words modulo 2^64, then lanes of 64 bits modulo 2."""
    a, b = (stream(k, b"chronolog-split-stream/v1", len(words) + len(bits)) for k in (k1, k2))
    n = len(words)
    return [(x - p - q) % 2**64 for x, p, q in zip(words, a, b)], [x ^ p ^ q for x, p, q in zip(bits, a[n:], b[n:])]


# ---- Vectors ----

class Numbers:
    """Numbers from a name. They only have to be many and different."""

    def __init__(self, name):
        self.name, self.n = name.encode(), 0

    def below(self, bits):
        self.n += 1
        raw = b"".join(sha(self.name, self.n.to_bytes(8, "big"), bytes([i])) for i in range(2))
        return int.from_bytes(raw[:32], "big") % (1 << bits)

    def key(self):
        return self.below(256).to_bytes(32, "big")

    def elem(self, bits):
        return [self.below(bits) for _ in range(5)]


def text(x):
    """Numbers as hex text: JSON readers lose what is above 2^53."""
    if isinstance(x, bytes):
        return x.hex()
    if isinstance(x, bool) or isinstance(x, str):
        return x
    if isinstance(x, int):
        return format(x, "x")
    if isinstance(x, dict):
        return {k: text(v) for k, v in x.items()}
    return [text(v) for v in x]


def lanes(f, *args):
    """An operation modulo 2 on each of 64 lanes: elements whose coordinates are lanes go in and out."""
    outs = [f(*[[c >> i & 1 for c in a] for a in args]) for i in range(64)]
    return [sum(o[c] << i for i, o in enumerate(outs)) for c in range(5)]


def make():
    n = Numbers("chronolog-shares vectors")
    z, wide, two = Ring(64), Ring(128), Ring(1)
    out = {}
    out["mul64"] = [{"a": a, "b": b, "ab": z.mul(a, b)} for a, b in ((n.elem(64), n.elem(64)) for _ in range(8))]
    out["mul128"] = [{"a": a, "b": b, "ab": wide.mul(a, b)} for a, b in ((n.elem(128), n.elem(128)) for _ in range(8))]
    out["mulBits"] = [{"a": a, "b": b, "ab": lanes(two.mul, a, b)} for a, b in ((n.elem(64), n.elem(64)) for _ in range(4))]
    out["inverse64"] = []
    for _ in range(8):
        a = n.elem(64)
        a[n.below(2)] |= 1
        out["inverse64"].append({"a": a, "y": z.inverse(a)})
    tower = Tower(z)
    out["mul45"] = [{"a": a, "b": b, "ab": tower.mul(a, b)} for a, b in (([n.elem(64) for _ in range(9)], [n.elem(64) for _ in range(9)]) for _ in range(2))]
    out["weights64"] = [{"seats": s, "x": x, "w": z.weights(s, x)} for s, x in [([1, 2, 3], 0), ([0, 1, 2, 3], 31), ([31, 7, 16, 9, 2], 0), ([5], 9), ([4, 8, 1], 8)]]

    def dealing(ring, bits, t, seats, word):
        values = [[word, 0, 0, 0, 0]] + [n.elem(bits) for _ in range(t)]
        f = ring.polynomial(list(range(t + 1)), values)
        return {"t": t, "n": seats, "values": values, "shares": [ring.value(f, ring.point(s)) for s in range(1, seats + 1)]}
    out["deal64"] = [dealing(z, 64, 1, 3, 2**64 - 1), dealing(z, 64, 3, 7, n.below(64)), dealing(z, 64, 13, 31, n.below(64))]

    # Resharing from seats 1 to 2t + 1 of one group to another of the same size
    old = dealing(z, 64, 2, 5, n.below(64))
    dealt = [dealing_of(z, n, 2, s) for s in old["shares"]]
    w = z.weights([1, 2, 3], 0)
    new = []
    for j in range(5):
        e = z.num(0)
        for i in range(3):
            e = z.add(e, z.mul(w[i], dealt[i]["shares"][j]))
        new.append(e)
    out["reshare64"] = {"old": old, "dealt": [d["values"] for d in dealt], "new": new}

    # The check: lines of one seat
    closing, dealing_id = n.key(), n.key()
    picks = stream(sha(b"chronolog-dealing-check/v1\0", closing, dealing_id), b"chronolog-dealing-picks/v1", 10)
    shares, covers = [n.elem(64) for _ in range(10)], [n.elem(64) for _ in range(64)]
    lines = []
    for r in range(64):
        e = covers[r]
        for p, s in zip(picks, shares):
            if p >> r & 1:
                e = z.add(e, s)
        lines.append(e)
    out["check64"] = {"closing": closing, "dealing": dealing_id, "picks": picks, "shares": shares, "covers": covers, "lines": lines}

    seed = n.key()
    raw = stream(seed, b"chronolog-share-stream/v1", 35)
    out["seeded"] = {"seed": seed, "shares": [raw[5 * i:5 * i + 5] for i in range(7)]}

    keys, draft, owner = [n.key() for _ in range(3)], n.key(), n.key()
    words, bits = [0, 1, 2**64 - 1] + [n.below(64) for _ in range(4)], [n.below(64) for _ in range(2)]
    rest = split(words, bits, keys[0], keys[1])
    plain = b"".join(x.to_bytes(8, "little") for x in rest[0] + rest[1])
    names = [part_name(draft, i + 1, k) for i, k in enumerate(keys)]
    boxes = [bytes([0xB0 + i]) * (1088 + 80) for i in range(3)]  # sealing is another package's
    body = plain + b"\xee" * 16
    layout = b"".join([b"chronolog-split-dealing/v1\0", draft, owner, (3).to_bytes(4, "big"), len(words).to_bytes(4, "big"), len(bits).to_bytes(4, "big")] + names + boxes + [body])
    out["split"] = {"keys": keys, "draft": draft, "owner": owner, "words": words, "bits": bits, "rest": plain, "names": names,
                    "bodyKey": hmac.new(keys[2], b"chronolog-split-body/v1\0", hashlib.sha256).digest(), "bytes": hashlib.sha256(layout).digest(), "length": len(layout)}
    return text(out)


def dealing_of(ring, n, t, share):
    values = [share] + [n.elem(64) for _ in range(t)]
    f = ring.polynomial(list(range(t + 1)), values)
    return {"values": values, "shares": [ring.value(f, ring.point(s)) for s in range(1, 2 * t + 2)]}


def check_itself():
    assert irreducible(SMALL) and irreducible(LARGE)
    z = Ring(64)
    for i in range(32):
        for j in range(i):
            z.inverse(z.sub(z.point(i), z.point(j)))
    # A case by hand: x^5 = -x^2 - 1
    x = [0, 1, 0, 0, 0]
    assert z.power(x, 5) == [2**64 - 1, 0, 2**64 - 1, 0, 0]
    assert Ring(1).power(x, 31) == [1, 0, 0, 0, 0] != Ring(1).power(x, 1)


if __name__ == "__main__":
    at = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json")
    check_itself()
    now = json.dumps(make(), indent=1) + "\n"
    if sys.argv[1:] == ["--write"]:
        with open(at, "w") as f:
            f.write(now)
    else:
        with open(at) as f:
            assert f.read() == now, "vectors.json is not what this gives"
    print("ok")
