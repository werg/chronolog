"""The independent reference of docs/HOMOMORPHIC.md (§16.1): written from that text alone, by somebody
who has not read the Rust. Integers only. Slow, and not constant-time: it makes vectors, never keys.
Section numbers are those of the document.
"""
from dataclasses import dataclass, replace
from functools import lru_cache
from hashlib import sha256
from itertools import combinations
from math import isqrt

import cbor
import mlkem
from b3 import Xof, blake3

T16 = 1 << 16
U128 = (1 << 128) - 1
DAY_MS = 86_400_000


class Refused(ValueError):
    """What the crate answers with an HeError. A seat whose run of a job ends so posts `HeRefuse`, without a reason (§10.3)."""


class Bound(Refused):
    """A bound of §8.4 or §8.6 is broken."""


class Lacks(Exception):
    """Content that this seat does not have. It is no fault of the job: the seat waits and posts nothing (§10.3)."""


def u8(x): return x.to_bytes(1, "little")
def u16(x): return x.to_bytes(2, "little")
def u32(x): return x.to_bytes(4, "little")
def u64(x): return x.to_bytes(8, "little")
def ceil_div(a, b): return -(-a // b)


# --- 4.2 hashes and tags ---

@lru_cache(None)
def tag_key(tag): return blake3(b"chronolog/he/v1/" + tag.encode())
def xof(tag, x): return Xof(x, tag_key(tag))
def prfx(k, tag, x=b""): return Xof(tag_key(tag) + x, k)
def H(tag, x): return xof(tag, x).read(32)
def domain_id(log, name): return H("domain", log + name.encode())
def prf(k, tag, x=b""): return prfx(k, tag, x).read(32)


# --- 4.5 parameter sets ---

@dataclass(frozen=True)
class Params:
    name: str
    n: int
    q: tuple
    p: int | None
    dec_level: int
    l_s: int
    l_e: int

    @property
    def qp(self): return self.q + ((self.p,) if self.p else ())


def _caps(n):
    """§4.3 in integers: E|X| and sd|X| of Cbd21 from the exact distribution, rounded up once at the end."""
    from fractions import Fraction
    from math import comb
    total = 1 << 42
    weight = [comb(42, 21 + x) for x in range(-21, 22)]
    mean = Fraction(sum(abs(x) * w for x, w in zip(range(-21, 22), weight)), total)
    var = Fraction(sum(x * x * w for x, w in zip(range(-21, 22), weight)), total) - mean * mean

    def cap(a, v):                                       # ceil(a + 8 sqrt(v)), with 2^-64 of slack in the root
        s = Fraction(isqrt(int(v * (1 << 128))) + 1, 1 << 64)
        y = a + 8 * s
        return ceil_div(y.numerator, y.denominator)
    return cap(Fraction(2 * n, 3), Fraction(2 * n, 9)), cap(n * mean, n * var)


L10 = Params("L10", 1024, (67104769,), None, 1, 804, 3137)
B12 = Params("B12", 4096, (67043329, 65929217, 65077249, 64946177), None, 4, 2973, 11538)
B13 = Params("B13", 8192, (1073479681, 1072496641, 1071513601, 1070727169, 1069219841), 2147352577, 3, 5803, 22484)
SETS = {s.name: s for s in (L10, B12, B13)}
PSI = {"L10": (195478,), "B12": (21389, 17863, 29916, 33917), "B13": (32138, 25310, 107122, 111642, 392486, 44302)}


def toy(base, n):
    """The same primes over a small ring, for quick checks. Nothing of it is a parameter set."""
    l_s, l_e = _caps(n)
    return replace(base, n=n, l_s=min(l_s, n), l_e=min(l_e, 21 * n))


# --- 4.3 samplers ---

def uniform_ntt(n, q, x):
    mask, out = (1 << q.bit_length()) - 1, []
    while len(out) < n:
        v = int.from_bytes(x.read(4), "little") & mask
        if v < q:
            out.append(v)
    return out


def ternary(n, x):
    out = []
    while len(out) < n:
        b = x.read(1)[0]
        if b < 243:
            out += [b // 3 ** k % 3 - 1 for k in range(5)]
    return out[:n]


def cbd21(count, x):
    mask, data, out = (1 << 21) - 1, x.read(6 * count), []
    for i in range(count):
        z = int.from_bytes(data[6 * i:6 * i + 6], "little")
        out.append((z & mask).bit_count() - (z >> 21 & mask).bit_count())
    return out


def smudge(b, x):
    z = int.from_bytes(x.read(ceil_div(b + 1, 8)), "little")
    return (z & (1 << b + 1) - 1) - (1 << b)


def norm1(v): return sum(map(abs, v))
def norm_inf(v): return max(map(abs, v), default=0)


def capped(sampler, cap, k, tag, x=b""):
    c = 0
    while True:
        y = sampler(prfx(k, tag, x + u32(c)))
        if norm1(y) <= cap:
            return y
        c += 1


def subset_secret(ps, sigma):
    """§5.6: s_A and e_A from a derived seed."""
    return (capped(lambda x: ternary(ps.n, x), ps.l_s, sigma, "sk-s"),
            capped(lambda x: cbd21(ps.n, x), ps.l_e, sigma, "sk-e"))


# --- 4.4 NTT and packing ---

def brv(k, bits): return int(f"{k:0{bits}b}"[::-1], 2) if bits else 0


def psi_by_search(n, q):
    """By definition: the smallest x > 1 with x^N = -1 mod q."""
    x = 2
    while pow(x, n, q) != q - 1:
        x += 1
    return x


@lru_cache(None)
def find_psi(n, q):
    """The same without the search, which is long for small rings: the roots of x^N = -1 are the odd powers of any of them."""
    g = 2
    while pow(pow(g, (q - 1) // (2 * n), q), n, q) != q - 1:
        g += 1
    root = pow(g, (q - 1) // (2 * n), q)
    best, x, step = q, root, root * root % q
    for _ in range(n):
        best, x = min(best, x), x * step % q
    return best


@lru_cache(None)
def zetas(n, q):
    psi, bits = find_psi(n, q), n.bit_length() - 1
    return [pow(psi, brv(k, bits), q) for k in range(n)]


def ntt_slow(a, q):
    """The sum of §4.4 as it stands."""
    n, psi = len(a), find_psi(len(a), q)
    bits = n.bit_length() - 1
    return [sum(c * pow(psi, (2 * brv(k, bits) + 1) * j % (2 * n), q) for j, c in enumerate(a)) % q for k in range(n)]


def ntt(a, q):
    n = len(a)
    z, a, m, size = zetas(n, q), [c % q for c in a], 0, n // 2
    while size:
        for start in range(0, n, 2 * size):
            m += 1
            w = z[m]
            for j in range(start, start + size):
                t, c = w * a[j + size] % q, a[j]
                a[j], a[j + size] = (c + t) % q, (c - t) % q
        size //= 2
    return a


def intt(a, q):
    n = len(a)
    z, a, m, size = zetas(n, q), list(a), n, 1
    while size < n:
        for start in range(2 * (n // (2 * size) - 1) * size, -1, -2 * size):
            m -= 1
            w = z[m]
            for j in range(start, start + size):
                c, d = a[j], a[j + size]
                # (c + t, c - t) came from t = w * d, so t = (c' - d') / 2
                a[j], a[j + size] = (c + d) % q, pow_inv(w, q) * (c - d) % q
        size *= 2
    k = pow(n, -1, q)
    return [c * k % q for c in a]


@lru_cache(None)
def pow_inv(w, q): return pow(w, -1, q)


def schoolbook(a, b, q=None):
    """a * b mod X^N + 1, over the integers or mod q."""
    n = len(a)
    out = [0] * n
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                if i + j < n:
                    out[i + j] += x * y
                else:
                    out[i + j - n] -= x * y
    return [c % q for c in out] if q else out


def pack(v, w):
    """pack_w. A length that fills no whole byte ends in zero bits (only residues at J can have one)."""
    if any(not 0 <= x < 1 << w for x in v):
        raise Refused("value too wide")
    out = []
    for i in range(0, len(v), 8):
        group = v[i:i + 8]
        out.append(sum(x << w * j for j, x in enumerate(group)).to_bytes(ceil_div(w * len(group), 8), "little"))
    return b"".join(out)


def unpack(b, w, count, q):
    if len(b) != ceil_div(w * count, 8):
        raise Refused("length")
    x = int.from_bytes(b, "little")
    if x >> w * count:
        raise Refused("bits after the last value")
    out = []
    for i in range(0, count, 8):                         # by groups of w bytes: shifting the whole is quadratic
        g = int.from_bytes(b[i // 8 * w:i // 8 * w + w], "little")
        out += [g >> w * j & (1 << w) - 1 for j in range(min(8, count - i))]
    if any(v >= q for v in out):
        raise Refused("not canonical")
    return out


# A polynomial in RNS is a list of residue lists, one for each prime, prime 0 first.

def rns(a, primes): return [[c % q for c in a] for q in primes]
def rns_ntt(a, primes): return [ntt(a, q) for q in primes]                 # a: integers, any size
def fwd(r, primes): return [ntt(x, q) for x, q in zip(r, primes)]
def inv(r, primes): return [intt(x, q) for x, q in zip(r, primes)]
def r_add(a, b, primes): return [[(x + y) % q for x, y in zip(u, v)] for u, v, q in zip(a, b, primes)]
def r_sub(a, b, primes): return [[(x - y) % q for x, y in zip(u, v)] for u, v, q in zip(a, b, primes)]
def r_mul(a, b, primes): return [[x * y % q for x, y in zip(u, v)] for u, v, q in zip(a, b, primes)]
def r_scale(a, k, primes): return [[x * k % q for x in u] for u, q in zip(a, primes)]


def r_sum(items, primes):
    out = items[0]
    for x in items[1:]:
        out = r_add(out, x, primes)
    return out


def pack_rns(r, primes): return b"".join(pack(x, q.bit_length()) for x, q in zip(r, primes))


def unpack_rns(b, n, primes):
    out, at = [], 0
    for q in primes:
        size = n * q.bit_length() // 8
        out.append(unpack(b[at:at + size], q.bit_length(), n, q))
        at += size
    if at != len(b):
        raise Refused("length")
    return out


def centered(x, m):
    """[x]_m: for odd m in [-(m-1)/2, (m-1)/2], for even m in [-m/2, m/2 - 1]."""
    x %= m
    return x - m if x > (m - 1) // 2 else x


def product(xs):
    out = 1
    for x in xs:
        out *= x
    return out


def crt(residues, primes):
    """§8.3: one integer in [0, Q) from its residues."""
    big = product(primes)
    return sum(r * pow(big // q, -1, q) % q * (big // q) for r, q in zip(residues, primes)) % big


# --- 5.2 subsets and dealers ---

class Committee:
    def __init__(self, n, f):
        if n != 3 * f + 1 or not 1 <= f <= 4:
            raise Refused("n = 3f + 1, n at most 13")
        self.n, self.f = n, f
        self.subsets = [tuple(x for x in range(n) if x not in out) for out in combinations(range(n), f)]

    @property
    def s(self): return len(self.subsets)

    def ranks_of(self, seat): return [r for r, a in enumerate(self.subsets) if seat in a]

    def dealer(self, rank, skip=()):
        """The next in turn: `skip` has who was convicted, has dealt it or was passed over (§5.4)."""
        a = self.subsets[rank]
        for i in range(len(a)):
            seat = a[(rank + i) % len(a)]
            if seat not in skip:
                return seat
        raise Refused("nobody left to deal")

    def dealt_by(self, seat): return [r for r in range(self.s) if self.dealer(r) == seat]


class Turns:
    """Whose turn it is to deal each subset, and the passes that end a turn (§5.4, `HePass` in §11.1)."""
    def __init__(self, com):
        self.com, self.gone, self.done, self.votes = com, [set() for _ in com.subsets], set(), {}

    def now(self): return [None if r in self.done else self.com.dealer(r, self.gone[r]) for r in range(self.com.s)]

    def deal(self, seat, ranks):
        """Whole or not at all."""
        if not ranks or any(self.now()[r] != seat for r in ranks):
            raise Refused("not its turn")
        self.done |= set(ranks)

    def passed(self, seat, dealer, ranks):
        """The ranks that count. The others are passed over, and for them it is no post."""
        turn = self.now()
        counts = [r for r in ranks if turn[r] == dealer and seat not in self.votes.get((r, dealer), ())]
        if not counts:
            raise Refused("nothing to pass")
        for r in counts:
            votes = self.votes.setdefault((r, dealer), set())
            votes.add(seat)
            if len(votes) == self.com.f + 1:
                self.gone[r].add(dealer)
        return counts


# --- 5.1 to 5.6 ids, commitments, derived seeds, the box ---

def roster_digest(f, seats): return H("roster", u8(f) + b"".join(i + sha256(ek).digest() for i, ek in seats))
def eid(he_domain, number, digest): return H("eid", he_domain + u64(number) + digest)
def kid(request): return H("kid", request)               # the canonical bytes of a KeyRequest
def lid(request): return H("lid", request)               # and of a LabelRequest
def seed_commit(e, rank, seed): return H("seed-commit", e + u16(rank) + seed)
def seen(e, commits): return H("seen", e + b"".join(commits))
def key_seed(seed, k): return prf(seed, "key", k)
def label_seed(seed, l): return prf(seed, "label", l)
def box_hash(box): return H("box", box)
def opened_digest(seeds): return H("seeds", b"".join(seeds))    # of an open label, all subsets by rank


def _box_ctx(e, i, j, k): return e + u16(i) + u16(j) + u16(k)


def _box_parts(e, i, j, count, ss, kemct, text):
    """(text xor stream, a function that gives the MAC of a ciphertext)."""
    ctx = _box_ctx(e, i, j, count)
    stream = xof("box-stream", ss + ctx).read(32 * count)
    return (bytes(a ^ b for a, b in zip(text, stream)),
            lambda ct: H("box-mac", ss + ctx + sha256(kemct).digest() + ct))


def box_seal(e, i, j, ek, coins, seeds):
    if not 1 <= len(seeds) <= 715:
        raise Refused("box")
    kemct, ss = mlkem.encaps(ek, coins)
    ct, mac = _box_parts(e, i, j, len(seeds), ss, kemct, b"".join(seeds))
    return kemct + ct + mac(ct)


def _box_open(e, i, j, box, count, ss):
    if len(box) != 1120 + 32 * count:
        raise Refused("box")
    kemct, ct, tag = box[:1088], box[1088:-32], box[-32:]
    body, mac = _box_parts(e, i, j, count, ss, kemct, ct)
    if mac(ct) != tag:
        raise Refused("box")
    return [body[32 * a:32 * a + 32] for a in range(count)]


def box_open(e, i, j, dk_seed, box, count):
    if len(box) != 1120 + 32 * count:
        raise Refused("box")
    return _box_open(e, i, j, box, count, mlkem.decaps(mlkem.keygen(dk_seed)[1], box[:1088]))


def box_open_with_coins(e, i, j, ek, coins, box, count):
    kemct, ss = mlkem.encaps(ek, coins)
    if box[:1088] != kemct:
        raise Refused("box: not from these coins")
    return _box_open(e, i, j, box, count, ss)


# --- 6.3 windows ---

def window_of(time_ms, window_ms):
    if DAY_MS % window_ms:
        raise Refused("windowMs must divide a day")
    return time_ms // DAY_MS, time_ms % DAY_MS // window_ms


def window_lid(e, domain, window_ms, day, i): return H("lid-win", e + domain + u32(window_ms) + u64(day) + u32(i))


def win_leaf(rank, w, part): return H("win-leaf", u16(rank) + u32(w) + H("win-part", part))


def day_leaves(com, seat, per_day, part):
    """The leaves of a seat's HeDayRoot: by its ranks ascending, then by window. `part(rank, w)` gives packed bytes."""
    return [win_leaf(r, w, part(r, w)) for r in com.ranks_of(seat) for w in range(per_day)]


def leaf_place(com, seat, per_day, rank, w): return com.ranks_of(seat).index(rank) * per_day + w


def merkle_levels(leaves):
    size = 1
    while size < len(leaves):
        size *= 2
    row = list(leaves) + [bytes(32)] * (size - len(leaves))
    rows = [row]
    while len(row) > 1:
        row = [H("merkle", row[i] + row[i + 1]) for i in range(0, len(row), 2)]
        rows.append(row)
    return rows


def merkle_root(leaves): return merkle_levels(leaves)[-1][0]
def merkle_proof(leaves, at): return [row[(at >> i) ^ 1] for i, row in enumerate(merkle_levels(leaves)[:-1])]   # from the leaf up


def merkle_holds(root, count, at, leaf, proof):
    """`count` leaves before padding, which the verifier knows: so the depth is not the prover's to choose."""
    if at >= count or len(proof) != (count - 1).bit_length():
        return False
    for i, other in enumerate(proof):
        leaf = H("merkle", other + leaf if at >> i & 1 else leaf + other)
    return leaf == root


def part_counts(com, per_day, rank, w, part, roots, proofs):
    """§6.3: an author takes a part once its leaf lies under the roots of f + 1 members. Both maps are by seat."""
    good = 0
    for seat in com.subsets[rank]:
        if seat in roots and seat in proofs:
            count, at = len(com.ranks_of(seat)) * per_day, leaf_place(com, seat, per_day, rank, w)
            good += merkle_holds(roots[seat], count, at, win_leaf(rank, w, part), proofs[seat])
    return good > com.f


# --- 11.1 digests of messages ---

def message_digest(kind, rank, x):
    """What a subset settles on, for the payload bytes of a `HeSubsetMsg` of this kind."""
    return H({"reseal": "reseal-msg"}.get(kind, kind), u16(rank) + x)


# --- 6 labelled keys ---

def lk_crs(label): return uniform_ntt(L10.n, L10.q[0], xof("lk-crs", label))


def lk_part(label, sigma):
    q = L10.q[0]
    s, e = subset_secret(L10, sigma)
    return [(-a * x + y) % q for a, x, y in zip(lk_crs(label), ntt(s, q), ntt(e, q))]


def lk_sum(parts): return r_sum([[p] for p in parts], L10.q)[0]
def lk_pkid(label, b): return H("lk-pk", label + pack(b, 26))
def lk_part_digest(rank, part): return message_digest("lk-part", rank, pack(part, 26))
def lkem_bytes(label, c1, c0): return cbor.encode({"v": 1, "lid": label, "c1": pack(c1, 26), "c0": pack(c0, 26)})


def lk_encaps(b, label, m, detail=None):
    """(c1, c0, K). `detail` takes what lies between."""
    q, n = L10.q[0], L10.n
    rho = xof("lk-coins", label + lk_pkid(label, b) + m)
    u = ternary(n, rho)
    after_u = rho.consumed
    e1 = cbd21(n, rho)
    e0 = cbd21(256, rho)
    u_hat, a = ntt(u, q), lk_crs(label)
    c1 = [(x * y + z) % q for x, y, z in zip(a, u_hat, ntt(e1, q))]
    bu = intt([x * y % q for x, y in zip(b, u_hat)], q)
    c0 = [(bu[j] + e0[j] + q // 2 * (m[j // 8] >> j % 8 & 1)) % q for j in range(256)]
    if detail is not None:
        detail.update(u=u, e1=e1, e0=e0, after_u=after_u)
    return c1, c0, H("lk-key", m + H("lk-ct", lkem_bytes(label, c1, c0)))


def box_id(data): return H("lk-ct", data)                # the bytes of an LkemCt


def lk_secret(label, sigmas):
    """s as integers, and b made again from the seeds."""
    s = [sum(c) for c in zip(*(subset_secret(L10, x)[0] for x in sigmas))]
    return s, lk_sum([lk_part(label, x) for x in sigmas])


def lk_decaps(s, b, label, c1, c0):
    """K, or None for an entry that does not open."""
    q = L10.q[0]
    cs = intt([x * y % q for x, y in zip(c1, ntt(s, q))], q)
    w = [(c0[j] + cs[j]) % q for j in range(256)]
    m = sum((q < 4 * x < 3 * q) << j for j, x in enumerate(w)).to_bytes(32, "little")
    d1, d0, k = lk_encaps(b, label, m)
    return k if (d1, d0) == (c1, c0) else None


def reseal(seed_a, old, new, new_b):
    """§6.7 with §11.1: what every member of A posts so that `seed_{A,old}` opens with the label `new`."""
    c1, c0, k = lk_encaps(new_b, new, prf(seed_a, "reseal", old + new))
    return lkem_bytes(new, c1, c0) + bytes(a ^ b for a, b in zip(label_seed(seed_a, old), xof("reseal-stream", k).read(32)))


def reseal_open(s, b, new, data):
    ct = cbor.decode(data[:-32])
    q = L10.q[0]
    k = lk_decaps(s, b, new, unpack(ct["c1"], 26, L10.n, q), unpack(ct["c0"], 26, 256, q)) if ct["lid"] == new else None
    return None if k is None else bytes(x ^ y for x, y in zip(data[-32:], xof("reseal-stream", k).read(32)))


# --- 8 BGV ---

@dataclass(frozen=True)
class Shape:
    """What bounds depend on. Set, t and the number of subsets stand in the key and in each ciphertext; kappa follows from the key's `dmax`."""
    ps: Params
    t: int = T16
    s: int = 1
    kappa: int = 40


def kappa(dmax): return 40 + (dmax - 1).bit_length()


# 8.4 The rules, exact, saturating at 2^128 - 1.

def sat(x): return min(x, U128)
def nu_fresh(sh): return sat(sh.s * sh.ps.l_e + 21 * sh.s * sh.ps.l_s + 21)
def nu_add(a, b): return sat(a + b + 1)
def nu_add_plain(a): return sat(a + 1)
def nu_neg(a): return sat(a + 1)                         # -(-2^15) is -2^15 + t
def nu_mul_scalar(a, k): return sat(abs(k) * a + ceil_div(abs(k) + 1, 2))
def nu_mul_plain(a, p1): return sat(p1 * a + ceil_div(p1 + 1, 2))
def nu_tensor(sh, a, b): return sat(ceil_div(sh.ps.n * sh.t * (a + b), 2) + sh.ps.n * sh.t * a * b + ceil_div(sh.ps.n * sh.t, 4) + 1)
def nu_rho(sh): return ceil_div((sh.s * sh.ps.l_s + 1) * (sh.t + 1), 2 * sh.t) + 1
def eps_rlk(sh): return 21 * sh.s * (2 * sh.s * sh.ps.l_s + 2)


def nu_relin(sh, v, level):
    return sat(v + ceil_div(level * sh.ps.n * (max(sh.ps.q[:level]) // 2) * eps_rlk(sh), sh.ps.p) + nu_rho(sh))


def nu_mod_switch(sh, v, level): return sat(ceil_div(v, sh.ps.q[level - 1]) + nu_rho(sh))
def fits(sh, v, level): return v < U128 and 2 * sh.t * v + sh.t < product(sh.ps.q[:level])    # one that has saturated bounds nothing


def nu_max(sh):
    """§8.6: (nu_max, b). The condition only gets harder as nu grows, so halving finds the largest."""
    q = product(sh.ps.q[:sh.ps.dec_level])

    def ok(v): return 2 * sh.t * (v + sh.s * (1 << sh.kappa + v.bit_length())) + sh.t < q
    lo, hi = 0, q
    if not ok(lo):
        raise Bound("no room for smudging")
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (mid, hi) if ok(mid) else (lo, mid)
    return lo, sh.kappa + lo.bit_length()


def possible(sh):
    """§8.1: whether one fresh ciphertext, taken down to the decryption level, could be decrypted."""
    v = nu_fresh(sh)
    for level in range(len(sh.ps.q), sh.ps.dec_level, -1):
        if not fits(sh, v, level):
            return False
        v = nu_mod_switch(sh, v, level)
    try:
        return v <= nu_max(sh)[0]
    except Refused:
        return False


def nu_max_single(sh): return (product(sh.ps.q[:sh.ps.dec_level]) - sh.t) // (2 * sh.t)


@dataclass
class PublicKey:
    sh: Shape
    kid: bytes
    b: list

    def bytes(self):
        return cbor.encode({"v": 1, "set": self.sh.ps.name, "kid": self.kid, "t": self.sh.t, "s": self.sh.s, "b": pack_rns(self.b, self.sh.ps.q)})

    def pkid(self): return H("pk", self.bytes())


@dataclass
class Ciphertext:
    sh: Shape
    kid: bytes
    level: int
    nu: int
    c0: list
    c1: list

    @property
    def primes(self): return self.sh.ps.q[:self.level]

    def bytes(self):
        return cbor.encode({"v": 1, "set": self.sh.ps.name, "kid": self.kid, "t": self.sh.t, "s": self.sh.s, "level": self.level, "nu": self.nu.to_bytes(16, "big"),
                            "c": pack_rns(self.c0, self.primes) + pack_rns(self.c1, self.primes)})

    def ctid(self): return H("ct", self.bytes())


def plaintext_bytes(sh, m):
    check_plain(sh, m)
    return cbor.encode({"v": 1, "set": sh.ps.name, "t": sh.t, "coeffs": b"".join(x.to_bytes(4, "little", signed=True) for x in m)})


def check_plain(sh, m):
    if len(m) != sh.ps.n or any(not -sh.t // 2 <= x < sh.t // 2 for x in m):
        raise Refused("plaintext")


def make(sh, k, level, nu, c0, c1):
    """Every operation ends here: what breaks the bound is refused."""
    if not fits(sh, nu, level):
        raise Bound("noise")
    return Ciphertext(sh, k, level, nu, c0, c1)


def bgv_crs(ps, k): return [uniform_ntt(ps.n, q, xof("bgv-crs", k + u8(i))) for i, q in enumerate(ps.q)]


def bgv_part(sh, k, sigma):
    ps = sh.ps
    s, e = subset_secret(ps, sigma)
    return [[(-a * x + sh.t * y) % q for a, x, y in zip(row, ntt(s, q), ntt(e, q))] for row, q in zip(bgv_crs(ps, k), ps.q)]


def bgv_public(sh, k, parts): return PublicKey(sh, k, r_sum(parts, sh.ps.q))


def encrypt(pk, m, seed, detail=None):
    sh, ps = pk.sh, pk.sh.ps
    check_plain(sh, m)
    u = ternary(ps.n, prfx(seed, "enc-u"))
    e0, e1 = cbd21(ps.n, prfx(seed, "enc-e0")), cbd21(ps.n, prfx(seed, "enc-e1"))
    if detail is not None:
        detail.update(u=u, e0=e0, e1=e1)
    a, uh = bgv_crs(ps, pk.kid), rns_ntt(u, ps.q)
    c0 = r_add(r_mul(pk.b, uh, ps.q), rns_ntt([sh.t * e + x for e, x in zip(e0, m)], ps.q), ps.q)
    c1 = r_add(r_mul(a, uh, ps.q), rns_ntt([sh.t * e for e in e1], ps.q), ps.q)
    return make(sh, pk.kid, len(ps.q), nu_fresh(sh), c0, c1)


def _pair(a, b):
    if (a.sh, a.kid, a.level) != (b.sh, b.kid, b.level):
        raise Refused("set, key or level differ")


def add(a, b):
    _pair(a, b)
    return make(a.sh, a.kid, a.level, nu_add(a.nu, b.nu), r_add(a.c0, b.c0, a.primes), r_add(a.c1, b.c1, a.primes))


def sub(a, b):
    _pair(a, b)
    return make(a.sh, a.kid, a.level, nu_add(a.nu, b.nu), r_sub(a.c0, b.c0, a.primes), r_sub(a.c1, b.c1, a.primes))


def add_plain(a, p):
    check_plain(a.sh, p)
    return make(a.sh, a.kid, a.level, nu_add_plain(a.nu), r_add(a.c0, rns_ntt(p, a.primes), a.primes), a.c1)


def neg(a): return make(a.sh, a.kid, a.level, nu_neg(a.nu), r_scale(a.c0, -1, a.primes), r_scale(a.c1, -1, a.primes))


def mul_scalar(a, k):
    if abs(k) > 1 << 15:
        raise Refused("scalar")
    return make(a.sh, a.kid, a.level, nu_mul_scalar(a.nu, k), r_scale(a.c0, k, a.primes), r_scale(a.c1, k, a.primes))


def mul_plain(a, p):
    check_plain(a.sh, p)
    ph = rns_ntt(p, a.primes)
    return make(a.sh, a.kid, a.level, nu_mul_plain(a.nu, norm1(p)), r_mul(a.c0, ph, a.primes), r_mul(a.c1, ph, a.primes))


def delta(x, m, t=T16):
    """§8.5, the one rounding, for one coefficient: r = [x]_m, k = [-r]_t, delta = r + m k."""
    r = centered(x, m)
    return r + m * centered(-r, t)


def divide(c, primes, m):
    """A component in the NTT domain over `primes` and then `m`, divided by m."""
    d = rns_ntt([delta(x, m) for x in intt(c[-1], m)], primes)
    return [[(x - y) * pow_inv(m % q, q) % q for x, y in zip(u, v)] for u, v, q in zip(c[:-1], d, primes)]


def only_t16(sh):
    if sh.t != T16:
        raise Refused("modulus switching and multiplication are for t = 2^16")


def mod_switch(a, drop=1):
    only_t16(a.sh)
    for _ in range(drop):
        if a.level < 2:
            raise Refused("level")
        q, keep = a.primes[-1], a.primes[:-1]
        a = make(a.sh, a.kid, a.level - 1, nu_mod_switch(a.sh, a.nu, a.level), divide(a.c0, keep, q), divide(a.c1, keep, q))
    return a


# 8.5 relinearisation

def rkg_crs(ps, k):
    return [[uniform_ntt(ps.n, q, xof("rkg-crs", k + u8(j) + u8(i))) for i, q in enumerate(ps.qp)] for j in range(len(ps.q))]


def _rkg_err(sh, sigma, tag, j):
    """t * e in the NTT domain over QP. No cap."""
    ps = sh.ps
    return rns_ntt([sh.t * e for e in cbd21(ps.n, prfx(sigma, tag, u8(j)))], ps.qp)


def _rkg_secrets(sh, sigma):
    ps = sh.ps
    u = capped(lambda x: ternary(ps.n, x), ps.l_s, sigma, "rkg-u")
    return rns_ntt(subset_secret(ps, sigma)[0], ps.qp), rns_ntt(u, ps.qp)


def rkg_round1(sh, k, sigma):
    ps, qp = sh.ps, sh.ps.qp
    s, u = _rkg_secrets(sh, sigma)
    out = []
    for j, a in enumerate(rkg_crs(ps, k)):
        h0 = r_sub(_rkg_err(sh, sigma, "rkg-e0", j), r_mul(u, a, qp), qp)
        h0[j] = [(x + ps.p * y) % ps.q[j] for x, y in zip(h0[j], s[j])]   # P w_j is P mod q_j and 0 mod every other prime
        out.append((h0, r_add(r_mul(s, a, qp), _rkg_err(sh, sigma, "rkg-e1", j), qp)))
    return out


def rkg_sum(parts, qp): return [tuple(r_sum([p[j][c] for p in parts], qp) for c in (0, 1)) for j in range(len(parts[0]))]


def rkg_round2(sh, sigma, total):
    qp = sh.ps.qp
    s, u = _rkg_secrets(sh, sigma)
    return [(r_add(r_mul(s, h0, qp), _rkg_err(sh, sigma, "rkg-e2", j), qp),
             r_add(r_mul(r_sub(u, s, qp), h1, qp), _rkg_err(sh, sigma, "rkg-e3", j), qp)) for j, (h0, h1) in enumerate(total)]


def rkg_finish(sh, total, parts2):
    qp = sh.ps.qp
    t2 = rkg_sum(parts2, qp)
    return [(r_add(a, b, qp), h1) for (a, b), (_, h1) in zip(t2, total)]


def rkg_pack(ps, pairs): return b"".join(pack_rns(x, ps.qp) for pair in pairs for x in pair)
def rkg_sum_digest(ps, total): return H("rkg-sum", rkg_pack(ps, total))
def rlk_digest(data): return H("rlk", data)              # the bytes of a RelinKey
def relin_bytes(ps, k, rlk): return cbor.encode({"v": 1, "kid": k, "r": rkg_pack(ps, rlk)})


def mul(a, b, rlk, detail=None):
    _pair(a, b)
    only_t16(a.sh)
    if a.sh.ps.p is None:
        raise Refused("only B13 multiplies")
    sh, ps, qs = a.sh, a.sh.ps, a.primes
    d0, d2 = r_mul(a.c0, b.c0, qs), r_mul(a.c1, b.c1, qs)
    d1 = r_add(r_mul(a.c0, b.c1, qs), r_mul(a.c1, b.c0, qs), qs)
    nt = nu_tensor(sh, a.nu, b.nu)
    qp, pick = qs + (ps.p,), [*range(a.level), len(ps.q)]                  # digits and primes below the level, and P
    acc = [[[0] * ps.n for _ in qp] for _ in (0, 1)]
    for j, q in enumerate(qs):
        digit = rns_ntt([centered(x, q) for x in intt(d2[j], q)], qp)
        for c in (0, 1):
            acc[c] = r_add(acc[c], r_mul(digit, [rlk[j][c][i] for i in pick], qp), qp)
    if detail is not None:
        detail.update(tensor=(d0, d1, d2), nu_tensor=nt)
    return make(sh, a.kid, a.level, nu_relin(sh, nt, a.level), *(r_add(d, divide(x, qs, ps.p), qs) for d, x in zip((d0, d1), acc)))


# 8.3 decryption

def open_coeffs(primes, t, residues):
    """(values, noises) of coefficients given as their residues for each prime."""
    big, values, noises = product(primes), [], []
    for rs in zip(*residues):
        x = centered(crt(rs, primes), big)
        m = centered(x, t)
        values.append(m)
        noises.append((x - m) // t)
    return values, noises


def decrypt(ct, s):
    """With the whole secret: all values, and the largest |v| that is really there."""
    x = r_add(ct.c0, r_mul(ct.c1, rns_ntt(s, ct.primes), ct.primes), ct.primes)
    values, noises = open_coeffs(ct.primes, ct.sh.t, inv(x, ct.primes))
    return values, norm_inf(noises)


def share(ct, sigma, js, shape=None, ctid=None):
    """§8.3, for each prime the residues at J. §5.7 gives the noise."""
    sh = shape or ct.sh
    top, b = nu_max(sh)
    if ct.level != sh.ps.dec_level:
        raise Refused("level")
    if ct.nu > top:
        raise Bound("nu")
    ctid = ctid or ct.ctid()
    s = subset_secret(sh.ps, sigma)[0]
    noise = [smudge(b, prfx(sigma, "smudge", ctid + u16(j))) for j in js]
    rows = inv(r_mul(ct.c1, rns_ntt(s, ct.primes), ct.primes), ct.primes)
    return [[(row[j] + sh.t * e) % q for j, e in zip(js, noise)] for row, q in zip(rows, ct.primes)]


def c0_at(ct, js): return [[row[j] for j in js] for row in inv(ct.c0, ct.primes)]


def combine(ct, js, shares, signed=True):
    """§8.3, read as the header says: as [-t/2, t/2), or as [0, t) where nothing can be negative."""
    values = open_coeffs(ct.primes, ct.sh.t, r_sum([c0_at(ct, js), *shares], ct.primes))[0]
    return values if signed else [v % ct.sh.t for v in values]


def residues_bytes(rows, primes):
    """§11.1, for one output: prime after prime, in each the coefficients of J, all bits in one run, zero bits at the end."""
    x = at = 0
    for row, q in zip(rows, primes):
        for v in row:
            x |= v << at
            at += q.bit_length()
    return x.to_bytes(ceil_div(at, 8), "little")


def share_digest(rank, outputs): return message_digest("share", rank, b"".join(outputs))    # residues_bytes of each output


# 8.9 one person's key

def own_sigma(ps, t, seed): return prf(seed, "own", ps.name.encode() + u64(t))


def single_keygen(ps, t, seed):
    """(s, public key). Sigma stands for the one subset's `seed_{A,kid}`."""
    sigma = own_sigma(ps, t, seed)
    sh, k = Shape(ps, t, 1), prf(sigma, "kid")
    return subset_secret(ps, sigma)[0], bgv_public(sh, k, [bgv_part(sh, k, sigma)])


def single_relin(ps, seed):
    sigma = own_sigma(ps, T16, seed)
    sh, k = Shape(ps), prf(sigma, "kid")
    one = rkg_round1(sh, k, sigma)
    return rkg_finish(sh, one, [rkg_round2(sh, sigma, one)])


def secret_key_bytes(ps, t, seed): return cbor.encode({"v": 1, "set": ps.name, "t": t, "seed": seed})


# --- 10.4 matching ---

MATCH_T = (1 << 16, 1 << 24, 1 << 32)


def match_bounds(t, d, blocks, most, query_most, ps=B12):
    """(X, R, B) of a shape, from the shape alone. A shape that breaks a rule is refused."""
    if t not in MATCH_T or min(d, blocks, most, query_most) < 1 or blocks * d > ps.n:
        raise Refused("shape")
    if d * most * query_most > t // 2 - 1:
        raise Refused("a score would not decode")
    size, nu, big = blocks * d * most, nu_fresh(Shape(ps, t)), product(ps.q)
    x = size * nu + ceil_div(size + 1, 2) + nu + 1
    room = (big - t - 1) // (2 * t)
    flood_by = room - x
    if x << 40 > 2 * flood_by + 1:
        raise Refused("too little room for the flood")
    return x, room, flood_by


@dataclass(frozen=True)
class MatchShape:
    """Every one that exists is a good one. `ps` is B12, and something else only over toy rings."""
    t: int
    d: int
    blocks: int
    most: int
    query_most: int
    ps: Params = B12

    def __post_init__(self): self.bounds()
    def bounds(self): return match_bounds(self.t, self.d, self.blocks, self.most, self.query_most, self.ps)


def shape_bytes(shape):
    return cbor.encode({"v": 1, "t": shape.t, "d": shape.d, "blocks": shape.blocks, "most": shape.most, "queryMost": shape.query_most})


def flood(b, stream):
    """Uniform in [-b, b]."""
    w = (2 * b).bit_length()
    while True:
        x = int.from_bytes(stream.read(ceil_div(w, 8)), "little") & (1 << w) - 1
        if x <= 2 * b:
            return x - b


def _fields(data, **kinds):
    """The fields of a canonical record with `v: 1` and just these: int, str, bytes, or the length of a byte string."""
    try:
        r = cbor.decode(data)
    except (ValueError, TypeError) as e:
        raise Refused("not canonical") from e
    if type(r) is not dict or set(r) != {"v", *kinds} or type(r["v"]) is not int or r["v"] != 1:
        raise Refused("fields")
    for name, kind in kinds.items():
        x = r[name]
        if not (type(x) is bytes and len(x) == kind if type(kind) is int else type(x) is kind) or type(x) is int and x < 0:
            raise Refused(name)
    return r


def query_bytes(pk, ct): return cbor.encode({"v": 1, "pk": pk.bytes(), "ct": ct.bytes()})


def match_query(pk, q, d, query_most, enc_seed):
    """A's side: (ciphertext, MatchQuery). The query lies in reverse, so that a score falls on one coefficient."""
    if len(q) != d or norm_inf(q) > query_most:
        raise Refused("query")
    ct = encrypt(pk, [*reversed(q)] + [0] * (pk.sh.ps.n - d), enc_seed)
    return ct, query_bytes(pk, ct)


def read_query(shape, data):
    """B's side: (key, ciphertext), or refused. That it is an encryption of anything cannot be seen."""
    ps, sh = shape.ps, Shape(shape.ps, shape.t)
    r = _fields(data, pk=bytes, ct=bytes)
    k = _fields(r["pk"], set=str, kid=32, t=int, s=int, b=bytes)
    c = _fields(r["ct"], set=str, kid=32, t=int, s=int, level=int, nu=16, c=bytes)
    if (k["set"], k["t"], k["s"]) != (ps.name, shape.t, 1):
        raise Refused("the key is not of this shape")
    if any(c[x] != k[x] for x in ("set", "kid", "t", "s")):
        raise Refused("the ciphertext is not of this key")
    if c["level"] != len(ps.q) or int.from_bytes(c["nu"], "big") != nu_fresh(sh):
        raise Refused("the ciphertext is not a fresh one")
    half = len(c["c"]) // 2
    return (PublicKey(sh, k["kid"], unpack_rns(k["b"], ps.n, ps.q)),
            Ciphertext(sh, k["kid"], len(ps.q), nu_fresh(sh), unpack_rns(c["c"][:half], ps.n, ps.q), unpack_rns(c["c"][half:], ps.n, ps.q)))


def match_product(pk, ct, items, coins):
    """c0 and c1 of the product with a fresh encryption of zero on top, out of the NTT domain."""
    n = pk.sh.ps.n
    c = add(mul_plain(ct, [*items] + [0] * (n - len(items))), encrypt(pk, [0] * n, prf(coins, "match-zero")))
    return inv(c.c0, c.primes), inv(c.c1, c.primes)


def extract(c1, k, primes):
    """alpha with sum alpha_j s_j = coefficient k of c1 * s, for each prime."""
    return [[row[k - j] if j <= k else -row[len(row) + k - j] % q for j in range(len(row))] for row, q in zip(c1, primes)]


def answer_bytes(ps, kid, t, k, alpha, beta):
    return cbor.encode({"v": 1, "kid": kid, "t": t, "k": k, "a": pack_rns(alpha, ps.q), "b": residues_bytes([[x] for x in beta], ps.q)})


def match_answer(shape, query, items, asked, coins, detail=None):
    """One MatchAnswer for each item in `asked`, all from one product. `detail` takes the floods."""
    _, _, by = shape.bounds()
    pk, ct = read_query(shape, query)
    if len(items) != shape.blocks * shape.d or norm_inf(items) > shape.most:
        raise Refused("items")
    if not asked or asked[0] < 0 or asked[-1] >= shape.blocks or any(a >= b for a, b in zip(asked, asked[1:])):
        raise Refused("asked")
    if len(coins) != 32:
        raise Refused("coins")
    c0, c1 = match_product(pk, ct, items, coins)
    out, floods = [], []
    for i in asked:
        k = i * shape.d + shape.d - 1
        f = flood(by, prfx(coins, "match-flood", u16(k)))
        floods.append(f)
        out.append(answer_bytes(shape.ps, pk.kid, shape.t, k, extract(c1, k, ct.primes), [(row[k] + shape.t * f) % q for row, q in zip(c0, ct.primes)]))
    if detail is not None:
        detail.update(floods=floods)
    return out


def read_answer(data, ps=B12):
    """(kid, t, k, alpha, beta), the last two by prime."""
    r = _fields(data, kid=32, t=int, k=int, a=bytes, b=bytes)
    if r["t"] not in MATCH_T or r["k"] >= ps.n:
        raise Refused("range")
    bits = [q.bit_length() for q in ps.q]
    x = int.from_bytes(r["b"], "little")
    if len(r["b"]) != ceil_div(sum(bits), 8) or x >> sum(bits):
        raise Refused("length")
    beta = [x >> sum(bits[:i]) & (1 << w) - 1 for i, w in enumerate(bits)]
    if any(y >= q for y, q in zip(beta, ps.q)):
        raise Refused("not canonical")
    return r["kid"], r["t"], r["k"], unpack_rns(r["a"], ps.n, ps.q), beta


def match_open(s, kid, shape, data, asked_k):
    """A's side: (score, noise). `kid` may be the public key. That it opens says nothing of who made it (§10.3)."""
    kid = kid.kid if isinstance(kid, PublicKey) else kid
    of, t, k, alpha, beta = read_answer(data, shape.ps)
    if (of, t, k) != (kid, shape.t, asked_k):
        raise Refused("not an answer to this")
    x = [[(y + sum(a * z for a, z in zip(row, s))) % q] for y, row, q in zip(beta, alpha, shape.ps.q)]
    (score,), (noise,) = open_coeffs(shape.ps.q, t, x)
    if abs(noise) > shape.bounds()[1]:
        raise Refused("noise")
    return score, abs(noise)


def tally_take(tally, period, cap, count):
    """B's row for one person once `count` more are answered: {period, used}, or None for no row yet. Written before any answer goes out."""
    if tally and tally["period"] > period:
        raise Refused("a clock that went back")
    used = (tally["used"] if tally and tally["period"] == period else 0) + count
    if used > cap:
        raise Refused("the cap")
    return {"period": period, "used": used}


# --- 9 predicates and the statement of he-seal ---

@dataclass(frozen=True)
class Message:
    """§8.4, of the true integers in a register: none exceeds `most` in absolute value, whether one may be negative, and from where on all are 0."""
    most: int
    signed: bool
    len: int

    def add(self, o): return Message(sat(self.most + o.most), self.signed or o.signed, max(self.len, o.len))
    def sub(self, o): return Message(sat(self.most + o.most), True, max(self.len, o.len))
    def scale(self, k): return Message(sat(abs(k) * self.most), self.signed or k < 0, self.len)

    def pmul(self, p):
        size = max((i + 1 for i, x in enumerate(p) if x), default=0)
        return self._times(norm1(p) * self.most, min(p) < 0, size, len(p))

    def mul(self, o, n): return self._times(min(self.len, o.len) * self.most * o.most, o.signed, o.len, n)

    def _times(self, most, signed, size, n):
        return Message(sat(most), self.signed or signed or self.len + size > n + 1, min(n, self.len + size - 1) if self.len and size else 0)

    def decodes(self, t): return self.most < (t // 2 if self.signed else t)


LEFT_OUT = Message(0, False, 0)
PRED_FIELDS = {"range": ("lo", "hi", "count"), "choose": ("k", "w", "least", "most"), "square": ("bits", "limbs"),
               "monotone": ("levels", "limbs", "bits", "most", "first", "step", "scale", "budget")}


def message_of(pred, n):
    """The last column of §9.3. Refuses a predicate whose fields are out of their ranges."""
    kind = pred.get("kind")
    if kind not in PRED_FIELDS or set(pred) != {"kind", *PRED_FIELDS[kind]}:
        raise Refused("predicate")
    v = [pred[x] for x in PRED_FIELDS[kind]]
    if kind == "range":
        lo, hi, count = v
        ok, out = -(1 << 15) <= lo <= hi < 1 << 15, Message(max(abs(lo), abs(hi)), lo < 0, count)
    elif kind == "choose":
        k, w, least, most = v
        ok, out = 1 <= w < 1 << 15 and 0 <= least <= most <= k and most >= 1, Message(w, False, k)
    elif kind == "monotone":
        levels, limbs, bits, most, first, step, scale, budget = v
        ok = 1 <= bits <= 15 and 1 <= limbs and limbs * bits <= 32 and 0 <= most < 1 << 32 and 1 <= scale < 1 << 64 and all(0 <= x < 1 << 64 for x in (first, step, budget))
        out = Message((1 << bits) - 1, False, levels * limbs)
    else:
        bits, limbs = v
        ok = 1 <= limbs <= bits <= 31 and ceil_div(bits, limbs) <= 15
        out = Message((1 << ceil_div(bits, limbs)) - 1, False, 3 * limbs) if ok else None
    if not ok or not 1 <= out.len <= n:
        raise Refused("predicate")
    return out


def holds(pred, m):
    """§9.3, over the centered coefficients."""
    bound = message_of(pred, len(m))
    used, kind = m[:bound.len], pred["kind"]
    if any(m[bound.len:]):
        return False
    if kind == "range":
        return all(pred["lo"] <= x <= pred["hi"] for x in used)
    if kind == "choose":
        return all(x in (0, pred["w"]) for x in used) and pred["least"] <= sum(x != 0 for x in used) <= pred["most"]
    if any(not 0 <= x <= bound.most for x in used):
        return False
    limbs, width = pred["limbs"], bound.most.bit_length()

    def number(part): return sum(x << width * r for r, x in enumerate(part))
    if kind == "square":
        x = number(used[:limbs])
        return x < 1 << pred["bits"] and number(used[limbs:]) == x * x
    d = [number(used[p * limbs:(p + 1) * limbs]) for p in range(pred["levels"])]
    return (all(a >= b for a, b in zip([pred["most"], *d], d))
            and all(x * (pred["first"] + p * pred["step"]) <= pred["budget"] * pred["scale"] for p, x in enumerate(d)))


def pred_bytes(pred): return cbor.encode({"v": 1, **pred})
def predid(pred): return H("pred", pred_bytes(pred))


def seal_statement(pk, m, seed, pred, ctx):
    """(the 128 bytes of stdout, ciphertext)."""
    if not holds(pred, m):
        raise Refused("predicate")
    ct = encrypt(pk, m, seed)
    return pk.pkid() + ct.ctid() + predid(pred) + ctx, ct


def contribution_ctx(scope, job_round, who): return H("ctx", scope + job_round + who)


# --- 10 jobs ---

MOST_INPUTS = MOST_COEFFICIENTS = 16_384


def path_bytes(steps): return cbor.encode(list(steps))


CAS_CHUNK, CAS_FANOUT = 65536, 64


def content_root(data):
    """The root of content in Chronolog's store (§11.1): what its name has and what `declared` takes."""
    def node(raw, links):
        x = b"chronolog/cas/v1\0" + cbor.encode([raw, sorted(set(links))])
        return sha256((16).to_bytes(4, "big") + x).digest()
    level = [(node(x, []), len(x)) for x in (data[i:i + CAS_CHUNK] for i in range(0, max(len(data), 1), CAS_CHUNK))]
    while len(level) > 1:
        above = []
        for i in range(0, len(level), CAS_FANOUT):
            part = level[i:i + CAS_FANOUT]
            size = sum(n for _, n in part)
            above.append((node(cbor.encode({"format": "chronolog-blob/v1", "bytes": size, "children": [[h.hex(), n] for h, n in part]}), [h for h, _ in part]), size))
        level = above
    return level[0][0]


def content_name(data): return "cas:sha256-" + content_root(data).hex()


def under(prefix, paths, begins=None):
    """The rows that a job's prefix takes, in its order. Steps are compared whole, since a path's first byte has its
    length. With `begins` the step after them has to be of its kind and begin with its bytes (§10.1)."""
    if begins is not None and (type(begins) not in (bytes, str) or not begins):
        raise Refused("begins")

    def fits(step):
        raw = lambda x: x.encode() if isinstance(x, str) else x
        return begins is None or type(step) is type(begins) and raw(step).startswith(raw(begins))
    first = [cbor.encode(x) for x in cbor.decode(prefix)]
    steps = lambda path: [cbor.encode(x) for x in cbor.decode(path)]
    return sorted(p for p in paths if len(steps(p)) > len(first) and steps(p)[:len(first)] == first and fits(cbor.decode(p)[len(first)]))


def plaintexts_named(job):
    """What has to be declared before a program writes the job (§10.1)."""
    return sorted({args[1] for op, _, *args in job["circuit"] if op == "pmul" and isinstance(args[1], str)})


def job_ref(topic, steps, row):
    t, path = topic.encode(), path_bytes(steps)
    return H("job", u32(len(t)) + t + u32(len(path)) + path + H("row", row))


@dataclass
class Input:
    """One contribution: what its row says, its ciphertext, and whether proof and content held. See `input_of`."""
    ctid: bytes
    pred: dict | None
    ct: Ciphertext | None
    ok: bool


def contribution_of(row):
    """The record, or None if these bytes are no canonical `Contribution`. Whether its predicate fits N is asked with the proof."""
    try:
        x = cbor.decode(row)
        if not isinstance(x, dict) or set(x) != {"v", "ctx", "ctid", "pred", "cas", "proof"} or type(x["v"]) is not int or x["v"] != 1:
            return None
        if any(not isinstance(x[k], bytes) or len(x[k]) != 32 for k in ("ctx", "ctid")) or not isinstance(x["pred"], bytes) or any(not isinstance(x[k], str) for k in ("cas", "proof")):
            return None
        pred = cbor.decode(x["pred"])
        if not isinstance(pred, dict) or type(pred.get("v")) is not int or pred.pop("v") != 1 or any(type(y) is not int for k, y in pred.items() if k != "kind"):
            return None
        message_of(pred, 1 << 64)
        return {**x, "pred": pred}
    except (ValueError, TypeError):
        return None


def input_of(row, ct, proved):
    """An input by its row's bytes (None: there is no row). Without a `Contribution` its `ctid` is 32 zero bytes (§10.2)."""
    x = None if row is None else contribution_of(row)
    if x is None:
        return Input(bytes(32), None, None, False)
    return Input(x["ctid"], x["pred"], ct, proved and ct is not None and ct.ctid() == x["ctid"])


def zero(sh, k):
    """What stands for an input that was left out: at the top level, as an input is."""
    empty = [[0] * sh.ps.n for _ in sh.ps.q]
    return Ciphertext(sh, k, len(sh.ps.q), 0, empty, empty)


def messages(job, n, preds, plain=lambda x: x):
    """The bounds of §8.4 for each output, `each` in input order. `preds` has None for an input that was left out."""
    given, regs, out = [LEFT_OUT if p is None else message_of(p, n) for p in preds], {}, []
    for op, dst, *args in job["circuit"]:
        if op == "sum":
            x = LEFT_OUT
            for m in given:
                x = x.add(m)
        elif op == "input":
            x = given[args[0]]
        elif op == "drop":
            x = regs[args[0]]
        elif op == "scale":
            x = regs[args[0]].scale(args[1])
        elif op == "pmul":
            x = regs[args[0]].pmul(plain(args[1]))
        else:
            a, b = regs[args[0]], regs[args[1]]
            x = a.mul(b, n) if op == "mul" else getattr(a, op)(b)
        regs[dst] = x
    for reg, _ in job["outputs"]:
        out += given if reg == "each" else [regs[reg]]
    return out


def plain_of(sh, arg, contents):
    """The coefficients of a `Plaintext` given by its bytes, or by the name of content that has them."""
    data = contents.get(arg) if isinstance(arg, str) else arg
    if data is None or isinstance(arg, str) and arg != content_name(data):
        raise Lacks(arg)
    x = cbor.decode(data)
    if not isinstance(x, dict) or not isinstance(x.get("coeffs"), bytes):
        raise Refused("plaintext")
    m = [int.from_bytes(x["coeffs"][4 * i:4 * i + 4], "little", signed=True) for i in range(len(x["coeffs"]) // 4)]
    if plaintext_bytes(sh, m) != data:
        raise Refused("plaintext")
    return m


def evaluate(job, ref, sh, inputs, rlk=None, contents={}):
    """`he-eval` once proofs and contents are checked: the header as a record, and (ciphertext, J, signed) of each output."""
    k, ps, outs, regs = job["kid"], sh.ps, [], {}
    if not 1 <= len(inputs) <= MOST_INPUTS:
        raise Refused("inputs")
    given = [x.ct if x.ok else zero(sh, k) for x in inputs]
    good = [x.ct for x in inputs if x.ok]
    try:
        for op, dst, *args in job["circuit"]:
            if op == "sum":
                if not good:
                    raise Refused("no input counted")
                out = good[0]
                for ct in good[1:]:
                    out = add(out, ct)
            elif op == "input":
                out = given[args[0]]
            elif op == "scale":
                out = mul_scalar(regs[args[0]], args[1])
            elif op == "pmul":
                out = mul_plain(regs[args[0]], plain_of(sh, args[1], contents))
            elif op == "drop":
                out = mod_switch(regs[args[0]], args[1])
            elif op == "mul":
                out = mul(regs[args[0]], regs[args[1]], rlk)
            else:
                out = {"add": add, "sub": sub}[op](regs[args[0]], regs[args[1]])
            regs[dst] = out
        for reg, js in job["outputs"]:
            outs += [(mod_switch(x, x.level - ps.dec_level), js) for x in given] if reg == "each" else [(regs[reg], js)]
    except (KeyError, IndexError) as e:
        raise Refused("circuit") from e
    if sum(len(js) for _, js in outs) > MOST_COEFFICIENTS:
        raise Refused("coefficients")
    top, rows, result = nu_max(sh)[0], [], []
    for (ct, js), m in zip(outs, messages(job, ps.n, [x.pred if x.ok else None for x in inputs], lambda x: plain_of(sh, x, contents))):
        if ct.level != ps.dec_level:
            raise Refused("level")
        if ct.nu > top or not m.decodes(sh.t):
            raise Bound("output")
        rows.append({"ctid": ct.ctid(), "nu": ct.nu.to_bytes(16, "big"), "level": ct.level, "signed": int(m.signed), "J": js, "c0": residues_bytes(c0_at(ct, js), ct.primes)})
        result.append((ct, js, m.signed))
    bits = sum(x.ok << i for i, x in enumerate(inputs)).to_bytes(ceil_div(len(inputs), 8), "little")
    return {"v": 1, "job": ref, "kid": k, "inputs": len(inputs), "included": len(good), "inputsDigest": H("inputs", b"".join(x.ctid for x in inputs)), "bits": bits, "outputs": rows}, result


def header_digest(header): return H("header", header)
