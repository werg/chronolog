"""ML-KEM-768 (FIPS 203) with given seeds and coins. No library for it was at hand; test_ref.py
compares it with answers of @noble/post-quantum 0.7.1. Not constant-time: for vectors only."""
from hashlib import sha3_256, sha3_512, shake_128, shake_256

Q, N, K, ETA, DU, DV = 3329, 256, 3, 2, 10, 4


def _brv7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETA = [pow(17, _brv7(i), Q) for i in range(128)]
GAMMA = [pow(17, 2 * _brv7(i) + 1, Q) for i in range(128)]


def ntt(f):
    f, i, size = list(f), 1, 128
    while size >= 2:
        for start in range(0, N, 2 * size):
            z, i = ZETA[i], i + 1
            for j in range(start, start + size):
                t = z * f[j + size] % Q
                f[j + size], f[j] = (f[j] - t) % Q, (f[j] + t) % Q
        size //= 2
    return f


def intt(f):
    f, i, size = list(f), 127, 2
    while size <= 128:
        for start in range(0, N, 2 * size):
            z, i = ZETA[i], i - 1
            for j in range(start, start + size):
                t = f[j]
                f[j], f[j + size] = (t + f[j + size]) % Q, z * (f[j + size] - t) % Q
        size *= 2
    return [x * 3303 % Q for x in f]


def mul(f, g):
    h = []
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h += [(a0 * b0 + a1 * b1 * GAMMA[i]) % Q, (a0 * b1 + a1 * b0) % Q]
    return h


def add(*fs):
    return [sum(c) % Q for c in zip(*fs)]


def dot(u, v):
    return add(*(mul(a, b) for a, b in zip(u, v)))


def encode(d, f):
    return sum(x << (d * i) for i, x in enumerate(f)).to_bytes(32 * d, "little")


def decode(d, b):
    x, mask = int.from_bytes(b, "little"), (1 << d) - 1
    return [(x >> (d * i)) & mask for i in range(N)]


def compress(d, f):
    return [((x << d) + Q // 2) // Q % (1 << d) for x in f]


def decompress(d, f):
    return [(x * Q + (1 << (d - 1))) >> d for x in f]


def sample_ntt(seed):
    data, out, at = shake_128(seed).digest(168 * 8), [], 0
    while len(out) < N:
        if at + 3 > len(data):
            data = shake_128(seed).digest(2 * len(data))
        a, b, c = data[at:at + 3]
        at += 3
        for x in (a + 256 * (b % 16), b // 16 + 16 * c):
            if x < Q and len(out) < N:
                out.append(x)
    return out


def cbd(seed, nonce):
    x = int.from_bytes(shake_256(seed + bytes([nonce])).digest(64 * ETA), "little")
    return [(((x >> 4 * i) & 3).bit_count() - ((x >> (4 * i + 2)) & 3).bit_count()) % Q for i in range(N)]


def _matrix(rho):
    return [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


def keygen(seed):
    """(ek, dk) from the 64 bytes d || z."""
    d, z = seed[:32], seed[32:]
    g = sha3_512(d + bytes([K])).digest()
    rho, sigma = g[:32], g[32:]
    a = _matrix(rho)
    s = [ntt(cbd(sigma, i)) for i in range(K)]
    e = [ntt(cbd(sigma, K + i)) for i in range(K)]
    t = [add(dot(a[i], s), e[i]) for i in range(K)]
    ek = b"".join(encode(12, x) for x in t) + rho
    return ek, b"".join(encode(12, x) for x in s) + ek + sha3_256(ek).digest() + z


def _encrypt(ek, m, r):
    t = [decode(12, ek[384 * i:384 * (i + 1)]) for i in range(K)]
    a = _matrix(ek[384 * K:])
    y = [ntt(cbd(r, i)) for i in range(K)]
    u = [add(intt(dot([a[j][i] for j in range(K)], y)), cbd(r, K + i)) for i in range(K)]
    v = add(intt(dot(t, y)), cbd(r, 2 * K), decompress(1, decode(1, m)))
    return b"".join(encode(DU, compress(DU, x)) for x in u) + encode(DV, compress(DV, v))


def encaps(ek, coins):
    """Encaps_internal: (ciphertext, shared secret)."""
    if len(ek) != 1184 or any(x >= Q for i in range(K) for x in decode(12, ek[384 * i:384 * (i + 1)])):
        raise ValueError("not an encapsulation key")
    g = sha3_512(coins + sha3_256(ek).digest()).digest()
    return _encrypt(ek, coins, g[32:]), g[:32]


def decaps(dk, ct):
    if len(ct) != 1088:
        raise ValueError("not a ciphertext")
    s = [decode(12, dk[384 * i:384 * (i + 1)]) for i in range(K)]
    ek, h, z = dk[384 * K:768 * K + 32], dk[768 * K + 32:768 * K + 64], dk[768 * K + 64:]
    u = [decompress(DU, decode(DU, ct[32 * DU * i:32 * DU * (i + 1)])) for i in range(K)]
    v = decompress(DV, decode(DV, ct[32 * DU * K:]))
    w = intt(dot(s, [ntt(x) for x in u]))
    m = encode(1, compress(1, [(a - b) % Q for a, b in zip(v, w)]))
    g = sha3_512(m + h).digest()
    return g[:32] if _encrypt(ek, m, g[32:]) == ct else shake_256(z + ct).digest(32)
