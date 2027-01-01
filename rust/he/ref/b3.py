"""BLAKE3 (hash, keyed hash, both as extendable output), from the BLAKE3 paper.
Checked by test_ref.py against the official vectors in blake3_test_vectors.json."""
import struct

IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
CHUNK_START, CHUNK_END, PARENT, ROOT, KEYED = 1, 2, 4, 8, 16
M32 = 0xFFFFFFFF


def _make_compress():
    """The seven rounds written out, since a loop over lists is several times slower in Python."""
    out = ["def compress(h, m, t, n, flags):",
           " " + ",".join(f"m{i}" for i in range(16)) + " = m",
           " v0,v1,v2,v3,v4,v5,v6,v7 = h",
           f" v8,v9,v10,v11 = {IV[:4]}",
           " v12, v13, v14, v15 = t & 0xFFFFFFFF, t >> 32, n, flags"]

    def g(a, b, c, d, x, y):
        for r1, r2, w in ((16, 12, x), (8, 7, y)):
            out.append(f" v{a} = (v{a} + v{b} + m{w}) & 0xFFFFFFFF; v{d} ^= v{a}; v{d} = (v{d} >> {r1} | v{d} << {32 - r1}) & 0xFFFFFFFF")
            out.append(f" v{c} = (v{c} + v{d}) & 0xFFFFFFFF; v{b} ^= v{c}; v{b} = (v{b} >> {r2} | v{b} << {32 - r2}) & 0xFFFFFFFF")

    s = list(range(16))
    for _ in range(7):
        g(0, 4, 8, 12, s[0], s[1]); g(1, 5, 9, 13, s[2], s[3]); g(2, 6, 10, 14, s[4], s[5]); g(3, 7, 11, 15, s[6], s[7])
        g(0, 5, 10, 15, s[8], s[9]); g(1, 6, 11, 12, s[10], s[11]); g(2, 7, 8, 13, s[12], s[13]); g(3, 4, 9, 14, s[14], s[15])
        s = [s[p] for p in PERM]
    out.append(" return (" + ",".join(f"v{i} ^ v{i + 8}" for i in range(8)) + "," + ",".join(f"v{i + 8} ^ h[{i}]" for i in range(8)) + ")")
    scope = {}
    exec("\n".join(out), scope)
    return scope["compress"]


compress = _make_compress()


def _words(block):
    return struct.unpack("<16I", block.ljust(64, b"\0"))


def _chunk(key, flags, data, counter):
    """The last compression of a chunk, not yet run: (h, m, counter, n, flags)."""
    h = key
    last = max(0, (len(data) - 1) // 64)
    for i in range(last):
        h = compress(h, _words(data[64 * i:64 * i + 64]), counter, 64, flags | (CHUNK_START if i == 0 else 0))[:8]
    block = data[64 * last:]
    return h, _words(block), counter, len(block), flags | CHUNK_END | (CHUNK_START if last == 0 else 0)


def _node(key, flags, data, counter):
    if len(data) <= 1024:
        return _chunk(key, flags, data, counter)
    chunks = (len(data) + 1023) // 1024
    left = 1 << ((chunks - 1).bit_length() - 1)          # the largest power of two below the number of chunks
    a = compress(*_node(key, flags, data[:1024 * left], counter))[:8]
    b = compress(*_node(key, flags, data[1024 * left:], counter + left))[:8]
    return key, a + b, 0, 64, flags | PARENT


class Xof:
    """The output of one BLAKE3 call, read in order."""

    def __init__(self, data, key=None):
        words, flags = (IV, 0) if key is None else (struct.unpack("<8I", key), KEYED)
        h, m, _, n, f = _node(words, flags, bytes(data), 0)
        self._root = (h, m, n, f | ROOT)
        self._block, self._buf, self._at = 0, b"", 0
        self.consumed = 0                                # how many bytes were read so far

    def read(self, count):
        left = len(self._buf) - self._at
        if left < count:
            h, m, n, f = self._root
            need = (count - left + 63) // 64
            more = [struct.pack("<16I", *compress(h, m, self._block + i, n, f)) for i in range(need)]
            self._buf, self._at = self._buf[self._at:] + b"".join(more), 0
            self._block += need
        out = self._buf[self._at:self._at + count]
        self._at += count
        self.consumed += count
        return out


def blake3(data, key=None, length=32):
    return Xof(data, key).read(length)
