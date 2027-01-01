"""Chronolog's canonical CBOR, as far as the records need it: shortest heads, definite lengths, map
keys by length of their encoding and then by bytes, no floats and no tags."""


def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << 8 * size:
            return bytes([major << 5 | info]) + n.to_bytes(size, "big")
    raise ValueError("integer outside u64")


def encode(x):
    if x is None:
        return b"\xf6"
    if x is True or x is False:
        return b"\xf5" if x else b"\xf4"
    if isinstance(x, int):
        return _head(0, x) if x >= 0 else _head(1, -1 - x)
    if isinstance(x, bytes):
        return _head(2, len(x)) + x
    if isinstance(x, str):
        b = x.encode()
        return _head(3, len(b)) + b
    if isinstance(x, (list, tuple)):
        return _head(4, len(x)) + b"".join(map(encode, x))
    if isinstance(x, dict):
        pairs = sorted(((encode(k), encode(v)) for k, v in x.items()), key=lambda p: (len(p[0]), p[0]))
        return _head(5, len(x)) + b"".join(k + v for k, v in pairs)
    raise TypeError(type(x))


def decode(b):
    """Strict: what is not canonical is refused, since encoding it again gives other bytes."""
    def item(at):
        major, info = b[at] >> 5, b[at] & 31
        at += 1
        if major == 7:
            return {20: False, 21: True, 22: None}[info], at
        if info < 24:
            n = info
        elif info < 28:
            size = 1 << info - 24
            n, at = int.from_bytes(b[at:at + size], "big"), at + size
        else:
            raise ValueError("indefinite or reserved length")
        if major == 0:
            return n, at
        if major == 1:
            return -1 - n, at
        if major in (2, 3):
            if at + n > len(b):
                raise ValueError("truncated")
            raw = b[at:at + n]
            return (raw if major == 2 else raw.decode()), at + n
        if major == 4:
            out = []
            for _ in range(n):
                x, at = item(at)
                out.append(x)
            return out, at
        if major == 5:
            out = {}
            for _ in range(n):
                k, at = item(at)
                out[k], at = item(at)
            return out, at
        raise ValueError("tags are not allowed")

    try:
        x, end = item(0)
    except (IndexError, KeyError) as e:
        raise ValueError("malformed") from e
    if end != len(b) or encode(x) != b:
        raise ValueError("not canonical")
    return x
