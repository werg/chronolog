/**
 * BLAKE3 (32-byte output), plain and keyed, for the page's own thread: https://github.com/BLAKE3-team/BLAKE3-specs.
 * The hash of whatever a proof opens (docs/ENTRY_FORMAT.md); for one node of 64 bytes a library's setup costs more than the hash.
 */
const IV = Int32Array.of(0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
const CHUNK_START = 1, CHUNK_END = 2, PARENT = 4, ROOT = 8, KEYED = 16
const CHUNK = 1024

/** Which message word each of a round's 16 places takes, round after round. */
const S = new Uint8Array(7 * 16)
{
  const next = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
  for (let i = 0; i < 16; i++) S[i] = i
  for (let i = 16; i < S.length; i++) S[i] = S[i - 16 - i % 16 + next[i % 16]!]! // in the round before, the place next[i] of the row
}

const M = new Int32Array(16)

/** One step: `h` over the block in `M`, into `out` (which may be `h`). */
function step(h: Int32Array, out: Int32Array, chunk: number, length: number, flags: number): void {
  let v0 = h[0]!, v1 = h[1]!, v2 = h[2]!, v3 = h[3]!, v4 = h[4]!, v5 = h[5]!, v6 = h[6]!, v7 = h[7]!
  let v8 = 0x6a09e667 | 0, v9 = 0xbb67ae85 | 0, v10 = 0x3c6ef372 | 0, v11 = 0xa54ff53a | 0
  let v12 = chunk | 0, v13 = Math.floor(chunk / 0x1_0000_0000) | 0, v14 = length, v15 = flags
  for (let s = 0; s < 112; s += 16) {
    v0 = (v0 + v4 + M[S[s + 0]!]!) | 0; v12 ^= v0; v12 = (v12 >>> 16) | (v12 << 16); v8 = (v8 + v12) | 0; v4 ^= v8; v4 = (v4 >>> 12) | (v4 << 20)
    v0 = (v0 + v4 + M[S[s + 1]!]!) | 0; v12 ^= v0; v12 = (v12 >>> 8) | (v12 << 24); v8 = (v8 + v12) | 0; v4 ^= v8; v4 = (v4 >>> 7) | (v4 << 25)
    v1 = (v1 + v5 + M[S[s + 2]!]!) | 0; v13 ^= v1; v13 = (v13 >>> 16) | (v13 << 16); v9 = (v9 + v13) | 0; v5 ^= v9; v5 = (v5 >>> 12) | (v5 << 20)
    v1 = (v1 + v5 + M[S[s + 3]!]!) | 0; v13 ^= v1; v13 = (v13 >>> 8) | (v13 << 24); v9 = (v9 + v13) | 0; v5 ^= v9; v5 = (v5 >>> 7) | (v5 << 25)
    v2 = (v2 + v6 + M[S[s + 4]!]!) | 0; v14 ^= v2; v14 = (v14 >>> 16) | (v14 << 16); v10 = (v10 + v14) | 0; v6 ^= v10; v6 = (v6 >>> 12) | (v6 << 20)
    v2 = (v2 + v6 + M[S[s + 5]!]!) | 0; v14 ^= v2; v14 = (v14 >>> 8) | (v14 << 24); v10 = (v10 + v14) | 0; v6 ^= v10; v6 = (v6 >>> 7) | (v6 << 25)
    v3 = (v3 + v7 + M[S[s + 6]!]!) | 0; v15 ^= v3; v15 = (v15 >>> 16) | (v15 << 16); v11 = (v11 + v15) | 0; v7 ^= v11; v7 = (v7 >>> 12) | (v7 << 20)
    v3 = (v3 + v7 + M[S[s + 7]!]!) | 0; v15 ^= v3; v15 = (v15 >>> 8) | (v15 << 24); v11 = (v11 + v15) | 0; v7 ^= v11; v7 = (v7 >>> 7) | (v7 << 25)
    v0 = (v0 + v5 + M[S[s + 8]!]!) | 0; v15 ^= v0; v15 = (v15 >>> 16) | (v15 << 16); v10 = (v10 + v15) | 0; v5 ^= v10; v5 = (v5 >>> 12) | (v5 << 20)
    v0 = (v0 + v5 + M[S[s + 9]!]!) | 0; v15 ^= v0; v15 = (v15 >>> 8) | (v15 << 24); v10 = (v10 + v15) | 0; v5 ^= v10; v5 = (v5 >>> 7) | (v5 << 25)
    v1 = (v1 + v6 + M[S[s + 10]!]!) | 0; v12 ^= v1; v12 = (v12 >>> 16) | (v12 << 16); v11 = (v11 + v12) | 0; v6 ^= v11; v6 = (v6 >>> 12) | (v6 << 20)
    v1 = (v1 + v6 + M[S[s + 11]!]!) | 0; v12 ^= v1; v12 = (v12 >>> 8) | (v12 << 24); v11 = (v11 + v12) | 0; v6 ^= v11; v6 = (v6 >>> 7) | (v6 << 25)
    v2 = (v2 + v7 + M[S[s + 12]!]!) | 0; v13 ^= v2; v13 = (v13 >>> 16) | (v13 << 16); v8 = (v8 + v13) | 0; v7 ^= v8; v7 = (v7 >>> 12) | (v7 << 20)
    v2 = (v2 + v7 + M[S[s + 13]!]!) | 0; v13 ^= v2; v13 = (v13 >>> 8) | (v13 << 24); v8 = (v8 + v13) | 0; v7 ^= v8; v7 = (v7 >>> 7) | (v7 << 25)
    v3 = (v3 + v4 + M[S[s + 14]!]!) | 0; v14 ^= v3; v14 = (v14 >>> 16) | (v14 << 16); v9 = (v9 + v14) | 0; v4 ^= v9; v4 = (v4 >>> 12) | (v4 << 20)
    v3 = (v3 + v4 + M[S[s + 15]!]!) | 0; v14 ^= v3; v14 = (v14 >>> 8) | (v14 << 24); v9 = (v9 + v14) | 0; v4 ^= v9; v4 = (v4 >>> 7) | (v4 << 25)
  }
  out[0] = v0 ^ v8; out[1] = v1 ^ v9; out[2] = v2 ^ v10; out[3] = v3 ^ v11
  out[4] = v4 ^ v12; out[5] = v5 ^ v13; out[6] = v6 ^ v14; out[7] = v7 ^ v15
}

/** `length` bytes at `at` into `M`, zeros after them. */
function load(bytes: Uint8Array, at: number, length: number): void {
  if (length === 64) {
    for (let i = 0; i < 16; i++, at += 4) M[i] = bytes[at]! | bytes[at + 1]! << 8 | bytes[at + 2]! << 16 | bytes[at + 3]! << 24
    return
  }
  M.fill(0)
  for (let i = 0; i < length; i++) M[i >> 2]! |= bytes[at + i]! << (i % 4 * 8)
}

/** The value of the chunk at `at`, or, where it is the whole input, the hash. */
function chunkInto(out: Int32Array, key: Int32Array, bytes: Uint8Array, at: number, length: number, index: number, flags: number, root: number): void {
  let first = CHUNK_START, h = key
  while (length > 64) {
    load(bytes, at, 64)
    step(h, out, index, 64, flags | first)
    h = out; first = 0; at += 64; length -= 64
  }
  load(bytes, at, length)
  step(h, out, index, length, flags | first | CHUNK_END | root)
}

function pairInto(out: Int32Array, key: Int32Array, left: Int32Array, right: Int32Array, flags: number): void {
  M.set(left)
  M.set(right, 8)
  step(key, out, 0, 64, flags | PARENT)
}

const OUT = new Int32Array(8)

function hash(key: Int32Array, bytes: Uint8Array, flags: number): Uint8Array {
  if (bytes.length <= CHUNK) chunkInto(OUT, key, bytes, 0, bytes.length, 0, flags, ROOT)
  else {
    // The finished left halves, largest first; a chunk joins those as large as what it has become
    const left: Int32Array[] = []
    const chunks = Math.ceil(bytes.length / CHUNK)
    let value = new Int32Array(8)
    for (let i = 0; i < chunks; i++) {
      value = new Int32Array(8)
      chunkInto(value, key, bytes, i * CHUNK, Math.min(CHUNK, bytes.length - i * CHUNK), i, flags, 0)
      if (i === chunks - 1) break
      for (let n = i + 1; n % 2 === 0; n /= 2) pairInto(value, key, left.pop()!, value, flags)
      left.push(value)
    }
    while (left.length > 1) pairInto(value, key, left.pop()!, value, flags)
    pairInto(OUT, key, left[0]!, value, flags | ROOT)
  }
  const out = new Uint8Array(32)
  for (let i = 0; i < 32; i++) out[i] = OUT[i >> 2]! >>> (i % 4 * 8)
  return out
}

/** A key as `blake3Keyed` takes it, read once. */
export type Blake3Key = Int32Array

export function blake3Key(key: Uint8Array): Blake3Key {
  if (key.length !== 32) throw new Error('BLAKE3_KEY: a key has 32 bytes')
  return Int32Array.from({ length: 8 }, (_, i) => key[4 * i]! | key[4 * i + 1]! << 8 | key[4 * i + 2]! << 16 | key[4 * i + 3]! << 24)
}

export function blake3Sync(bytes: Uint8Array): Uint8Array { return hash(IV, bytes, 0) }
export function blake3Keyed(key: Blake3Key, bytes: Uint8Array): Uint8Array { return hash(key, bytes, KEYED) }
