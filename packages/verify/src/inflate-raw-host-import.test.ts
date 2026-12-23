/**
 * Layer 3: the guest-visible `chronolog_proc.inflate_raw` host import of `wasi-proc-v3`.
 *
 * A guest reads `[outCap u32 LE][raw deflate stream]` from stdin, calls `inflate_raw`, and prints
 * the return value, `last_out_len`, the SHA-256 of the bytes copied into its buffer and the first
 * 8 KiB of those bytes in hex. The test compares that output with:
 *
 * - `node:zlib` `inflateRawSync` with `maxOutputLength` at the import's 16 MiB limit, an
 *   independent decoder, for valid streams and for every malformed stream zlib accepts;
 * - a direct call of `inflateRawBounded`, the decoder the import runs, for malformed streams zlib
 *   refuses (fflate accepts some of them on purpose, so that every host answers alike);
 * - the same guest run by the portable executor and by a jet-supplied engine (`runWithEngine`),
 *   with the registry auditing every candidate against the portable executor.
 */
import { createHash } from 'node:crypto'
import { constants as zlibConstants, deflateRawSync, inflateRawSync } from 'node:zlib'
import binaryen from 'binaryen'
import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { ZERO_USAGE } from '@chronolog/kernel'
import {
  executeWasiProcV3,
  WASI_PROC_V3_DESCRIPTOR_FORMAT,
  WASI_PROC_V3_PROFILE,
  type WasiProcV3Descriptor,
  type WasiProcV3JetInput,
} from '@chronolog/materializer'
import { JetRegistry } from '@chronolog/peer-session'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, deflateRawDeterministic, inflateRawBounded, MemoryBytesStore } from '@chronolog/records'

/** `MAX_COMPRESS_BYTES` in `wasi-proc-v3.ts`: the most plain bytes `inflate_raw` returns. */
const LIMIT = 16 * 1024 * 1024
/** Bytes the guest dumps in hex: the whole output must stay under canonical JSON's 64 KiB bound. */
const HEX_BYTES = 8 * 1024

// Memory: 16 hex digits at 16, the printed header at 64..146, write iovecs at 160, stdin at
// 0x10000, the inflate buffer at 0x300000 (at most 17 MiB) and the hex dump at 0x1400000.
const GUEST_WAT = `(module
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "inflate_raw" (func $inflate (param i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "last_out_len" (func $last_len (result i32)))
  (import "chronolog_proc" "sha256" (func $sha256 (param i32 i32 i32) (result i32)))
  (memory (export "memory") 330 330)
  (data (i32.const 16) "0123456789abcdef")
  (func $hex8 (param $v i32) (param $dst i32) (local $i i32)
    (loop $digit
      (i32.store8 (i32.add (local.get $dst) (local.get $i))
        (i32.load8_u (i32.add (i32.const 16)
          (i32.and (i32.shr_u (local.get $v) (i32.sub (i32.const 28) (i32.shl (local.get $i) (i32.const 2))))
            (i32.const 15)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $digit (i32.lt_u (local.get $i) (i32.const 8)))))
  (func (export "_start")
    (local $total i32) (local $n i32) (local $cap i32) (local $ret i32) (local $copied i32)
    (local $hexLen i32) (local $i i32) (local $b i32)
    (block $eof
      (loop $read
        (i32.store (i32.const 0) (i32.add (i32.const 0x10000) (local.get $total)))
        (i32.store (i32.const 4) (i32.sub (i32.const 0x2f0000) (local.get $total)))
        (if (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)) (then (unreachable)))
        (local.set $n (i32.load (i32.const 8)))
        (br_if $eof (i32.eqz (local.get $n)))
        (local.set $total (i32.add (local.get $total) (local.get $n)))
        (br $read)))
    (if (i32.lt_u (local.get $total) (i32.const 4)) (then (unreachable)))
    (local.set $cap (i32.load (i32.const 0x10000)))
    (if (i32.gt_u (local.get $cap) (i32.const 0x1100000)) (then (local.set $cap (i32.const 0x1100000))))
    (local.set $ret (call $inflate (i32.const 0x10004) (i32.sub (local.get $total) (i32.const 4))
      (i32.const 0x300000) (local.get $cap)))
    (local.set $copied (select (i32.const 0)
      (select (local.get $ret) (local.get $cap) (i32.lt_u (local.get $ret) (local.get $cap)))
      (i32.lt_s (local.get $ret) (i32.const 0))))
    (call $hex8 (local.get $ret) (i32.const 64))
    (i32.store8 (i32.const 72) (i32.const 58))
    (call $hex8 (call $last_len) (i32.const 73))
    (i32.store8 (i32.const 81) (i32.const 58))
    (drop (call $sha256 (i32.const 0x300000) (local.get $copied) (i32.const 82)))
    (i32.store8 (i32.const 146) (i32.const 58))
    (local.set $hexLen (select (local.get $copied) (i32.const ${HEX_BYTES})
      (i32.lt_u (local.get $copied) (i32.const ${HEX_BYTES}))))
    (block $dumped
      (loop $dump
        (br_if $dumped (i32.ge_u (local.get $i) (local.get $hexLen)))
        (local.set $b (i32.load8_u (i32.add (i32.const 0x300000) (local.get $i))))
        (i32.store8 (i32.add (i32.const 0x1400000) (i32.shl (local.get $i) (i32.const 1)))
          (i32.load8_u (i32.add (i32.const 16) (i32.shr_u (local.get $b) (i32.const 4)))))
        (i32.store8 (i32.add (i32.const 0x1400001) (i32.shl (local.get $i) (i32.const 1)))
          (i32.load8_u (i32.add (i32.const 16) (i32.and (local.get $b) (i32.const 15)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $dump)))
    (i32.store (i32.const 160) (i32.const 64))
    (i32.store (i32.const 164) (i32.const 83))
    (i32.store (i32.const 168) (i32.const 0x1400000))
    (i32.store (i32.const 172) (i32.shl (local.get $hexLen) (i32.const 1)))
    (if (call $fd_write (i32.const 1) (i32.const 160) (i32.const 2) (i32.const 8)) (then (unreachable)))))`

function wasmFromWat(wat: string): Uint8Array {
  const m = binaryen.parseText(wat)
  try {
    return m.emitBinary()
  } finally {
    m.dispose()
  }
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('hex')
const hex8 = (value: number): string => (value >>> 0).toString(16).padStart(8, '0')
const sha256Hex = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')

/** What the guest prints when `inflate_raw` returns `plain` (or -1 for `null`) into `cap` bytes. */
function expectedStdout(plain: Uint8Array | null, cap: number): string {
  if (plain === null) return `${hex8(-1)}:${hex8(0)}:${sha256Hex(new Uint8Array(0))}:`
  const copied = plain.subarray(0, Math.min(plain.byteLength, cap))
  return `${hex8(plain.byteLength)}:${hex8(plain.byteLength)}:${sha256Hex(copied)}:${hex(copied.subarray(0, HEX_BYTES))}`
}

/** Independent decoder: native zlib bounded at the import's limit, `null` when it refuses. */
function zlibOracle(stream: Uint8Array): Uint8Array | null {
  try {
    const out = inflateRawSync(stream, { maxOutputLength: LIMIT })
    return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
  } catch {
    return null
  }
}

/** The import's own decoder called directly, `null` when it throws. */
function directCall(stream: Uint8Array): Uint8Array | null {
  try {
    return inflateRawBounded(stream, LIMIT)
  } catch {
    return null
  }
}

function stdinFor(stream: Uint8Array, cap: number): string {
  const stdin = new Uint8Array(4 + stream.byteLength)
  new DataView(stdin.buffer).setUint32(0, cap, true)
  stdin.set(stream, 4)
  return Buffer.from(stdin).toString('base64')
}

interface Harness {
  readonly cas: ContentAddressedStore
  readonly descriptor: WasiProcV3Descriptor
  readonly registry: JetRegistry
  engineRuns: number
}

async function harness(): Promise<Harness> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(wasmFromWat(GUEST_WAT), [], 'public')
  const registry = new JetRegistry({ auditSampleRate: 1 })
  const h: Harness = {
    cas, registry, engineRuns: 0,
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(hash),
      maxMemoryBytes: 24 * 1024 * 1024, maxFuel: 2_000_000,
    },
  }
  // A locally supplied engine: the same host imports, a separately compiled module.
  registry.register<WasiProcV3JetInput, undefined, unknown>({
    jetId: 'inflate-raw-engine', version: '1', programHash: hash, profileId: WASI_PROC_V3_PROFILE,
    async invoke({ runWithEngine }) {
      const value = await runWithEngine((bytes, imports) => {
        h.engineRuns++
        return new WebAssembly.Instance(new WebAssembly.Module(bytes as Uint8Array<ArrayBuffer>), imports)
      })
      return { value, usage: ZERO_USAGE, maxCallDepth: 0 }
    },
  })
  return h
}

/** Run the guest on both execution paths, require identical results, and return its stdout. */
async function guestStdout(h: Harness, stream: Uint8Array, cap: number): Promise<string> {
  const run = (jetRegistry?: JetRegistry) => executeWasiProcV3({
    cas: h.cas, partition: 'public', context: {}, descriptor: h.descriptor,
    inputs: { stdinBase64: stdinFor(stream, cap) },
    ...(jetRegistry === undefined ? {} : { jetRegistry }),
  })
  const portable = await run()
  expect(portable.output).toMatchObject({ exitCode: 0, stderr: '' })
  expect(portable.reads.pure).toBe(true)
  const before = { engineRuns: h.engineRuns, audits: h.registry.diagnostics().audits }
  const engine = await run(h.registry)
  // The jet engine ran, its candidate was audited against the portable executor, and it agreed.
  expect(h.engineRuns).toBe(before.engineRuns + 1)
  expect(h.registry.diagnostics().audits).toBe(before.audits + 1)
  expect(h.registry.divergences()).toEqual([])
  expect(h.registry.isQuarantined('inflate-raw-engine')).toBe(false)
  expect(canonicalJson(engine as unknown as JsonValue)).toBe(canonicalJson(portable as unknown as JsonValue))
  return (portable.output as { readonly stdout: string }).stdout
}

/** Plain bytes with long runs, short repeats and noise, so every block type and match length occurs. */
const plainBytes = fc.oneof(
  fc.uint8Array({ maxLength: 4096 }),
  fc.tuple(fc.uint8Array({ minLength: 1, maxLength: 24 }), fc.integer({ min: 1, max: 400 }))
    .map(([unit, times]) => Uint8Array.from({ length: unit.length * times }, (_, i) => unit[i % unit.length]!)),
  fc.array(fc.tuple(fc.nat(255), fc.integer({ min: 1, max: 2000 })), { maxLength: 12 })
    .map(runs => Uint8Array.from(runs.flatMap(([byte, length]) => Array<number>(length).fill(byte)))),
)

type Encoder = (plain: Uint8Array) => Uint8Array
const encoder: fc.Arbitrary<Encoder> = fc.oneof(
  fc.record({ level: fc.integer({ min: 0, max: 9 }), strategy: fc.integer({ min: 0, max: 4 }) })
    .map(options => (plain: Uint8Array) => new Uint8Array(deflateRawSync(plain, options))),
  fc.integer({ min: 0, max: 9 })
    .map(level => (plain: Uint8Array) => deflateRawDeterministic(plain, level as 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9)),
  // Two independently encoded halves: a byte-aligned non-final run (Z_SYNC_FLUSH) then a final one.
  fc.nat().map(split => (plain: Uint8Array) => {
    const at = plain.byteLength === 0 ? 0 : split % (plain.byteLength + 1)
    const head = deflateRawSync(plain.subarray(0, at), { finishFlush: zlibConstants.Z_SYNC_FLUSH })
    return new Uint8Array(Buffer.concat([head, deflateRawSync(plain.subarray(at))]))
  }),
)

type Damage =
  | { readonly kind: 'truncate'; readonly at: number }
  | { readonly kind: 'flip'; readonly bits: readonly (readonly [number, number])[] }
  | { readonly kind: 'set'; readonly at: number; readonly value: number }
  | { readonly kind: 'noise'; readonly bytes: Uint8Array }
const damage: fc.Arbitrary<Damage> = fc.oneof(
  fc.record({ kind: fc.constant('truncate' as const), at: fc.nat() }),
  fc.record({ kind: fc.constant('flip' as const), bits: fc.array(fc.tuple(fc.nat(), fc.nat(7)), { minLength: 1, maxLength: 3 }) }),
  fc.record({ kind: fc.constant('set' as const), at: fc.nat(), value: fc.nat(255) }),
  fc.record({ kind: fc.constant('noise' as const), bytes: fc.uint8Array({ maxLength: 48 }) }),
)

function applyDamage(stream: Uint8Array, d: Damage): Uint8Array {
  if (d.kind === 'noise') return d.bytes
  if (d.kind === 'truncate') return stream.subarray(0, d.at % Math.max(1, stream.byteLength))
  const out = stream.slice()
  if (out.byteLength === 0) return out
  if (d.kind === 'set') out[d.at % out.byteLength] = d.value
  else for (const [at, bit] of d.bits) out[at % out.byteLength]! ^= 1 << bit
  return out
}

describe('Layer 3 — chronolog_proc.inflate_raw as a guest sees it', () => {
  it('returns what node:zlib decodes for valid streams, on every execution path', async () => {
    const h = await harness()
    await fc.assert(fc.asyncProperty(plainBytes, encoder, fc.nat(), async (plain, encode, capSeed) => {
      const stream = encode(plain)
      expect(zlibOracle(stream)).toEqual(plain)
      const cap = capSeed % (plain.byteLength + 17)
      expect(await guestStdout(h, stream, cap)).toBe(expectedStdout(zlibOracle(stream), cap))
    }), { numRuns: 150 })
  }, 120_000)

  it('rejects or decodes malformed streams exactly as the direct decoder does, and as zlib wherever zlib accepts', async () => {
    const h = await harness()
    let zlibAccepted = 0, zlibRefused = 0
    await fc.assert(fc.asyncProperty(plainBytes, encoder, damage, fc.nat(), async (plain, encode, d, capSeed) => {
      const stream = applyDamage(encode(plain), d)
      const direct = directCall(stream)
      const oracle = zlibOracle(stream)
      // Wherever the independent decoder accepts, the import must give the same bytes.
      if (oracle !== null) {
        zlibAccepted++
        expect(direct).toEqual(oracle)
      } else {
        zlibRefused++
      }
      const cap = capSeed % ((direct?.byteLength ?? 0) + 17)
      expect(await guestStdout(h, stream, cap)).toBe(expectedStdout(direct, cap))
    }), { numRuns: 300 })
    expect(zlibAccepted).toBeGreaterThan(0)
    expect(zlibRefused).toBeGreaterThan(0)
  }, 180_000)

  it('refuses every stream past the 16 MiB limit and accepts one that ends exactly on it', async () => {
    const h = await harness()
    const zeros = new Uint8Array(LIMIT + 64)
    const abc = Uint8Array.of(0x61, 0x62, 0x63)
    const storedAbc = Uint8Array.of(0x01, 0x03, 0x00, 0xfc, 0xff, ...abc)
    // Zeros in byte-aligned non-final blocks, then a final stored block of "abc". The output
    // buffer holds LIMIT + 1 bytes; after LIMIT - 1 or more zeros the stored block's copy overruns
    // it, which the decoder reports as its own RangeError unless the import normalizes it.
    const zerosThenStored = (count: number) => new Uint8Array(Buffer.concat([
      deflateRawSync(zeros.subarray(0, count), { level: 9, finishFlush: zlibConstants.Z_SYNC_FLUSH }), storedAbc,
    ]))
    // `tail` is the end of the expected plain bytes, or null when the stream exceeds the limit.
    const cases: { readonly name: string; readonly stream: Uint8Array; readonly tail: Uint8Array | null }[] = [
      { name: 'zeros at the limit', stream: deflateRawSync(zeros.subarray(0, LIMIT), { level: 9 }), tail: new Uint8Array(4096) },
      { name: 'zeros one past the limit', stream: deflateRawDeterministic(zeros.subarray(0, LIMIT + 1), 9), tail: null },
      { name: 'zeros 64 past the limit', stream: deflateRawSync(zeros, { level: 1 }), tail: null },
      { name: 'stored block ending on the limit', stream: zerosThenStored(LIMIT - 3), tail: abc },
      { name: 'stored block filling the spare byte', stream: zerosThenStored(LIMIT - 2), tail: null },
      { name: 'stored block overrunning the buffer', stream: zerosThenStored(LIMIT - 1), tail: null },
      { name: 'stored block starting on the spare byte', stream: zerosThenStored(LIMIT), tail: null },
    ]
    for (const c of cases) {
      const oracle = zlibOracle(c.stream)
      if (c.tail === null) {
        expect(oracle, c.name).toBeNull()
        // zlib refuses for size, not as a corrupt stream: unbounded, it decodes the whole stream.
        expect(inflateRawSync(c.stream).byteLength, c.name).toBeGreaterThan(LIMIT)
        expect(() => inflateRawBounded(c.stream, LIMIT), c.name).toThrow(/^INFLATE_MAX_BYTES_EXCEEDED$/u)
      } else {
        expect(oracle?.byteLength, c.name).toBe(LIMIT)
        expect(oracle!.subarray(LIMIT - c.tail.byteLength), c.name).toEqual(c.tail)
      }
      for (const cap of [64, LIMIT + 16]) {
        expect(await guestStdout(h, c.stream, cap), `${c.name}, cap ${cap}`).toBe(expectedStdout(oracle, cap))
      }
    }
  }, 180_000)

  it('pins the streams on which fflate and native zlib disagree to one answer', async () => {
    const h = await harness()
    const abc = Uint8Array.of(0x61, 0x62, 0x63)
    // NLEN is not ~LEN: zlib refuses, the import decodes it, as fflate does on every host.
    const badNlen = Uint8Array.of(0x01, 0x03, 0x00, 0x00, 0x00, ...abc)
    expect(zlibOracle(badNlen)).toBeNull()
    expect(await guestStdout(h, badNlen, 8)).toBe(expectedStdout(abc, 8))
    // Refused by both decoders: an empty stream, a reserved block type, a stored block cut short.
    for (const stream of [new Uint8Array(0), Uint8Array.of(0x07, 0x00), Uint8Array.of(0x01, 0x03, 0x00, 0xfc, 0xff, 0x61, 0x62)]) {
      expect(zlibOracle(stream)).toBeNull()
      expect(directCall(stream)).toBeNull()
      expect(await guestStdout(h, stream, 8)).toBe(expectedStdout(null, 8))
    }
  })
})
