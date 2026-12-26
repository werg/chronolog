/**
 * Zero-knowledge Plonky3 BLAKE3 STARK prover and verifier for Chronolog seats and keyless ZK pseudonyms.
 *
 * Matches `@chronolog/crypto` (`memberChanging`, `memberLasting`, `memberCommitment`, `memberTag`) and
 * `@chronolog/state-tree` (`seats` list layout) byte-for-byte.
 *
 * Works in Node, Browsers, and Workers over one zero-filesystem WASI WebAssembly module (`assets/zk-seat.wasm`).
 */
import { encodeUnnamed, MINUTE, NO_END, type UnnamedSeat } from '@chronolog/authority/seats'
import { compileWasm, concatBytes, instantiateWasmAsync, sha256Sync, utf8 } from '@chronolog/canonical'
import { memberLasting, memberTag } from '@chronolog/crypto'
import { extractSeatsListWitness, scopeOf, seatsMerkleSummary, Tree, type SeatsListWitness } from '@chronolog/state-tree'

export const STATEMENT_BYTES = 171
export const NOT_ASKED = 0xffff_ffff

/** What `zk-seat.wasm` exports. */
interface ZkSeatExports {
  readonly memory: WebAssembly.Memory
  _initialize?(): void
  shown_room(size: number): number
  shown_at(): number
  shown_prove(): number
  shown_check(): number
}

export interface ZkSeatRuntime {
  readonly statementBytes: number
  proveRaw(statement: Uint8Array, secret: Uint8Array): Uint8Array
  checkRaw(statement: Uint8Array, proof: Uint8Array): boolean
  memoryBytes(): number
}

function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4)
  new DataView(b.buffer).setUint32(0, n >>> 0, true)
  return b
}

function u64le(n: bigint | number): Uint8Array {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setBigUint64(0, typeof n === 'bigint' ? n : BigInt(n), true)
  return b
}

export { extractSeatsListWitness, seatsMerkleSummary, type SeatsListWitness }

/** Canonical scope hash for a ZK facet/pseudonym in a given place and slot index `i`. */
export function facetScopeHash(rollLogId: string, place: string, facetSlot: number): Uint8Array {
  if (!Number.isInteger(facetSlot) || facetSlot < 0) throw new Error('ZK_SEAT: invalid facetSlot')
  return scopeOf({ log: rollLogId, asker: place, question: `facet/${facetSlot}` })
}

/** Canonical purpose hash bound into the Plonky3 Fiat-Shamir transcript for a facet action. */
export interface FacetPurposeFields {
  readonly action: 'bind_device' | 'revoke_device' | 'sign_in' | 'vote' | 'allowance'
  readonly place: string
  readonly facetSlot: number
  readonly devicePublicKeyHash: string
  readonly capsHash: string
  readonly seasonEndMs: number
  readonly targetDeviceKeyHash?: string
  readonly challengeNonce?: string
}

export function facetPurposeHash(fields: FacetPurposeFields): Uint8Array {
  const tree = Tree.of({
    v: 'chronolog/facet-purpose/v1',
    action: fields.action,
    place: fields.place,
    facetSlot: fields.facetSlot,
    devicePublicKeyHash: fields.devicePublicKeyHash,
    capsHash: fields.capsHash,
    seasonEndMs: fields.seasonEndMs,
    targetDeviceKeyHash: fields.targetDeviceKeyHash ?? null,
    challengeNonce: fields.challengeNonce ?? null,
  })
  try { return tree.root } finally { tree.release() }
}

/** Deterministic RFC 9562 UUIDv8 derived from a 32-byte ZK pseudonym mark (for Postgres `namlu.person` / `nml_owner`). */
export function markToUuid(mark: Uint8Array): string {
  if (mark.length !== 32) throw new Error('ZK_SEAT: mark must be 32 bytes')
  const h = sha256Sync(concatBytes(utf8('chronolog/zk-mark-uuid/v1'), mark)).slice(0, 16)
  h[6] = (h[6]! & 0x0f) | 0x80 // version 8
  h[8] = (h[8]! & 0x3f) | 0x80 // RFC 4122 variant
  const hex = Array.from(h, b => b.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`
}

export interface SeatStatementInput {
  readonly mode: 'changing' | 'lasting'
  readonly depth: number
  readonly seatsRoot: Uint8Array
  readonly mark: Uint8Array
  readonly scope: Uint8Array
  readonly cohortsMask: bigint
  readonly validAtMinute: number
  readonly secretBeforeMinute?: number
  readonly memberSinceMaxMinute?: number
  readonly purpose: Uint8Array
}

export function encodeSeatStatement(input: SeatStatementInput): Uint8Array {
  if (input.seatsRoot.length !== 32) throw new Error('ZK_SEAT: seatsRoot must be 32 bytes')
  if (input.mark.length !== 32) throw new Error('ZK_SEAT: mark must be 32 bytes')
  if (input.scope.length !== 32) throw new Error('ZK_SEAT: scope must be 32 bytes')
  if (input.purpose.length !== 32) throw new Error('ZK_SEAT: purpose must be 32 bytes')
  if (input.depth < 1 || input.depth > 32) throw new Error('ZK_SEAT: depth must be 1..32')
  const kind = input.mode === 'lasting' ? 3 : 0
  return concatBytes(
    new Uint8Array([kind, input.depth, 0]),
    input.seatsRoot,
    input.mark,
    input.scope,
    u64le(input.cohortsMask),
    u32le(input.validAtMinute),
    u32le(input.secretBeforeMinute ?? NOT_ASKED),
    u32le(input.memberSinceMaxMinute ?? NOT_ASKED),
    new Uint8Array(12), // least = 0
    u32le(0), // kind = 0
    u32le(0), // to = 0
    input.purpose,
  )
}

export interface ProveSeatInput {
  readonly mode: 'changing' | 'lasting'
  readonly seat: number
  readonly unnamed: UnnamedSeat | Uint8Array
  readonly listWitness: SeatsListWitness
  readonly changingSecret: Uint8Array
  readonly lastingSecret: Uint8Array
  readonly scope: Uint8Array
  readonly cohortsMask: bigint
  readonly validAtMinute: number
  readonly secretBeforeMinute?: number
  readonly memberSinceMaxMinute?: number
  readonly purpose: Uint8Array
}

export interface ZkSeatProofBundle {
  readonly mode: 'changing' | 'lasting'
  readonly depth: number
  readonly seatsRoot: Uint8Array
  readonly mark: Uint8Array
  readonly scope: Uint8Array
  readonly cohortsMask: bigint
  readonly validAtMinute: number
  readonly secretBeforeMinute: number
  readonly memberSinceMaxMinute: number
  readonly purpose: Uint8Array
  readonly proof: Uint8Array
}

let installedModule: WebAssembly.Module | null = null
let cachedRuntime: Promise<ZkSeatRuntime> | null = null

export function installZkSeatWasm(module: WebAssembly.Module): void {
  installedModule = module
  cachedRuntime = null
}

function isWasmBinary(bytes: Uint8Array): boolean {
  return bytes.length >= 4 && bytes[0] === 0x00 && bytes[1] === 0x61 && bytes[2] === 0x73 && bytes[3] === 0x6d
}

async function defaultWasmSource(): Promise<WebAssembly.Module | Uint8Array> {
  if (installedModule) return installedModule
  const candidates = [
    new URL('./wasm/zk-seat.wasm', import.meta.url),
    new URL('../wasm/zk-seat.wasm', import.meta.url),
    new URL('../assets/zk-seat.wasm', import.meta.url),
  ]
  if (candidates[0]!.protocol === 'file:') {
    const fs = await import('node:fs/promises')
    let lastErr: unknown
    for (const url of candidates) {
      try {
        const bytes = new Uint8Array(await fs.readFile(url))
        if (isWasmBinary(bytes)) return bytes
      } catch (err) {
        lastErr = err
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error('ZK_SEAT_WASM: failed to locate zk-seat.wasm')
  }
  let lastErr: unknown
  for (const url of candidates) {
    try {
      const res = await fetch(url)
      if (!res.ok) continue
      const bytes = new Uint8Array(await res.arrayBuffer())
      if (isWasmBinary(bytes)) return bytes
    } catch (err) {
      lastErr = err
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error('ZK_SEAT_WASM: failed to fetch zk-seat.wasm')
}

const WASI_ENOSYS = 52

export async function loadZkSeat(source?: WebAssembly.Module | Uint8Array | ArrayBuffer): Promise<ZkSeatRuntime> {
  if (source === undefined && cachedRuntime) return cachedRuntime
  const load = async (): Promise<ZkSeatRuntime> => {
    const raw = source ?? await defaultWasmSource()
    const mod = raw instanceof Uint8Array
      ? await compileWasm(raw, 'zk-seat')
      : raw instanceof ArrayBuffer
        ? await compileWasm(new Uint8Array(raw), 'zk-seat')
        : raw

    const mem: { current: WebAssembly.Memory | null } = { current: null }
    const view = (): DataView => new DataView(mem.current!.buffer)
    const wasi: Record<string, (...args: number[]) => number | void> = {
      random_get(at: number, size: number): number {
        for (let i = 0; i < size; i += 65536) {
          crypto.getRandomValues(new Uint8Array(mem.current!.buffer, at + i, Math.min(65536, size - i)))
        }
        return 0
      },
      environ_sizes_get(count: number, size: number): number {
        view().setUint32(count, 0, true)
        view().setUint32(size, 0, true)
        return 0
      },
      environ_get: () => 0,
      clock_time_get(_id: number, _prec: number, at: number): number {
        view().setBigUint64(at, BigInt(Math.round(performance.now() * 1e6)), true)
        return 0
      },
      fd_write(_fd: number, vectors: number, count: number, written: number): number {
        let size = 0
        for (let i = 0; i < count; i++) {
          size += view().getUint32(vectors + 8 * i + 4, true)
        }
        view().setUint32(written, size, true)
        return 0
      },
      proc_exit(code: number): never {
        throw new Error(`ZK_SEAT_WASM: exited with ${code}`)
      },
    }

    const imports: Record<string, Record<string, WebAssembly.ImportValue>> = {}
    for (const { module: from, name } of WebAssembly.Module.imports(mod)) {
      ;(imports[from] ??= {})[name] = wasi[name] ?? (() => WASI_ENOSYS)
    }

    const instance = await instantiateWasmAsync(mod, imports)
    const exports = instance.exports as unknown as ZkSeatExports
    const memory = exports.memory
    mem.current = memory
    exports._initialize?.()

    const put = (...parts: Uint8Array[]): void => {
      const total = parts.reduce((n, p) => n + p.length, 0)
      const at = exports.shown_room(total) >>> 0
      let offset = at
      for (const p of parts) {
        new Uint8Array(memory.buffer, offset, p.length).set(p)
        offset += p.length
      }
    }
    const readOut = (size: number): Uint8Array =>
      new Uint8Array(memory.buffer, exports.shown_at() >>> 0, size).slice()

    return {
      statementBytes: STATEMENT_BYTES,
      proveRaw(statement: Uint8Array, secret: Uint8Array): Uint8Array {
        if (statement.length !== STATEMENT_BYTES) throw new Error(`ZK_SEAT: statement must be ${STATEMENT_BYTES} bytes`)
        put(statement, secret)
        const size = exports.shown_prove() >>> 0
        if (size === 0) throw new Error('ZK_SEAT: invalid statement or secret input')
        return readOut(size)
      },
      checkRaw(statement: Uint8Array, proof: Uint8Array): boolean {
        if (statement.length !== STATEMENT_BYTES) return false
        put(statement, proof)
        return exports.shown_check() === 1
      },
      memoryBytes: () => memory.buffer.byteLength,
    }
  }
  const p = load()
  if (source === undefined) {
    cachedRuntime = p
    p.catch(() => {
      if (cachedRuntime === p) cachedRuntime = null
    })
  }
  return p
}

/** Generate a Plonky3 BLAKE3 STARK proof of seat membership and unlinkable mark. */
export async function proveSeat(input: ProveSeatInput, runtime?: ZkSeatRuntime): Promise<ZkSeatProofBundle> {
  const zk = runtime ?? await loadZkSeat()
  const held = input.mode === 'lasting' ? input.lastingSecret : input.changingSecret
  const other = input.mode === 'lasting' ? input.changingSecret : memberLasting(input.lastingSecret)
  const mark = memberTag(held, input.scope, input.seat)
  const unnamedBytes = input.unnamed instanceof Uint8Array ? input.unnamed : encodeUnnamed(input.unnamed)
  const secretBeforeMinute = input.secretBeforeMinute ?? NOT_ASKED
  const memberSinceMaxMinute = input.memberSinceMaxMinute ?? NOT_ASKED

  const statement = encodeSeatStatement({
    mode: input.mode,
    depth: input.listWitness.depth,
    seatsRoot: input.listWitness.root,
    mark,
    scope: input.scope,
    cohortsMask: input.cohortsMask,
    validAtMinute: input.validAtMinute,
    secretBeforeMinute,
    memberSinceMaxMinute,
    purpose: input.purpose,
  })

  const secret = concatBytes(
    held,
    unnamedBytes,
    u64le(input.seat),
    ...input.listWitness.beside,
    input.listWitness.namedHalf,
    other,
  )

  const proof = zk.proveRaw(statement, secret)
  return {
    mode: input.mode,
    depth: input.listWitness.depth,
    seatsRoot: input.listWitness.root,
    mark,
    scope: input.scope,
    cohortsMask: input.cohortsMask,
    validAtMinute: input.validAtMinute,
    secretBeforeMinute,
    memberSinceMaxMinute,
    purpose: input.purpose,
    proof,
  }
}

/** Verify a Plonky3 BLAKE3 STARK seat proof against a checker-constructed statement. */
export async function verifySeatProof(
  statementInput: SeatStatementInput,
  proof: Uint8Array,
  runtime?: ZkSeatRuntime,
): Promise<boolean> {
  const zk = runtime ?? await loadZkSeat()
  const statement = encodeSeatStatement(statementInput)
  return zk.checkRaw(statement, proof)
}

export { MINUTE, NO_END }
