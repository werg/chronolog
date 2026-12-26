/**
 * Zero-knowledge Plonky3 BLAKE3 STARK prover and verifier for Chronolog seats and keyless ZK pseudonyms.
 *
 * Matches `@chronolog/crypto` (`memberChanging`, `memberLasting`, `memberCommitment`, `memberTag`) and
 * `@chronolog/state-tree` (`seats` list layout) byte-for-byte.
 *
 * Works in Node, Browsers, and Workers over one zero-filesystem WASI WebAssembly module (`assets/zk-seat.wasm`).
 */
import { encodeUnnamed, MINUTE, NO_END, type UnnamedSeat } from '@chronolog/authority/seats'
import { blake3Key, blake3Keyed, blake3Sync, compileWasm, concatBytes, instantiateWasmAsync, sha256Sync, utf8, type Blake3Key } from '@chronolog/canonical'
import { memberLasting, memberTag } from '@chronolog/crypto'
import { Tree, scopeOf } from '@chronolog/state-tree'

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

const keyCache = new Map<string, Blake3Key>()
function treeKey(use: string): Blake3Key {
  let k = keyCache.get(use)
  if (k === undefined) keyCache.set(use, k = blake3Key(blake3Sync(utf8(`chronolog/state-tree/v1/${use}`))))
  return k
}

function hashPair(use: string, left: Uint8Array, right: Uint8Array): Uint8Array {
  const block = new Uint8Array(64)
  block.set(left, 0)
  block.set(right, 32)
  return blake3Keyed(treeKey(use), block)
}

function hashRecord(record64: Uint8Array): Uint8Array {
  return blake3Keyed(treeKey('record'), record64)
}

const emptyLevels: Uint8Array[] = [new Uint8Array(32)]
function emptyAt(level: number): Uint8Array {
  while (emptyLevels.length <= level) {
    const prev = emptyLevels[emptyLevels.length - 1]!
    emptyLevels.push(hashPair('list-inner', prev, prev))
  }
  return emptyLevels[level]!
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

/**
 * Bare `seats` list Merkle proof extracted from a public `@chronolog/state-tree` witness (`tree.prove(['seats', seat])`).
 * If the list has only 1 seat (`count === 1`), lifts it to `depth = 1` with one empty sibling (`emptyAt(0)`)
 * because the STARK circuit requires `depth >= 1`.
 */
export interface SeatsListWitness {
  readonly root: Uint8Array
  readonly depth: number
  readonly count: number
  readonly beside: readonly Uint8Array[]
  readonly record64: Uint8Array
  readonly namedHalf: Uint8Array
}

export function extractSeatsListWitness(witness: Uint8Array, seat: number): SeatsListWitness {
  let at = 0
  const take = (n: number): Uint8Array => {
    if (at + n > witness.length) throw new Error('ZK_SEAT_WITNESS: truncated witness')
    const slice = witness.subarray(at, at + n)
    at += n
    return slice
  }
  const fail = (msg: string): never => { throw new Error(`ZK_SEAT_WITNESS: ${msg}`) }
  if (take(1)[0] !== 0 || take(1)[0] !== 3) fail('expected public root map witness')
  take(8) // map count

  let found: { root: Uint8Array; depth: number; count: number; beside: Uint8Array[]; record64: Uint8Array } | undefined
  let count = 0

  const part = (): Uint8Array => {
    const kind = take(1)[0]
    if (kind === 0) return take(32).slice()
    if (kind === 7) return new Uint8Array(32)
    return fail(`unexpected sibling node kind ${kind}`)
  }

  const walkList = (level: number): { digest: Uint8Array; beside: Uint8Array[]; record64: Uint8Array } => {
    if (level === 0) {
      if (take(1)[0] !== 2) fail('expected 64-byte seat record')
      const record64 = take(64).slice()
      return { digest: hashRecord(record64), beside: [], record64 }
    }
    if (take(1)[0] !== 9) fail('expected list inner node')
    if (Math.floor(seat / 2 ** (level - 1)) % 2 === 1) {
      const beside = part()
      const below = walkList(level - 1)
      return {
        digest: hashPair('list-inner', beside, below.digest),
        beside: [...below.beside, beside],
        record64: below.record64,
      }
    }
    const below = walkList(level - 1)
    const rightStartsAt = (Math.floor(seat / 2 ** level) * 2 + 1) * 2 ** (level - 1)
    const beside = rightStartsAt >= count ? emptyAt(level - 1) : part()
    return {
      digest: hashPair('list-inner', below.digest, beside),
      beside: [...below.beside, beside],
      record64: below.record64,
    }
  }

  const walkMap = (): void => {
    const kind = take(1)[0]
    if (kind === 8) {
      take(32) // map key place hash
      if (take(1)[0] !== 4) fail('expected seats list header')
      const countBytes = take(8)
      count = Number(new DataView(countBytes.buffer, countBytes.byteOffset, 8).getBigUint64(0, true))
      const rawDepth = count < 2 ? 0 : 32 - Math.clz32(count - 1)
      const { digest, beside, record64 } = walkList(rawDepth)
      if (rawDepth === 0) {
        const lifted = hashPair('list-inner', digest, emptyAt(0))
        found = { root: lifted, depth: 1, count, beside: [emptyAt(0)], record64 }
      } else {
        found = { root: digest, depth: rawDepth, count, beside, record64 }
      }
    } else if (kind === 9) {
      const nextKind = witness[at]
      if (nextKind === 8 || nextKind === 9) {
        walkMap()
        part()
      } else {
        part()
        walkMap()
      }
    } else {
      fail(`unexpected map node kind ${kind}`)
    }
  }

  walkMap()
  if (at !== witness.length || found === undefined) {
    throw new Error('ZK_SEAT_WITNESS: trailing bytes or missing seats list')
  }
  return {
    root: found.root,
    depth: found.depth,
    count: found.count,
    beside: found.beside,
    record64: found.record64,
    namedHalf: found.record64.slice(32, 64),
  }
}

/** Extract the bare `seats` Merkle root & depth directly from an authority `Tree` (matching `extractSeatsListWitness`). */
export function seatsMerkleSummary(tree: Tree): { readonly root: Uint8Array; readonly depth: number; readonly count: number } {
  const w = extractSeatsListWitness(tree.prove(['seats', 0]), 0)
  return { root: w.root, depth: w.depth, count: w.count }
}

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
        return new Uint8Array(await fs.readFile(url))
      } catch (err) {
        lastErr = err
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error('ZK_SEAT_WASM: failed to locate zk-seat.wasm')
  }
  for (const url of candidates) {
    const res = await fetch(url)
    if (res.ok) return new Uint8Array(await res.arrayBuffer())
  }
  throw new Error('ZK_SEAT_WASM: failed to fetch zk-seat.wasm')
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
  if (source === undefined) cachedRuntime = p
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
