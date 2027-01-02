/**
 * Zero-knowledge Plonky3 BLAKE3 STARK prover and verifier for Chronolog seats and keyless ZK pseudonyms.
 *
 * Matches `@chronolog/crypto` (`memberChanging`, `memberLasting`, `memberCommitment`, `memberTag`) and
 * `@chronolog/state-tree` (`seats` list layout) byte-for-byte.
 *
 * Works in Node, Browsers, and Workers over one zero-filesystem WASI WebAssembly module (`assets/zk-seat.wasm`).
 */
import type * as NodeFiles from 'node:fs/promises'
import { encodeUnnamed, MINUTE, NO_END, type UnnamedSeat } from '@chronolog/authority/seats'
import { blake3Key, blake3Keyed, blake3Sync, bytesToHex, compileWasm, concatBytes, encodeCanonicalCbor, hexToBytes, instantiateWasmAsync, sha256Sync, utf8 } from '@chronolog/canonical'
import { memberLasting, memberTag } from '@chronolog/crypto'
import { extractPrivatePathSalt, scopeOf, Tree } from '@chronolog/state-tree'
import { extractAnchorSalt, extractMapMessageWitness, extractMapPathWitness, extractRecordListWitness, extractSeatsListWitness, seatsMerkleSummary, type MapMessageWitness, type MapPathWitness, type RecordListWitness, type SeatsListWitness } from '@chronolog/state-tree/witnesses'

export const STATEMENT_BYTES = 179
export const NOT_ASKED = 0xffff_ffff
/** Fixed inner row-map depth for `Shape::MapMessage` (`rust/zk-seat/src/plan.rs::ROW_MAP_DEPTH`). */
export const ROW_MAP_DEPTH = 4
/** Pinned SHA-256 hex digest of `packages/zk-seat/assets/zk-seat.wasm`. */
export const ZK_SHOWN_WASM_SHA256 = '47585ae8f465ce87ec17ef2b9aa7c8b94d0f39a4a581209499a5c4f116a3d6ec'
/** Pinned CAS ref for the `zk-shown` proof registry entry (`docs/CROSS_DOMAIN.md §4`). */
export const ZK_SHOWN_VERIFIER_REF = `cas:sha256-${ZK_SHOWN_WASM_SHA256}`

export type ZkShownShape = 'seat' | 'message' | 'total' | 'lasting' | 'map_message' | 'balance'

export interface DecodedZkStatement {
  readonly shape: ZkShownShape
  readonly depth: number
  readonly isPrivate: boolean
  readonly listRoot: Uint8Array
  readonly mark: Uint8Array
  readonly scope: Uint8Array
  readonly cohortsMask: bigint
  readonly forbiddenCohortsMask: bigint
  readonly validAtMinute: number
  readonly secretBeforeMinute: number
  readonly memberSinceMaxMinute: number
  readonly least: bigint
  readonly msgKind: number
  readonly to: number
  readonly purpose: Uint8Array
}

function u96le(value: bigint): Uint8Array {
  if (value < 0n || value >= (1n << 96n)) throw new Error('ZK_SHOWN: u96 value out of range')
  const out = new Uint8Array(12)
  let v = value
  for (let i = 0; i < 12; i++) {
    out[i] = Number(v & 0xffn)
    v >>= 8n
  }
  return out
}

function readU96le(bytes: Uint8Array, offset: number): bigint {
  let out = 0n
  for (let i = 11; i >= 0; i--) out = (out << 8n) | BigInt(bytes[offset + i]!)
  return out
}

/** Decode a 179-byte `zk-seat.wasm` statement buffer into structured fields. */
export function decodeZkStatement(statement: Uint8Array): DecodedZkStatement {
  if (statement.length !== STATEMENT_BYTES) throw new Error(`ZK_SHOWN: statement must be ${STATEMENT_BYTES} bytes`)
  const shapeCode = statement[0]!
  const shape: ZkShownShape | null = shapeCode === 0 ? 'seat'
    : shapeCode === 1 ? 'message'
    : shapeCode === 2 ? 'total'
    : shapeCode === 3 ? 'lasting'
    : shapeCode === 4 ? 'map_message'
    : shapeCode === 5 ? 'balance'
    : null
  if (shape === null) throw new Error(`ZK_SHOWN: unknown shape code ${shapeCode}`)
  const depth = statement[1]!
  const priv = statement[2]!
  const maxDepth = shape === 'seat' || shape === 'lasting' ? 32 : shape === 'message' || shape === 'total' ? 48 : shape === 'map_message' ? 52 : 55
  if (depth < 1 || depth > maxDepth || (priv !== 0 && priv !== 1)) throw new Error('ZK_SHOWN: invalid header')
  if ((shape === 'seat' || shape === 'lasting') && priv !== 0) throw new Error('ZK_SHOWN: seat statement must be public')
  if ((shape === 'message' || shape === 'map_message' || shape === 'balance') && priv !== 1) throw new Error('ZK_SHOWN: private statement must set priv=1')
  const view = new DataView(statement.buffer, statement.byteOffset, statement.byteLength)
  return {
    shape,
    depth,
    isPrivate: priv === 1,
    listRoot: statement.slice(3, 35),
    mark: statement.slice(35, 67),
    scope: statement.slice(67, 99),
    cohortsMask: view.getBigUint64(99, true),
    forbiddenCohortsMask: view.getBigUint64(107, true),
    validAtMinute: view.getUint32(115, true),
    secretBeforeMinute: view.getUint32(119, true),
    memberSinceMaxMinute: view.getUint32(123, true),
    least: readU96le(statement, 127),
    msgKind: view.getUint32(139, true),
    to: view.getUint32(143, true),
    purpose: statement.slice(147, 179),
  }
}

const TAG_KEY = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/state-tree/v1/tag')))
const GOV_PURPOSE_KEY = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/gov-purpose/v1')))

/**
 * Salt-based nullifier mark for `Shape::Message` (`BLAKE3_KEYED(K_TAG, salt || context)`),
 * matching `rust/zk-seat/src/list.rs::mark` and `PROOFS_BY_DESIGN.md §3.3`.
 */
export function messageMark(salt: Uint8Array, context: Uint8Array): Uint8Array {
  if (salt.length !== 32 || context.length !== 32) throw new Error('ZK_SHOWN: salt and context must be 32 bytes')
  return blake3Keyed(TAG_KEY, concatBytes(salt, context))
}

/**
 * Encode a 64-byte `Message` head record matching `rust/zk-seat/src/list.rs::head`
 * and `packages/kernel/src/outbox.ts::encodeOutboxHead`:
 * `[body(32) | amount(u96 LE) | minute(u32 LE) | kind(u32 LE) | asset(u32 LE) | from(u32 LE) | to(u32 LE)]`.
 */
export function encodeMessageHead(input: {
  readonly body: Uint8Array
  readonly amount: bigint
  readonly minute: number
  readonly kind: number
  readonly asset: number
  readonly from: number
  readonly to: number
}): Uint8Array {
  if (input.body.length !== 32) throw new Error('ZK_SHOWN: message body digest must be 32 bytes')
  return concatBytes(input.body, u96le(input.amount), u32le(input.minute), u32le(input.kind), u32le(input.asset), u32le(input.from), u32le(input.to))
}

/**
 * Encode a 64-byte running-total entry matching `rust/zk-seat/src/list.rs::entry`:
 * `[what(32) | amount(u96 LE) | minute(u32 LE) | total(u96 LE) | other(u32 LE)]`.
 */
export function encodeTotalEntry(input: {
  readonly what: Uint8Array
  readonly amount: bigint
  readonly minute: number
  readonly total: bigint
  readonly other?: number
}): Uint8Array {
  if (input.what.length !== 32) throw new Error('ZK_SHOWN: total entry digest must be 32 bytes')
  return concatBytes(input.what, u96le(input.amount), u32le(input.minute), u96le(input.total), u32le(input.other ?? 0))
}

export interface MessageStatementInput {
  readonly depth: number
  readonly listRoot: Uint8Array
  readonly mark: Uint8Array
  /** 32-byte context/scope hash bound into `mark = messageMark(salt, context)`. */
  readonly context: Uint8Array
  readonly validAtMinute: number
  readonly leastAmount: bigint
  readonly msgKind: number
  readonly to: number
  readonly purpose: Uint8Array
}

/** Encode a 179-byte `Message` (`kind=1, private=1`) statement matching `rust/zk-seat/src/plan.rs`. */
export function encodeMessageStatement(input: MessageStatementInput): Uint8Array {
  if (input.listRoot.length !== 32 || input.mark.length !== 32 || input.context.length !== 32 || input.purpose.length !== 32) {
    throw new Error('ZK_SHOWN: 32-byte digest required')
  }
  if (!Number.isInteger(input.depth) || input.depth < 1 || input.depth > 48) throw new Error('ZK_SHOWN: depth must be 1..48')
  return concatBytes(
    new Uint8Array([1, input.depth, 1]),
    input.listRoot,
    input.mark,
    input.context,
    u64le(0n),
    u64le(0n),
    u32le(input.validAtMinute),
    u32le(0),
    u32le(0),
    u96le(input.leastAmount),
    u32le(input.msgKind),
    u32le(input.to),
    input.purpose,
  )
}

export interface TotalStatementInput {
  readonly depth: number
  readonly isPrivate: boolean
  readonly listRoot: Uint8Array
  readonly sinceMinute: number
  readonly leastTotal: bigint
  readonly purpose: Uint8Array
}

/** Encode a 179-byte `Total` (`kind=2`) statement matching `rust/zk-seat/src/plan.rs`. */
export function encodeTotalStatement(input: TotalStatementInput): Uint8Array {
  if (input.listRoot.length !== 32 || input.purpose.length !== 32) throw new Error('ZK_SHOWN: 32-byte digest required')
  if (!Number.isInteger(input.depth) || input.depth < 1 || input.depth > 48) throw new Error('ZK_SHOWN: depth must be 1..48')
  if (input.leastTotal <= 0n) throw new Error('ZK_SHOWN: leastTotal must be > 0')
  return concatBytes(
    new Uint8Array([2, input.depth, input.isPrivate ? 1 : 0]),
    input.listRoot,
    new Uint8Array(32),
    new Uint8Array(32),
    u64le(0n),
    u64le(0n),
    u32le(input.sinceMinute),
    u32le(0),
    u32le(0),
    u96le(input.leastTotal),
    u32le(0),
    u32le(0),
    input.purpose,
  )
}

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
  // A statement says what was checked: a number that doesn't fit must never stand for another
  if (!Number.isInteger(n) || n < 0 || n > 0xffff_ffff) throw new Error(`ZK_SHOWN: u32 value out of range: ${n}`)
  const b = new Uint8Array(4)
  new DataView(b.buffer).setUint32(0, n, true)
  return b
}

function u64le(n: bigint | number): Uint8Array {
  if (typeof n === 'number' && !Number.isSafeInteger(n)) throw new Error(`ZK_SHOWN: u64 value out of range: ${n}`)
  const v = typeof n === 'bigint' ? n : BigInt(n)
  if (v < 0n || v > 0xffff_ffff_ffff_ffffn) throw new Error(`ZK_SHOWN: u64 value out of range: ${n}`)
  const b = new Uint8Array(8)
  new DataView(b.buffer).setBigUint64(0, v, true)
  return b
}

export { extractAnchorSalt, extractMapMessageWitness, extractMapPathWitness, extractPrivatePathSalt, extractRecordListWitness, extractSeatsListWitness, seatsMerkleSummary, type MapMessageWitness, type MapPathWitness, type RecordListWitness, type SeatsListWitness }

/** Canonical scope hash for a ZK facet/pseudonym in a given place and slot index `i`. */
export function facetScopeHash(rollLogId: string, place: string, facetSlot: number): Uint8Array {
  if (!Number.isInteger(facetSlot) || facetSlot < 0) throw new Error('ZK_SEAT: invalid facetSlot')
  return scopeOf({ log: rollLogId, asker: place, question: `facet/${facetSlot}` })
}

/** Canonical purpose hash bound into the Plonky3 Fiat-Shamir transcript for a facet action. */
export interface FacetPurposeFields {
  readonly action: 'bind_device' | 'revoke_device' | 'sign_in' | 'allowance'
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

/** Governance actions bound by `govPurposeHash`. */
export type GovPurposeAction =
  | 'vote_seal'
  | 'vote_cast'
  | 'vote_delegate'
  | 'endorse'
  | 'jury_join'
  | 'jury_vote'
  | 'veto_challenge'

const GOV_PURPOSE_ACTIONS: ReadonlySet<string> = new Set<GovPurposeAction>([
  'vote_seal',
  'vote_cast',
  'vote_delegate',
  'endorse',
  'jury_join',
  'jury_vote',
  'veto_challenge',
])

const HEX_32_RE = /^[0-9a-f]{64}$/u

/** Fields bound into the Plonky3 Fiat-Shamir transcript for a governance action. */
export interface GovPurposeFields {
  readonly action: GovPurposeAction
  readonly govLogId: string
  readonly roundId: string
  /** Canonical 32-byte digest (as 64 lowercase hex characters or a 32-byte Uint8Array) of the payload being authorized. */
  readonly payloadHash: string | Uint8Array
  /** Optional non-negative integer sequence (e.g., ballot replacement sequence); omit or pass null when unused. */
  readonly ballotSeq?: number | null
}

/**
 * Canonical 32-byte governance purpose hash bound into the Plonky3 Fiat-Shamir transcript,
 * domain-separated from `facetPurposeHash` (`chronolog/gov-purpose/v1`).
 */
export function govPurposeHash(fields: GovPurposeFields): Uint8Array {
  if (!GOV_PURPOSE_ACTIONS.has(fields.action)) {
    throw new Error(`ZK_SEAT: invalid governance purpose action ${JSON.stringify(fields.action)}`)
  }
  if (typeof fields.govLogId !== 'string' || fields.govLogId.length === 0) {
    throw new Error('ZK_SEAT: govLogId must be a non-empty string')
  }
  if (typeof fields.roundId !== 'string' || fields.roundId.length === 0) {
    throw new Error('ZK_SEAT: roundId must be a non-empty string')
  }
  let payloadBytes: Uint8Array
  if (fields.payloadHash instanceof Uint8Array) {
    if (fields.payloadHash.length !== 32) {
      throw new Error('ZK_SEAT: payloadHash must be 32 bytes')
    }
    payloadBytes = fields.payloadHash
  } else if (typeof fields.payloadHash === 'string' && HEX_32_RE.test(fields.payloadHash)) {
    payloadBytes = hexToBytes(fields.payloadHash)
  } else {
    throw new Error('ZK_SEAT: payloadHash must be 32 bytes or 64 lowercase hex characters')
  }
  const ballotSeq = fields.ballotSeq ?? null
  if (ballotSeq !== null && (!Number.isSafeInteger(ballotSeq) || ballotSeq < 0)) {
    throw new Error('ZK_SEAT: ballotSeq must be a non-negative safe integer or null')
  }
  return blake3Keyed(
    GOV_PURPOSE_KEY,
    encodeCanonicalCbor([
      fields.action,
      fields.govLogId,
      fields.roundId,
      payloadBytes,
      ballotSeq !== null ? BigInt(ballotSeq) : null,
    ]),
  )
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
  readonly forbiddenCohortsMask?: bigint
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
  if (!Number.isInteger(input.depth) || input.depth < 1 || input.depth > 32) throw new Error('ZK_SEAT: depth must be 1..32')
  const cohortsBytes = u64le(input.cohortsMask)
  const forbidden = input.forbiddenCohortsMask ?? 0n
  const forbiddenBytes = u64le(forbidden)
  if (input.cohortsMask === 0n) throw new Error('ZK_SEAT: cohortsMask must be non-zero')
  if ((input.cohortsMask & forbidden) !== 0n) throw new Error('ZK_SEAT: cohortsMask and forbiddenCohortsMask must not overlap')
  const kind = input.mode === 'lasting' ? 3 : 0
  return concatBytes(
    new Uint8Array([kind, input.depth, 0]),
    input.seatsRoot,
    input.mark,
    input.scope,
    cohortsBytes,
    forbiddenBytes,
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
  readonly forbiddenCohortsMask?: bigint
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
  readonly forbiddenCohortsMask: bigint
  readonly validAtMinute: number
  readonly secretBeforeMinute: number
  readonly memberSinceMaxMinute: number
  readonly purpose: Uint8Array
  readonly proof: Uint8Array
}

let installedModule: WebAssembly.Module | null = null
let cachedRuntime: Promise<ZkSeatRuntime> | null = null

/** Whether `zk-seat.wasm` has already been loaded in this process (false until first lazy ZK use). */
export function isZkSeatLoaded(): boolean {
  return cachedRuntime !== null
}

export function installZkSeatWasm(module: WebAssembly.Module): void {
  installedModule = module
  cachedRuntime = null
}

function isWasmBinary(bytes: Uint8Array): boolean {
  return bytes.length >= 4 && bytes[0] === 0x00 && bytes[1] === 0x61 && bytes[2] === 0x73 && bytes[3] === 0x6d
}

function isVerifiedZkSeatWasm(bytes: Uint8Array): boolean {
  return isWasmBinary(bytes) && bytesToHex(sha256Sync(bytes)) === ZK_SHOWN_WASM_SHA256
}

async function defaultWasmSource(): Promise<WebAssembly.Module | Uint8Array> {
  if (installedModule) return installedModule
  const candidates = [
    new URL('./wasm/zk-seat.wasm', import.meta.url),
    new URL('../wasm/zk-seat.wasm', import.meta.url),
    new URL('../assets/zk-seat.wasm', import.meta.url),
  ]
  if (candidates[0]!.protocol === 'file:') {
    // Named by a variable, so that a page's bundler doesn't look for it
    const specifier = 'node:fs/promises'
    const fs = await import(/* @vite-ignore */ specifier) as typeof NodeFiles
    let lastErr: unknown
    for (const url of candidates) {
      try {
        const bytes = new Uint8Array(await fs.readFile(url))
        if (isVerifiedZkSeatWasm(bytes)) return bytes
        if (isWasmBinary(bytes)) lastErr = new Error('ZK_SEAT_WASM_HASH_MISMATCH: zk-seat.wasm bytes do not match pinned ZK_SHOWN_WASM_SHA256')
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
      if (isVerifiedZkSeatWasm(bytes)) return bytes
      if (isWasmBinary(bytes)) lastErr = new Error('ZK_SEAT_WASM_HASH_MISMATCH: zk-seat.wasm bytes do not match pinned ZK_SHOWN_WASM_SHA256')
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
    let mod: WebAssembly.Module
    if (raw instanceof Uint8Array || raw instanceof ArrayBuffer) {
      const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw)
      if (!isVerifiedZkSeatWasm(bytes)) {
        throw new Error('ZK_SEAT_WASM_HASH_MISMATCH: zk-seat.wasm bytes do not match pinned ZK_SHOWN_WASM_SHA256')
      }
      mod = await compileWasm(bytes, 'zk-seat', { cacheCode: true })
    } else {
      mod = raw
    }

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
      clock_time_get: () => WASI_ENOSYS,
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
    const resetOnTrap = <T>(fn: () => T): T => {
      try {
        return fn()
      } catch (err) {
        if (source === undefined && err instanceof WebAssembly.RuntimeError && cachedRuntime === p) {
          cachedRuntime = null
        }
        throw err
      }
    }

    return {
      statementBytes: STATEMENT_BYTES,
      proveRaw(statement: Uint8Array, secret: Uint8Array): Uint8Array {
        if (statement.length !== STATEMENT_BYTES) throw new Error(`ZK_SEAT: statement must be ${STATEMENT_BYTES} bytes`)
        return resetOnTrap(() => {
          put(statement, secret)
          const size = exports.shown_prove() >>> 0
          if (size === 0) throw new Error('ZK_SEAT: invalid statement or secret input')
          return readOut(size)
        })
      },
      checkRaw(statement: Uint8Array, proof: Uint8Array): boolean {
        if (statement.length !== STATEMENT_BYTES) return false
        return resetOnTrap(() => {
          put(statement, proof)
          return exports.shown_check() === 1
        })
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
  if (!Number.isInteger(input.seat) || input.seat < 0 || input.seat > 0xffff_ffff) {
    throw new Error(`ZK_SEAT: seat index out of range: ${input.seat}`)
  }
  if (input.changingSecret.length !== 32 || input.lastingSecret.length !== 32) {
    throw new Error('ZK_SEAT: changingSecret and lastingSecret must be 32 bytes')
  }
  const zk = runtime ?? await loadZkSeat()
  const held = input.mode === 'lasting' ? input.lastingSecret : input.changingSecret
  const other = input.mode === 'lasting' ? input.changingSecret : memberLasting(input.lastingSecret)
  const mark = memberTag(held, input.scope, input.seat)
  const unnamedBytes = input.unnamed instanceof Uint8Array ? input.unnamed : encodeUnnamed(input.unnamed)
  if (unnamedBytes.length !== 64) throw new Error('ZK_SEAT: unnamed seat record must be 64 bytes')
  const forbiddenCohortsMask = input.forbiddenCohortsMask ?? 0n
  const secretBeforeMinute = input.secretBeforeMinute ?? NOT_ASKED
  const memberSinceMaxMinute = input.memberSinceMaxMinute ?? NOT_ASKED

  const statement = encodeSeatStatement({
    mode: input.mode,
    depth: input.listWitness.depth,
    seatsRoot: input.listWitness.root,
    mark,
    scope: input.scope,
    cohortsMask: input.cohortsMask,
    forbiddenCohortsMask,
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
    forbiddenCohortsMask,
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
  const forbidden = statementInput.forbiddenCohortsMask ?? 0n
  if (statementInput.cohortsMask <= 0n || statementInput.cohortsMask > 0xffff_ffff_ffff_ffffn) return false
  if (forbidden < 0n || forbidden > 0xffff_ffff_ffff_ffffn) return false
  if ((statementInput.cohortsMask & forbidden) !== 0n) return false
  const zk = runtime ?? await loadZkSeat()
  const statement = encodeSeatStatement(statementInput)
  return zk.checkRaw(statement, proof)
}

/** Verify any raw 179-byte Plonky3 BLAKE3 STARK statement (`Seat`, `Message`, `Total`, `Lasting`, `MapMessage`, `Balance`). */
export async function verifyZkStatement(
  statement: Uint8Array,
  proof: Uint8Array,
  runtime?: ZkSeatRuntime,
): Promise<boolean> {
  const zk = runtime ?? await loadZkSeat()
  return zk.checkRaw(statement, proof)
}

export interface ProveMessageInput {
  readonly index: number
  readonly listWitness: RecordListWitness
  readonly context: Uint8Array
  readonly validAtMinute: number
  readonly leastAmount: bigint
  readonly msgKind: number
  readonly to: number
  readonly purpose: Uint8Array
}

export interface ZkMessageProofBundle {
  readonly depth: number
  readonly listRoot: Uint8Array
  readonly mark: Uint8Array
  readonly context: Uint8Array
  readonly validAtMinute: number
  readonly leastAmount: bigint
  readonly msgKind: number
  readonly to: number
  readonly purpose: Uint8Array
  readonly statement: Uint8Array
  readonly proof: Uint8Array
}

/** Generate a Plonky3 BLAKE3 STARK proof of a blinded 64-byte `Message` head with salt-derived nullifier `mark`. */
export async function proveMessage(input: ProveMessageInput, runtime?: ZkSeatRuntime): Promise<ZkMessageProofBundle> {
  const { listWitness } = input
  if (!listWitness.isPrivate || listWitness.salt === null) {
    throw new Error('ZK_SHOWN: Shape::Message requires a private (blinded) list witness with a 32-byte salt')
  }
  const zk = runtime ?? await loadZkSeat()
  const mark = messageMark(listWitness.salt, input.context)
  const statement = encodeMessageStatement({
    depth: listWitness.depth,
    listRoot: listWitness.root,
    mark,
    context: input.context,
    validAtMinute: input.validAtMinute,
    leastAmount: input.leastAmount,
    msgKind: input.msgKind,
    to: input.to,
    purpose: input.purpose,
  })
  const secret = concatBytes(
    listWitness.salt,
    listWitness.record64,
    u64le(input.index),
    listWitness.salt,
    ...listWitness.beside,
  )
  const proof = zk.proveRaw(statement, secret)
  return {
    depth: listWitness.depth,
    listRoot: listWitness.root,
    mark,
    context: input.context,
    validAtMinute: input.validAtMinute,
    leastAmount: input.leastAmount,
    msgKind: input.msgKind,
    to: input.to,
    purpose: input.purpose,
    statement,
    proof,
  }
}

/** Verify a Plonky3 BLAKE3 STARK `Message` proof against a checker-constructed statement. */
export async function verifyMessageProof(
  statementInput: MessageStatementInput,
  proof: Uint8Array,
  runtime?: ZkSeatRuntime,
): Promise<boolean> {
  const zk = runtime ?? await loadZkSeat()
  return zk.checkRaw(encodeMessageStatement(statementInput), proof)
}

export interface ProveTotalInput {
  readonly firstIndex: number
  readonly firstWitness: RecordListWitness
  readonly lastIndex: number
  readonly lastWitness: RecordListWitness
  readonly sinceMinute: number
  readonly leastTotal: bigint
  readonly purpose: Uint8Array
}

export interface ZkTotalProofBundle {
  readonly depth: number
  readonly isPrivate: boolean
  readonly listRoot: Uint8Array
  readonly sinceMinute: number
  readonly leastTotal: bigint
  readonly purpose: Uint8Array
  readonly statement: Uint8Array
  readonly proof: Uint8Array
}

/** Generate a Plonky3 BLAKE3 STARK proof that entries from `sinceMinute` on sum to at least `leastTotal`. */
export async function proveTotal(input: ProveTotalInput, runtime?: ZkSeatRuntime): Promise<ZkTotalProofBundle> {
  const { firstWitness: first, lastWitness: last } = input
  if (first.depth !== last.depth || first.isPrivate !== last.isPrivate) {
    throw new Error('ZK_SHOWN: Total first and last witnesses must belong to the same list')
  }
  if (first.isPrivate && (first.salt === null || last.salt === null)) {
    throw new Error('ZK_SHOWN: private Total witnesses require 32-byte salts')
  }
  const zk = runtime ?? await loadZkSeat()
  const statement = encodeTotalStatement({
    depth: first.depth,
    isPrivate: first.isPrivate,
    listRoot: first.root,
    sinceMinute: input.sinceMinute,
    leastTotal: input.leastTotal,
    purpose: input.purpose,
  })
  const secret = concatBytes(
    new Uint8Array(32), // held = 0 for Total
    first.record64,
    u64le(input.firstIndex),
    ...(first.isPrivate ? [first.salt!] : []),
    ...first.beside,
    last.record64,
    u64le(input.lastIndex),
    ...(last.isPrivate ? [last.salt!] : []),
    ...last.beside,
  )
  const proof = zk.proveRaw(statement, secret)
  return {
    depth: first.depth,
    isPrivate: first.isPrivate,
    listRoot: first.root,
    sinceMinute: input.sinceMinute,
    leastTotal: input.leastTotal,
    purpose: input.purpose,
    statement,
    proof,
  }
}

/** Verify a Plonky3 BLAKE3 STARK `Total` proof against a checker-constructed statement. */
export async function verifyTotalProof(
  statementInput: TotalStatementInput,
  proof: Uint8Array,
  runtime?: ZkSeatRuntime,
): Promise<boolean> {
  const zk = runtime ?? await loadZkSeat()
  return zk.checkRaw(encodeTotalStatement(statementInput), proof)
}

/**
 * Encode a 16-byte fixed-width balance payload (`[amount_u96_le(12B) | 0(4B)]`) stored as a
 * plain CBOR byte string (`17B` on the wire: `[0x50 | amount_u96_le(12B) | 0(4B)]`) in a private
 * state-tree map for `Shape::Balance` (`kind=5`).
 */
export function encodeBalanceValue(amount: bigint): Uint8Array {
  return concatBytes(u96le(amount), new Uint8Array(4))
}

/** Encode the 17-byte canonical CBOR wire form `[0x50, amount_u96_le(12B), 0, 0, 0, 0]` of a balance leaf. */
export function encodeBalanceCbor17(amount: bigint): Uint8Array {
  return concatBytes(new Uint8Array([0x50]), encodeBalanceValue(amount))
}

function padBeside(beside: readonly Uint8Array[], targetDepth: number): Uint8Array[] {
  if (beside.length > targetDepth) throw new Error(`ZK_SHOWN: real depth ${beside.length} exceeds padded depth ${targetDepth}`)
  const out: Uint8Array[] = beside.map(b => {
    if (b.length !== 32) throw new Error('ZK_SHOWN: sibling digest must be 32 bytes')
    return b
  })
  while (out.length < targetDepth) out.push(new Uint8Array(32))
  return out
}

export interface MapMessageStatementInput {
  /** Padded map-path depth `1..=52` (must be `>= outRealDepth`). */
  readonly depth: number
  /** Bare map root of `out/<receiver>`. */
  readonly mapRoot: Uint8Array
  readonly mark: Uint8Array
  readonly context: Uint8Array
  readonly validAtMinute: number
  readonly leastAmount: bigint
  readonly msgKind: number
  readonly to: number
  readonly purpose: Uint8Array
}

/** Encode a 179-byte `Shape::MapMessage` (`kind=4, private=1`) statement matching `rust/zk-seat/src/ffi.rs`. */
export function encodeMapMessageStatement(input: MapMessageStatementInput): Uint8Array {
  if (input.mapRoot.length !== 32 || input.mark.length !== 32 || input.context.length !== 32 || input.purpose.length !== 32) {
    throw new Error('ZK_SHOWN: 32-byte digest required')
  }
  if (!Number.isInteger(input.depth) || input.depth < 1 || input.depth > 52) throw new Error('ZK_SHOWN: MapMessage depth must be 1..52')
  return concatBytes(
    new Uint8Array([4, input.depth, 1]),
    input.mapRoot,
    input.mark,
    input.context,
    u64le(0n),
    u64le(0n),
    u32le(input.validAtMinute),
    u32le(0),
    u32le(0),
    u96le(input.leastAmount),
    u32le(input.msgKind),
    u32le(input.to),
    input.purpose,
  )
}

export interface ProveMapMessageInput {
  readonly mapWitness: MapMessageWitness
  /** Padded outer map depth `1..=52` (defaults to `Math.max(8, mapWitness.outRealDepth)`). */
  readonly paddedDepth?: number
  readonly context: Uint8Array
  readonly validAtMinute: number
  readonly leastAmount: bigint
  readonly msgKind: number
  readonly to: number
  readonly purpose: Uint8Array
}

export interface ZkMapMessageProofBundle {
  readonly depth: number
  readonly mapRoot: Uint8Array
  readonly mark: Uint8Array
  readonly context: Uint8Array
  readonly validAtMinute: number
  readonly leastAmount: bigint
  readonly msgKind: number
  readonly to: number
  readonly purpose: Uint8Array
  readonly statement: Uint8Array
  readonly proof: Uint8Array
}

/**
 * Generate a Plonky3 BLAKE3 STARK `Shape::MapMessage` proof directly over a private `out/<receiver>`
 * map (no list export needed!), with dual-blind nullifier `mark = messageMark(rowSalt, context)`.
 */
export async function proveMapMessage(input: ProveMapMessageInput, runtime?: ZkSeatRuntime): Promise<ZkMapMessageProofBundle> {
  const w = input.mapWitness
  const depth = input.paddedDepth ?? Math.max(8, w.outRealDepth)
  if (depth < Math.max(1, w.outRealDepth) || depth > 52) {
    throw new Error(`ZK_SHOWN: MapMessage paddedDepth ${depth} invalid for realDepth ${w.outRealDepth}`)
  }
  const zk = runtime ?? await loadZkSeat()
  const mark = messageMark(w.rowSalt, input.context)
  const statement = encodeMapMessageStatement({
    depth,
    mapRoot: w.mapRoot,
    mark,
    context: input.context,
    validAtMinute: input.validAtMinute,
    leastAmount: input.leastAmount,
    msgKind: input.msgKind,
    to: input.to,
    purpose: input.purpose,
  })
  const secret = concatBytes(
    w.rowSalt,
    w.headRecord64,
    w.headSalt,
    new Uint8Array([w.rowCount, w.rowRealDepth, w.rowDirs & 0xff]),
    ...padBeside(w.rowBeside, ROW_MAP_DEPTH),
    w.idPlace,
    new Uint8Array([w.outRealDepth]),
    u64le(w.outDirs),
    ...padBeside(w.outBeside, depth),
  )
  const proof = zk.proveRaw(statement, secret)
  return {
    depth,
    mapRoot: w.mapRoot,
    mark,
    context: input.context,
    validAtMinute: input.validAtMinute,
    leastAmount: input.leastAmount,
    msgKind: input.msgKind,
    to: input.to,
    purpose: input.purpose,
    statement,
    proof,
  }
}

/** Verify a Plonky3 BLAKE3 STARK `Shape::MapMessage` proof against a checker-constructed statement. */
export async function verifyMapMessageProof(
  statementInput: MapMessageStatementInput,
  proof: Uint8Array,
  runtime?: ZkSeatRuntime,
): Promise<boolean> {
  const zk = runtime ?? await loadZkSeat()
  return zk.checkRaw(encodeMapMessageStatement(statementInput), proof)
}

export interface BalanceStatementInput {
  /** Padded map-path depth `1..=55` (must be `>= realDepth`). */
  readonly depth: number
  /** Bare map root of the private balances map. */
  readonly mapRoot: Uint8Array
  /** Minimum balance threshold (`> 0`). */
  readonly leastBalance: bigint
  readonly purpose: Uint8Array
}

/** Encode a 179-byte `Shape::Balance` (`kind=5, private=1`) statement matching `rust/zk-seat/src/ffi.rs`. */
export function encodeBalanceStatement(input: BalanceStatementInput): Uint8Array {
  if (input.mapRoot.length !== 32 || input.purpose.length !== 32) {
    throw new Error('ZK_SHOWN: 32-byte digest required')
  }
  if (!Number.isInteger(input.depth) || input.depth < 1 || input.depth > 55) throw new Error('ZK_SHOWN: Balance depth must be 1..55')
  if (input.leastBalance <= 0n) throw new Error('ZK_SHOWN: leastBalance must be > 0')
  return concatBytes(
    new Uint8Array([5, input.depth, 1]),
    input.mapRoot,
    new Uint8Array(32),
    new Uint8Array(32),
    u64le(0n),
    u64le(0n),
    u32le(0),
    u32le(0),
    u32le(0),
    u96le(input.leastBalance),
    u32le(0),
    u32le(0),
    input.purpose,
  )
}

export interface ProveBalanceInput {
  readonly mapWitness: MapPathWitness
  /** Padded map depth `1..=55` (defaults to `Math.max(8, mapWitness.realDepth)`). */
  readonly paddedDepth?: number
  readonly leastBalance: bigint
  readonly purpose: Uint8Array
}

export interface ZkBalanceProofBundle {
  readonly depth: number
  readonly mapRoot: Uint8Array
  readonly leastBalance: bigint
  readonly purpose: Uint8Array
  readonly statement: Uint8Array
  readonly proof: Uint8Array
}

/**
 * Generate a Plonky3 BLAKE3 STARK `Shape::Balance` proof that a hidden 17-byte CBOR balance leaf
 * (`encodeBalanceValue(amount)`) in a private state-tree map is `>= leastBalance`.
 */
export async function proveBalance(input: ProveBalanceInput, runtime?: ZkSeatRuntime): Promise<ZkBalanceProofBundle> {
  const w = input.mapWitness
  if (!w.isPrivate || w.valueSalt === null || w.valueKind !== 'value' || w.valueBytes === null || w.valueBytes.length !== 17 || w.valueBytes[0] !== 0x50) {
    throw new Error('ZK_SHOWN: Shape::Balance requires a private 17-byte CBOR balance leaf (encodeBalanceValue)')
  }
  const depth = input.paddedDepth ?? Math.max(8, w.realDepth)
  if (depth < Math.max(1, w.realDepth) || depth > 55) {
    throw new Error(`ZK_SHOWN: Balance paddedDepth ${depth} invalid for realDepth ${w.realDepth}`)
  }
  const zk = runtime ?? await loadZkSeat()
  const statement = encodeBalanceStatement({
    depth,
    mapRoot: w.mapRoot,
    leastBalance: input.leastBalance,
    purpose: input.purpose,
  })
  const secret = concatBytes(
    w.valueBytes,
    w.valueSalt,
    w.keyPlace,
    new Uint8Array([w.realDepth]),
    u64le(w.dirs),
    ...padBeside(w.beside, depth),
  )
  const proof = zk.proveRaw(statement, secret)
  return {
    depth,
    mapRoot: w.mapRoot,
    leastBalance: input.leastBalance,
    purpose: input.purpose,
    statement,
    proof,
  }
}

/** Verify a Plonky3 BLAKE3 STARK `Shape::Balance` proof against a checker-constructed statement. */
export async function verifyBalanceProof(
  statementInput: BalanceStatementInput,
  proof: Uint8Array,
  runtime?: ZkSeatRuntime,
): Promise<boolean> {
  const zk = runtime ?? await loadZkSeat()
  return zk.checkRaw(encodeBalanceStatement(statementInput), proof)
}

export { MINUTE, NO_END }
