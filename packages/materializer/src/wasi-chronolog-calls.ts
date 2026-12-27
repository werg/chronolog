/**
 * The calls of `chronolog_proc` that a one-shot run and a resident process have alike: what a program asks of the log and stages for it, the
 * stored content it may read by hash, and the work that costs less here than in the program.
 */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  DEFAULT_CAS_MAX_CHUNK_BYTES, deflateRawDeterministic, inflateRawBounded, sha1Hex, tryParseCasRef, type CasPartition, type ContentAddressedStore,
} from '@chronolog/records'
import { guestJson, type GuestMemory, guestObject, guestString, parseJson } from './guest-memory.js'
import { HostFaultError } from './sandbox-errors.js'
import { sqlTopicQuery } from './wasi-chronolog-device.js'
import { loadedReceiptVerifier, WASI_PROCESS_VERIFIER_MEMORY, ZK_VERIFY_BUDGET, ZK_VERIFY_FUEL } from './wasi-process-verifier.js'
import { SOURCE_TOPIC_RE, SQL_TOPIC_RE } from './wasi-vfs-router.js'
import { FuelExhaustedError, FuelMeter } from './wasm-sandbox.js'

const HEX64_RE = /^[0-9a-f]{64}$/u
const MAX_COMPRESS_BYTES = 16 * 1024 * 1024
const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)

/** What the calls need of the host they are in. */
export interface ChronologCallHost {
  /** The memory of the program that calls. */
  readonly guest: GuestMemory
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition
  readonly onMissing: (hash: string) => never
  /** The content the program has heard of, which it may read and link; and what it has made itself, if the host tells them apart. */
  readonly admitted: { has(hash: string): boolean; add(hash: string): unknown; make?(hash: string): void }
  /** A host call, with `bytes` that it reads or writes; and fuel beside that. */
  readonly charge: (bytes?: number) => void
  readonly pay: (units: number) => void
  readonly writeOut: (bytes: Uint8Array, outPtr: number, outCap: number) => number
  readonly ask: (topic: string, query: JsonValue) => { readonly value?: JsonValue; readonly error?: string }
  readonly mayWrite: (topic: string) => boolean
  /** False where the run has no room for it. */
  readonly stage: (topic: string, command: string, args: JsonValue) => boolean
  readonly proofChecked?: (proof: { readonly receipt: Uint8Array; readonly journal: Uint8Array; readonly image?: Uint8Array }, told: number) => void
}

export function chronologCalls(host: ChronologCallHost): Record<string, (...a: never[]) => unknown> {
  const answered = (ans: ReturnType<ChronologCallHost['ask']>, outPtr: number, outCap: number): number =>
    host.writeOut(utf8(JSON.stringify(ans.error !== undefined ? { ok: false, error: ans.error } : { ok: true, value: ans.value ?? null })), outPtr, outCap)
  return {
    // zk_verify(receipt, receiptLen, journal, journalLen, image) -> 1 valid, 0 invalid, -2 bad
    // arguments, -3 over the fixed verifier budget. `image` is 0 (the pinned RISC Zero reference
    // image) or 32 bytes naming a jet image or SP1 Mode B verifying key the caller has already
    // decided to trust. `CGZ1`-framed compressed receipts (~803 KiB) dispatch to the pinned SP1
    // Hypercube v6.10.0 verifier (requiring explicit 32-byte `image`); raw receipts dispatch to
    // the pinned RISC Zero verifier. The pinned verifier runs natively for a fixed charge: the
    // verdict depends on the bytes alone.
    zk_verify: (receiptPtr: number, receiptLen: number, journalPtr: number, journalLen: number, imagePtr: number) => {
      const rl = receiptLen >>> 0, jl = journalLen >>> 0, size = host.guest.bytes().byteLength
      if (rl === 0 || rl > 1024 * 1024 || jl > 32768 || (receiptPtr >>> 0) + rl > size || (journalPtr >>> 0) + jl > size ||
        (imagePtr !== 0 && (imagePtr >>> 0) + 32 > size)) return -2
      const receipt = host.guest.range(receiptPtr, rl).slice()
      const isSp1 = rl >= 8 && receipt[0] === 0x43 && receipt[1] === 0x47 && receipt[2] === 0x5a && receipt[3] === 0x31
      if (isSp1 && imagePtr === 0) return -2
      host.charge(rl + jl)
      host.pay(ZK_VERIFY_FUEL)
      // The first call may stop the run to load it. So the answer never says whether it was there
      const verifier = loadedReceiptVerifier(isSp1 ? 'sp1-rv64-wasi/v1' : 'risc0-wasi/v1')
      const input = {
        receipt, journal: host.guest.range(journalPtr, jl).slice(),
        ...(imagePtr === 0 ? {} : { image: host.guest.range(imagePtr, 32).slice() }),
      }
      try {
        verifier.verify(input, { fuel: new FuelMeter(ZK_VERIFY_BUDGET), maxMemoryBytes: WASI_PROCESS_VERIFIER_MEMORY })
        host.proofChecked?.(input, 1)
        return 1
      } catch (error) {
        if (error instanceof HostFaultError) throw error
        const told = error instanceof FuelExhaustedError ? -3 : 0
        host.proofChecked?.(input, told)
        return told
      }
    },
    sha256: (ptr: number, len: number, outHexPtr: number) => {
      const data = host.guest.range(ptr, len)
      host.charge(data.byteLength)
      const hex = utf8(bytesToHex(sha256Sync(data)))
      host.guest.bytes().set(hex, outHexPtr >>> 0)
      return 64
    },
    sha1: (ptr: number, len: number, outHexPtr: number) => {
      const data = host.guest.range(ptr, len)
      host.charge(data.byteLength)
      const hex = utf8(sha1Hex(data))
      host.guest.bytes().set(hex, outHexPtr >>> 0)
      return 40
    },
    deflate_raw: (ptr: number, len: number, outPtr: number, outCap: number) => {
      const data = host.guest.range(ptr, len)
      if (data.byteLength > MAX_COMPRESS_BYTES) return -1
      host.charge(data.byteLength)
      const compressed = deflateRawDeterministic(data)
      return host.writeOut(compressed, outPtr, outCap)
    },
    inflate_raw: (ptr: number, len: number, outPtr: number, outCap: number) => {
      const data = host.guest.range(ptr, len)
      if (data.byteLength > MAX_COMPRESS_BYTES) return -1
      host.charge(data.byteLength)
      try {
        const plain = inflateRawBounded(data, MAX_COMPRESS_BYTES)
        return host.writeOut(plain, outPtr, outCap)
      } catch {
        return -1
      }
    },
    cas_get: (hashPtr: number, hashLen: number, outPtr: number, outCap: number) => {
      const rawHash = host.guest.text(hashPtr, hashLen)
      const hash = tryParseCasRef(rawHash) ?? rawHash
      if (!HEX64_RE.test(hash)) return -2
      if (!host.admitted.has(hash)) return -3
      const readPart: CasPartition | 'any' = host.partition === 'public' ? 'public' : 'any'
      const node = host.cas.getSyncView(hash, readPart)
      if (node === null) return host.onMissing(hash)
      for (const link of node.links) host.admitted.add(link)
      host.charge(node.bytes.byteLength)
      return host.writeOut(node.bytes, outPtr, outCap)
    },
    cas_put: (bytesPtr: number, bytesLen: number, linksPtr: number, linksLen: number, outHashPtr: number) => {
      const bytes = host.guest.range(bytesPtr, bytesLen).slice()
      const linksRaw: unknown = linksLen > 0 ? guestJson(host.guest.text(linksPtr, linksLen)) : []
      if (!Array.isArray(linksRaw) || !linksRaw.every((l): l is string => typeof l === 'string' && HEX64_RE.test(l))) return -2
      for (const link of linksRaw) {
        if (!host.admitted.has(link)) return -3
      }
      if (bytes.byteLength > DEFAULT_CAS_MAX_CHUNK_BYTES) return -2
      host.charge(bytes.byteLength)
      const hash = host.cas.putSync(bytes, linksRaw, host.partition)
      if (host.admitted.make === undefined) host.admitted.add(hash)
      else host.admitted.make(hash)
      host.guest.bytes().set(utf8(hash), outHashPtr >>> 0)
      return 64
    },
    topic_write: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number) => {
      if (topicLen <= 0 || reqLen <= 0 || (topicPtr >>> 0) + topicLen > host.guest.bytes().byteLength || (reqPtr >>> 0) + reqLen > host.guest.bytes().byteLength) return -2
      host.charge(topicLen + reqLen)
      const topic = host.guest.text(topicPtr, topicLen)
      if (!host.mayWrite(topic)) return -3
      let req: unknown
      try { req = parseJson(host.guest.text(reqPtr, reqLen)); canonicalJson(req as JsonValue) } catch { return -2 }
      if (!isRecord(req) || typeof req['command'] !== 'string' || req['command'].length === 0 || !Object.hasOwn(req, 'arguments')) return -2
      return host.stage(topic, req['command'], req['arguments'] as JsonValue) ? 0 : -4
    },
    log_query: (topicPtr: number, topicLen: number, qPtr: number, qLen: number, outPtr: number, outCap: number) => {
      const topic = host.guest.text(topicPtr, topicLen)
      const query = qLen > 0 ? guestJson(host.guest.text(qPtr, qLen)) : null
      host.charge((topicLen >>> 0) + (qLen >>> 0))
      return answered(host.ask(topic, query), outPtr, outCap)
    },
    sql_query: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number, outPtr: number, outCap: number) => {
      const topic = host.guest.text(topicPtr, topicLen) || 'db'
      if (!SQL_TOPIC_RE.test(topic)) return host.writeOut(utf8(JSON.stringify({ ok: false, code: 'db:invalid_topic' })), outPtr, outCap)
      const req = guestObject(host.guest.text(reqPtr, reqLen))
      host.charge((topicLen >>> 0) + (reqLen >>> 0))
      return answered(host.ask(topic, sqlTopicQuery({ ...req, sql: guestString(req.sql ?? '') })), outPtr, outCap)
    },
    sql_exec: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number) => {
      const topic = host.guest.text(topicPtr, topicLen) || 'db'
      if (!SQL_TOPIC_RE.test(topic)) return -2
      if (!host.mayWrite(topic)) return -3
      const req = guestObject(host.guest.text(reqPtr, reqLen))
      host.charge((topicLen >>> 0) + (reqLen >>> 0))
      return host.stage(topic, 'exec', req) ? 0 : -4
    },
    source_query: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number, outPtr: number, outCap: number) => {
      const topic = host.guest.text(topicPtr, topicLen) || 'source'
      if (!SOURCE_TOPIC_RE.test(topic)) return host.writeOut(utf8(JSON.stringify({ ok: false, code: 'source:invalid_topic' })), outPtr, outCap)
      const req = guestJson(host.guest.text(reqPtr, reqLen))
      host.charge((topicLen >>> 0) + (reqLen >>> 0))
      return answered(host.ask(topic, req), outPtr, outCap)
    },
    source_push: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number) => {
      const topic = host.guest.text(topicPtr, topicLen) || 'source'
      if (!SOURCE_TOPIC_RE.test(topic)) return -2
      if (!host.mayWrite(topic)) return -3
      const req = guestObject(host.guest.text(reqPtr, reqLen))
      host.charge((topicLen >>> 0) + (reqLen >>> 0))
      const action = req.action === 'deleteRef' ? 'deleteRef' : 'push'
      const args: Record<string, JsonValue> = { ...req }
      delete args.action
      return host.stage(topic, action, args) ? 0 : -4
    },
  }
}
