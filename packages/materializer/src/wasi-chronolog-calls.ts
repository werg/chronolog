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
import { loadedProcessProofVerifier, MAX_PROCESS_PROOF_BYTES, type ProvedRun, WASM_NATIVE_MAX_MODULE_BYTES, ZK_VERIFY_BUDGET, ZK_VERIFY_FUEL } from './process-proof-verifier.js'
import { checkZkOf, MOST_ZK_OF_BYTES, readZkOf, startsZkOf, type ZkOf, zkOfRoots } from './zk-verify-of.js'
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
  readonly proofChecked?: (proof: ProvedRun, told: number) => void
}

/** What every proof begins with (docs/WASM_NATIVE_PROOFS.md). */
const PROOF_MAGIC = 'wasm-native/'

export function chronologCalls(host: ChronologCallHost): Record<string, (...a: never[]) => unknown> {
  const answered = (ans: ReturnType<ChronologCallHost['ask']>, outPtr: number, outCap: number): number =>
    host.writeOut(utf8(JSON.stringify(ans.error !== undefined ? { ok: false, error: ans.error } : { ok: true, value: ans.value ?? null })), outPtr, outCap)
  /** Whether this proof holds of the run with this name: 1 or 0, -2 for bad arguments, -3 over the fixed budget. The verifier runs natively for a fixed charge: the verdict depends on the bytes alone. */
  const checked = (proofPtr: number, proofLen: number, runPtr: number, runLen: number, of: 'image' | 'module', ptr: number, len: number): number => {
    const pl = proofLen >>> 0, rl = runLen >>> 0, size = host.guest.bytes().byteLength
    const many = of === 'module' && ptr + len <= size && startsZkOf(host.guest.range(ptr >>> 0, Math.min(len, 32)))
    if (pl === 0 || rl > 32768 || len === 0 || len > (many ? MOST_ZK_OF_BYTES : WASM_NATIVE_MAX_MODULE_BYTES) || (proofPtr >>> 0) + pl > size || (runPtr >>> 0) + rl > size || (ptr >>> 0) + len > size) return -2
    const begins = (text: string): boolean => pl >= text.length && host.guest.range(proofPtr, text.length).every((byte, i) => byte === text.charCodeAt(i)), ours = begins(PROOF_MAGIC)
    // What the system module of today's proofs does before it stops (`zk_verify` in proofs/system/core/src/host.rs): with another answer or another charge here, a proof could contradict this
    if (pl > (ours ? MAX_PROCESS_PROOF_BYTES : 1024 * 1024) || (pl >= 8 && ptr === 0 && begins('CGZ1'))) return -2
    host.charge(pl + rl + (of === 'module' ? len : 0))
    const bytes = (at: number, length: number): Uint8Array => host.guest.range(at, length).slice()
    // Beside its one module, a proof can be checked by more (`zk-verify-of.ts`): each module that the verifier works through costs as much as a check
    const all: ZkOf | undefined = of === 'module' && ours ? many ? readZkOf(bytes(ptr, len)) : { modules: [{ module: bytes(ptr, len), exceptions: false }] } : undefined
    if (many && ours && all === undefined) return -2
    host.pay(ZK_VERIFY_FUEL * (1 + (all === undefined ? 0 : zkOfRoots(host.guest.range(proofPtr, Math.min(pl, 16)), all))))
    if (!ours) {
      host.proofChecked?.({ proof: new Uint8Array(), run: new Uint8Array() }, 0)
      return 0
    }
    // The first call may stop the run to load it. So the answer never says whether it was there
    const verifier = loadedProcessProofVerifier()
    const input = { proof: bytes(proofPtr, pl), run: bytes(runPtr, rl), ...(of === 'image' && ptr === 0 ? {} : { [of]: bytes(ptr, len) }) }
    let told = 1
    try {
      if (all === undefined) verifier.verify(input, new FuelMeter(ZK_VERIFY_BUDGET))
      else checkZkOf(verifier, input.proof, input.run, all)
    } catch (error) {
      if (error instanceof HostFaultError) throw error
      told = error instanceof FuelExhaustedError ? -3 : 0
    }
    host.proofChecked?.(input, told)
    return told
  }
  return {
    // `image`: 32 bytes that a hidden program is known by, which the caller has decided to trust. 0: by no program in particular, and there is no such proof.
    zk_verify: (proofPtr: number, proofLen: number, runPtr: number, runLen: number, imagePtr: number) => checked(proofPtr, proofLen, runPtr, runLen, 'image', imagePtr, 32),
    // The verifier reads the module itself, so nobody has to be trusted for it.
    zk_verify_module: (proofPtr: number, proofLen: number, runPtr: number, runLen: number, modulePtr: number, moduleLen: number) =>
      checked(proofPtr, proofLen, runPtr, runLen, 'module', modulePtr, moduleLen >>> 0),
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
