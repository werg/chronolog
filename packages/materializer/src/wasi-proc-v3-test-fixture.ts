// A device's store and derivation table over one-shot `wasi-proc-v3` programs, for the tests of what
// a run is recorded to have read.
import binaryen from 'binaryen'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { DerivationTable, type DerivationClaim, type DerivePolicy } from './derivation-table.js'
import type { DeriveView } from './derive-bridge.js'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { jobsOnlySandbox } from './sandbox.fixture.js'

export function wat(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

/** The links of a node that names what `text` does, in order. */
export const linksIn = (text: string): string[] => [...new Set([...text.matchAll(/cas:sha256-([0-9a-f]{64})/gu)].map(match => match[1]!))].sort()

export async function device() {
  const bytes = new MemoryBytesStore(), cas = new ContentAddressedStore({ store: bytes })
  const put = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  const describeProgram = async (root: Uint8Array, child: Uint8Array = root, queriesLog = false) => putWasiProcV3Descriptor(cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: await put(root), packages: { child: await put(child) },
    maxFuel: 50_000_000, maxMemoryBytes: 4 << 20, ...(queriesLog ? { queriesLog: true } : {}),
  })
  /** A context whose drive holds `files`; null makes a directory, an object an entry as given. */
  const drive = async (files: Record<string, Uint8Array | null | Readonly<Record<string, JsonValue>>>): Promise<JsonValue> => {
    const entry = (path: string, value: JsonValue) => ({ type: 'set' as const, key: utf8(path), value: utf8(JSON.stringify({ path, version: 1, updatedAtMs: 0, ...value as object })) })
    const ops = [entry('/', { kind: 'dir', ino: 1, mode: 0o755 })]
    for (const [path, bytes] of Object.entries(files)) ops.push(bytes === null ? entry(path, { kind: 'dir', ino: ops.length + 1, mode: 0o755 }) : entry(path, { kind: 'file', ino: ops.length + 1, mode: 0o755, ...(bytes instanceof Uint8Array ? { size: bytes.byteLength, ref: await put(bytes) } : bytes) }))
    ops.sort((a, b) => Buffer.compare(a.key, b.key))
    const root = mutateProllyTreeSync(cas, createEmptyProllyTreeSync(cas, { keyMode: 'order-keyed', domain: 'chronolog/vfs/dentry/v1', partition: 'public' }), ops,
      { partition: 'public', readPartition: 'public', onMissingCas: hash => { throw new Error(`missing:${hash}`) } })
    return { drive: { format: 'chronolog-vfs/v2', treeRoot: casRef(root) } }
  }
  const store = async (value: JsonValue) => casRef(await cas.put(utf8(canonicalJson(value)), [], 'public'))
  const claim = async (output: JsonValue, reads: JsonValue): Promise<DerivationClaim> =>
    ({ runtime: WASI_PROC_V3_PROFILE, signerHex: '1'.repeat(64), outputRoot: await store(output), readsRoot: await store(reads), factId: 'f'.repeat(64) })
  /** One device's table: `ask` answers, and says whether it ran the program for it. */
  const table = (fn: string, claims: readonly DerivationClaim[] = [], mode: 'execute' | 'trust' = claims.length > 0 ? 'trust' : 'execute') => {
    let runs = 0
    const policy: DerivePolicy = mode === 'execute' ? { mode } : { mode, trustedSigners: '*', threshold: 1 }
    const t = new DerivationTable({
      cas, allowed: new Set([fn]), policy, claims: () => claims, onRun: () => { runs++ },
      sandbox: jobsOnlySandbox('no reducer runs here'),
    })
    return async (context: JsonValue, view?: DeriveView, env: Readonly<Record<string, string>> = {}) => {
      const request = { fn, inputs: { args: ['a'], ...(Object.keys(env).length > 0 ? { env } : {}) }, context, reads: true }
      const before = runs
      await t.resolve(request, view)
      const answer = t.answer(request, view) as { output: { rejected?: string; exitCode?: number }; reads: JsonValue }
      return { outcome: answer.output.rejected ?? answer.output.exitCode, ran: runs > before, described: answer.reads, known: t.known(request)! }
    }
  }
  return { bytes, cas, describeProgram, drive, claim, table }
}
