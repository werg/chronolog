/**
 * For tests of a state that the log knows only as commitments (docs/PRIVATE_STATE.md): the programs that are proved, in sealed runs, and the program that keeps the state.
 * The one thing that is stood in for is the check of the receipt: `checker` checks all else that `zk verify` does.
 */
import { readFileSync } from 'node:fs'
import { bytesToBase64, bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { expect } from 'vitest'
import type { DeriveHost } from '../../materializer/src/derive-bridge.js'
import { QuickJsSandbox } from '../../materializer/src/quickjs-sandbox.js'
import { DEFAULT_RUNTIME_MANIFEST } from '../../protocol/src/reducers.js'
import { seedStandardModules } from '../../materializer/src/std-modules.js'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../materializer/src/wasi-proc-v3.js'
import { openWasiProcessFields, parseWasiProcessSealedJournal, readWasiProcessOpenings, runWasiProcessForProof, type WasiProcessOpening } from '../../materializer/src/wasi-process-proof.js'
import { privateStateRun } from './private-state.js'
import { KEPT_CODE_REF, PRIVATE_BALANCE_REF, PRIVATE_HISTORY_REF, PRIVATE_NOTES_REF, RUN_AXIOMS_REF } from './sealed-programs.generated.js'

export const LOG = '12'.repeat(32), ANN = 'aa'.repeat(32), BEN = 'bb'.repeat(32), CHECKER = `cas:sha256-${'c'.repeat(64)}`
const BUILTINS = Object.fromEntries(['crypto', 'blob', 'prolly'].map(name => [`chronolog:${name}`, DEFAULT_RUNTIME_MANIFEST.builtins[`chronolog:${name}`]]))
export const h = (n: number) => n.toString(16).padStart(64, '0')
export const amount = (n: bigint) => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, n, true); return out }

const checker: DeriveHost = {
  answer({ fn, inputs }) {
    const { args, stdin } = inputs as { args: string[]; stdin: string }, { journal, openings } = JSON.parse(stdin) as { journal: string; openings: WasiProcessOpening[] }
    expect([fn, ...args.slice(0, 5)]).toEqual([CHECKER, 'zk', 'verify', '-', '--json', '--purpose'])
    const statement = parseWasiProcessSealedJournal(journal)
    const refused = statement.purpose !== args[5]
    const opened = Object.fromEntries(Object.entries(readWasiProcessOpenings(statement, openings)).map(([field, value]) => [field, new TextDecoder().decode(value)]))
    return { output: refused ? { exitCode: 1, stdout: '', stderr: 'zk: the proof is for something else (--purpose)\n' } : { exitCode: 0, stdout: `${JSON.stringify({ journal: bytesToHex(sha256Sync(utf8(journal))), purpose: statement.purpose, opened })}\n`, stderr: '' } }
  },
  resolve: () => Promise.reject(new Error('it answers at once')),
}

export interface SealedStandIn { readonly journal: string; readonly openings: readonly WasiProcessOpening[] }
/** For `checkPrivateHistory`: again all but the receipt. */
export const checkSealed = (proof: SealedStandIn, { purpose }: { readonly purpose: string }) => {
  const statement = parseWasiProcessSealedJournal(proof.journal)
  if (statement.purpose !== purpose) return Promise.reject(new Error('WASI_PROCESS_PURPOSE_MISMATCH'))
  return Promise.resolve({ opened: readWasiProcessOpenings(statement, proof.openings) })
}

/** A topic with the module, and whoever proves for it. */
export async function topicOf(name: 'kept-code' | 'private-balance' | 'private-history' | 'private-notes' | 'run-axioms', state: JsonValue, topic = 'purse', counts = { 'kept-code': KEPT_CODE_REF, 'private-history': PRIVATE_HISTORY_REF, 'private-notes': PRIVATE_NOTES_REF, 'private-balance': PRIVATE_BALANCE_REF, 'run-axioms': RUN_AXIOMS_REF }[name], by: JsonValue = { checker: CHECKER }) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas), sandbox = new QuickJsSandbox()
  const put = async (module: Uint8Array) => casRef((await putBlobDag(cas, module, 'public')).hash), program = await put(new Uint8Array(readFileSync(new URL(`../wasm/${name}.wasm`, import.meta.url))))
  let now = state, seq = 0
  const invoke = async (method: 'reduce' | 'query', author: string, intent: string, payload: JsonValue) => {
    const opId = h(++seq)
    const res = await sandbox.invoke({
      imports, builtins: BUILTINS, moduleSpecifier: 'chronolog/private-state', exportName: 'default', method, logId: LOG, state: now, payload, topics: { [topic]: now }, derive: checker,
      config: { program: counts, ...by as object, adds: 'publisher' },
      tx: { logId: LOG, author, authorTimestampMs: 1, operationId: opId, opId, intent, updates: [{ topic, input: payload, intent }], updateIndex: 0, visibility: 'public' },
      authorityGrants: { [ANN]: ['publisher'] }, cas, casPartition: 'public', readOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 50_000_000,
    } as unknown as Parameters<QuickJsSandbox['invoke']>[0])
    if (!res.ok) throw new Error(JSON.stringify(res))
    return res.value
  }
  /** Runs the program sealed and gives its proof but for the receipt, or why it refused. */
  const prove = async (stdin: Uint8Array, { author = ANN, says, at = topic, opens, args, module }: { author?: string; says?: JsonValue; at?: string; opens?: readonly string[]; args?: readonly string[]; module?: string } = {}) => {
    const to = privateStateRun({ log: LOG, topic: at, author, ...(says === undefined ? {} : { says }) }), salt = new Uint8Array(32).fill(7 + seq)
    const run = await runWasiProcessForProof({
      cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: module ?? program, maxFuel: 100_000_000, maxMemoryBytes: 256 * 65536 },
      inputs: { args: [...args ?? to.args], timeMs: 0, intentId: 'x', stdinBase64: bytesToBase64(stdin) }, context: {}, partition: 'public', salt, purpose: to.purpose,
    })
    const { exitCode, stderr } = run.output as { exitCode: number; stderr: string }
    const openings = openWasiProcessFields(salt, run.sealed!.values, (opens ?? to.opens) as typeof to.opens)
    return { why: exitCode === 0 ? null : stderr, journal: run.journal, values: run.sealed!.values, salt, fuel: run.statement.fuel.used, id: bytesToHex(sha256Sync(utf8(run.journal))), proof: casRef((await putBlobDag(cas, utf8(JSON.stringify({ journal: run.journal, openings })), 'public')).hash), sealed: { journal: run.journal, openings } }
  }
  const send = async (intent: string, payload: JsonValue, author = ANN): Promise<string> => {
    const out = await invoke('reduce', author, intent, payload) as { ok: boolean; code: string; state: JsonValue }
    if (out.ok) now = out.state
    return out.ok ? 'ok' : out.code
  }
  return { send, prove, put, state: () => now as Record<string, JsonValue>, query: (payload: JsonValue) => invoke('query', ANN, 'query', payload) }
}

