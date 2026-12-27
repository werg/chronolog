/**
 * For tests of a state that the log knows only as commitments (docs/PRIVATE_STATE.md): the programs that are proved, in sealed runs, and the program that keeps the state.
 * The one thing that is stood in for is the check of the receipt: `checker` checks all else that `zk verify` does.
 */
import { readFileSync } from 'node:fs'
import { base64ToBytes, bytesToBase64, bytesToHex, decodeUtf8, type RunField, runJournal, seeRun, sha256Sync, stateRun, takeRun, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { expect } from 'vitest'
import { type DeriveHost, deriveInputsRef } from '../../materializer/src/derive-bridge.js'
import { QuickJsSandbox } from '../../materializer/src/quickjs-sandbox.js'
import { DEFAULT_RUNTIME_MANIFEST } from '../../protocol/src/reducers.js'
import { seedStandardModules } from '../../materializer/src/std-modules.js'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../materializer/src/wasi-proc-v3.js'
import { type OpenFields, runWasiProcessForProof, showWasiProcessRun } from '../../materializer/src/wasi-process-proof.js'
import { privateStateRun } from './private-state.js'
import { readableRun } from './run-axioms.js'
import { asSlice } from './slice-stand-in.js'
import { KEPT_CODE_REF, PRIVATE_BALANCE_REF, PRIVATE_HISTORY_REF, PRIVATE_NOTES_REF, RUN_AXIOMS_REF } from './sealed-programs.generated.js'
import { standInReceipt } from './sealed-stand-in.js'

export const LOG = '12'.repeat(32), ANN = 'aa'.repeat(32), BEN = 'bb'.repeat(32), CHECKER = `cas:sha256-${'c'.repeat(64)}`
const BUILTINS = Object.fromEntries(['crypto', 'blob', 'prolly'].map(name => [`chronolog:${name}`, DEFAULT_RUNTIME_MANIFEST.builtins[`chronolog:${name}`]]))
export const h = (n: number) => n.toString(16).padStart(64, '0')
export const amount = (n: bigint) => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, n, true); return out }

const checkerOf = (content: ReadonlyMap<string, Uint8Array>): DeriveHost => ({
  answer({ fn, inputs }) {
    // As a real one: more than 64 KiB is refused here
    deriveInputsRef(inputs)
    const { args, stdinRef } = inputs as { args: string[]; stdinRef: string }, { shown } = JSON.parse(decodeUtf8(content.get(stdinRef)!)) as { shown: string }
    expect([fn, ...args.slice(0, 5)]).toEqual([CHECKER, 'zk', 'verify', '-', '--json', '--place'])
    const seen = seeRun(bytes => bytesToHex(sha256Sync(bytes)), base64ToBytes(shown))!
    return { output: seen.place !== args[5] ? { exitCode: 1, stdout: '', stderr: 'zk: the proof is for something else (--place)\n' } : { exitCode: 0, stdout: `${JSON.stringify(seen)}\n`, stderr: '' } }
  },
  resolve: () => Promise.reject(new Error('it answers at once')),
})

/** A run as its owner shows it. */
export type SealedStandIn = Uint8Array
/** What a run opens, by its own word. */
export const openedOf = (shown: Uint8Array): OpenFields => Object.fromEntries(Object.entries(takeRun(shown)!.open).map(([field, { bytes }]) => [field, bytes]))
/** For `checkPrivateHistory`: again all but the receipt. */
export const checkSealed = (proof: SealedStandIn, { place }: { readonly place: string }) => {
  const opened = openedOf(proof)
  if (bytesToHex(opened.place!) !== place) return Promise.reject(new Error('WASI_PROCESS_PLACE_MISMATCH'))
  return Promise.resolve({ opened })
}

/** A topic with the module, and whoever proves for it. */
export async function topicOf(name: 'kept-code' | 'private-balance' | 'private-history' | 'private-notes' | 'run-axioms', state: JsonValue, topic = 'purse', counts = { 'kept-code': KEPT_CODE_REF, 'private-history': PRIVATE_HISTORY_REF, 'private-notes': PRIVATE_NOTES_REF, 'private-balance': PRIVATE_BALANCE_REF, 'run-axioms': RUN_AXIOMS_REF }[name], by: JsonValue = { checker: CHECKER }) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas), sandbox = new QuickJsSandbox()
  const content = new Map<string, Uint8Array>()
  const put = async (bytes: Uint8Array) => { const ref = casRef((await putBlobDag(cas, bytes, 'public')).hash); content.set(ref, bytes); return ref }
  const program = await put(new Uint8Array(readFileSync(new URL(`../wasm/${name}.wasm`, import.meta.url))))
  let now = state, seq = 0
  const invoke = async (method: 'reduce' | 'query', author: string, intent: string, payload: JsonValue) => {
    const opId = h(++seq)
    const res = await sandbox.invoke({
      imports, builtins: BUILTINS, moduleSpecifier: 'chronolog/private-state', exportName: 'default', method, logId: LOG, state: now, payload, topics: { [topic]: now }, derive: checkerOf(content),
      config: { program: counts, ...by as object, adds: 'publisher' },
      tx: { logId: LOG, author, authorTimestampMs: 1, operationId: opId, opId, intent, updates: [{ topic, input: payload, intent }], updateIndex: 0, visibility: 'public' },
      authorityGrants: { [ANN]: ['publisher'] }, cas, casPartition: 'public', readOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 50_000_000,
    } as unknown as Parameters<QuickJsSandbox['invoke']>[0])
    if (!res.ok) throw new Error(JSON.stringify(res))
    return res.value
  }
  /** Runs the program sealed and gives its proof but for the receipt, or why it refused. */
  const prove = async (stdin: Uint8Array, { author = ANN, says, at = topic, opens, args, module, rules, slice }: { /** Its outcome, if it is to be a slice of a job and no whole run. */ slice?: Uint8Array; /** Says that the run went by these. */ rules?: string; author?: string; says?: JsonValue; at?: string; opens?: readonly RunField[]; args?: readonly string[]; module?: string } = {}) => {
    const to = privateStateRun({ log: LOG, topic: at, author, ...(says === undefined ? {} : { says }) }), salt = new Uint8Array(32).fill(7 + seq)
    const made = await runWasiProcessForProof({
      cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: module ?? program, maxFuel: 100_000_000, maxMemoryBytes: 256 * 65536 },
      inputs: { args: [...args ?? to.args], timeMs: 0, intentId: 'x', stdinBase64: bytesToBase64(stdin) }, context: {}, partition: 'public', salt, place: to.place,
    })
    const fields = { ...made.fields, ...(rules === undefined ? {} : { rules: utf8(rules) }) }, stated = stateRun(salt, fields)
    const whole = { ...made, fields, stated, journal: runJournal(stated.run, made.journal.subarray(32)) }
    const run = slice === undefined ? whole : asSlice(whole, salt, slice)
    const { exitCode, stderr } = run.output as { exitCode: number; stderr: string }
    const sealed = showWasiProcessRun(run, opens ?? to.opens)
    return {
      why: exitCode === 0 ? null : stderr, run, journal: run.journal, values: run.fields, salt, fuel: run.fuelUsed, id: bytesToHex(run.stated.run), sealed,
      proof: await put(utf8(JSON.stringify({ shown: bytesToBase64(sealed) }))), handed: await put(sealed),
      /** For a program that checks it. */
      read: (reads: readonly RunField[], receipt = standInReceipt(run.journal)) => readableRun(run, reads, receipt),
    }
  }
  const send = async (intent: string, payload: JsonValue, author = ANN): Promise<string> => {
    const out = await invoke('reduce', author, intent, payload) as { ok: boolean; code: string; state: JsonValue }
    if (out.ok) now = out.state
    return out.ok ? 'ok' : out.code
  }
  return { send, prove, put, state: () => now as Record<string, JsonValue>, query: (payload: JsonValue) => invoke('query', ANN, 'query', payload) }
}

