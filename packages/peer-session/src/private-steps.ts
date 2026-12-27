/**
 * One step of a private state (docs/PRIVATE_STATE.md) by its owner's own device: the program runs here, what it says goes into the log at once, and the proof
 * follows when it is made. Nothing waits for the proof.
 */
import { bytesToBase64, bytesToHex, principalOf, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import {
  proveWasmNative, putWasiProcessProof, runWasiProcessForProof, showWasiProcessRun, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, wasiProcessProofBundle, type WasiRunLane, wasmNativeAsk,
} from '@chronolog/materializer'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import type { LogApplicationSession, LogOperation } from './log-application.js'
import { privateStateRun } from './private-state.js'

export interface PrivateStep {
  readonly topic: string
  readonly command: 'advance' | 'spend'
  /** The program's input (`advanceInput`, `spendInput`). It stays on this device. */
  readonly input: Uint8Array
  /** Public words that the step is for. */
  readonly says?: JsonValue
  /** Stops the run and the proof. A step that the log has already stays there without a proof. */
  readonly signal?: AbortSignal
}
export interface PrivateStepMade {
  /** The run's name, by which the topic's state has it under `unproven`. */
  readonly run: string
  /** What the program says. Others know it as the author's word until the proof is there. */
  readonly said: JsonValue
  /** The write that shows the run. */
  readonly shown: LogOperation
  /**
   * The write with the proof, by which the state moves, once it is made: seconds for one amount, a minute for notes. It needs this device until then: only here is the input. If it fails, the state
   * is as before, and the step can be made again. A run that is too large to be proved is refused within seconds (`PRIVATE_STEP_TOO_LARGE`), and what `shown` wrote stays.
   */
  readonly proven: Promise<LogOperation>
}

/** Enough for `private-balance` and `private-notes`, and as much as a proof can be made of. */
const LIMITS = { maxFuel: 100_000_000, maxMemoryBytes: 256 * 65536 }
/** What a checker takes (`WASI_PROCESS_PROOF_ALLOCATION_FAILED`). */
const MOST_MODULE_BYTES = 2 * 1024 * 1024

const refused = (code: string, why: string): Error => Object.assign(new Error(`${code}: ${why}`), { code })

/** `lane`: where the proof is made. Without one this thread makes it, and does nothing else meanwhile. */
export async function privateStep(app: LogApplicationSession, lane: Pick<WasiRunLane, 'prove'> | undefined, step: PrivateStep): Promise<PrivateStepMade> {
  const { topic, command, input, says, signal } = step, { session, cas, identity } = app
  signal?.throwIfAborted()
  const domain = session.domainOf(topic), binding = session.bindings().find(b => b.topics.includes(topic))
  const { program, checker } = (binding?.config ?? {}) as { program?: unknown; checker?: unknown }
  if (typeof program !== 'string' || typeof checker !== 'string') throw refused('PRIVATE_STEP_TOPIC', `${topic} doesn't go by the proofs of a program`)
  const programHash = parseCasRef(program), partition = session.privateDomains().includes(domain) ? 'private' : 'public'
  if (await cas.get(programHash, 'any') === null) await session.fetchContent([programHash])
  const module = await readBlobDag(cas, programHash, 'any', { maxBytes: MOST_MODULE_BYTES })
  if (module === null) throw refused('PRIVATE_STEP_PROGRAM', `${program} is not there`)

  // In a store of its own: nothing of the input gets to where content is kept or handed on
  const own = new ContentAddressedStore({ store: new MemoryBytesStore() }), to = privateStateRun({ log: session.logId, topic, author: principalOf(identity.id), ...(says === undefined ? {} : { says }) })
  await putBlobDag(own, module, 'public')
  const run = await runWasiProcessForProof({
    cas: own, partition: 'public', context: {}, salt: crypto.getRandomValues(new Uint8Array(32)), place: to.place,
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, ...LIMITS },
    inputs: { args: [...to.args], timeMs: 0, intentId: 'private-step', stdinBase64: bytesToBase64(input) },
  })
  const { exitCode, stdout, stderr } = run.output as { exitCode?: number; stdout?: string; stderr?: string }
  if (exitCode !== 0) throw refused('PRIVATE_STEP_REFUSED', stderr?.trim() || 'the program refused')
  const said = JSON.parse(stdout ?? '') as JsonValue
  signal?.throwIfAborted()

  const send = async (field: 'run' | 'proof', bytes: Uint8Array): Promise<LogOperation> => {
    const { hash } = await putBlobDag(cas, bytes, partition)
    return app.submit({ updates: [{ topic, command, input: { [field]: casRef(hash), ...(says === undefined ? {} : { says }) } }], content: [hash] })
  }
  const shown = await send('run', showWasiProcessRun(run, to.opens))
  const prove = async (): Promise<LogOperation> => {
    const ending = signal === undefined ? app.signal : AbortSignal.any([app.signal, signal]), asked = wasmNativeAsk(run, module)
    const { run: name, receipt } = await (lane === undefined ? proveWasmNative(asked) : lane.prove(asked, ending)).catch((error: unknown) => {
      throw String(error).includes('WASM_NATIVE_TOO_LARGE') ? refused('PRIVATE_STEP_TOO_LARGE', 'this device can\'t prove so long a run. The log has the step, without a proof') : error
    })
    ending.throwIfAborted()
    // The prover ran the program itself. If it came to another run, the log would refuse the proof
    if (bytesToHex(name) !== bytesToHex(run.stated.run)) throw refused('PRIVATE_STEP_PROOF', 'the proof is of another run')
    const certificate = await putWasiProcessProof(own, { profile: 'wasm-native/v1', engine: 'program', image: programHash, receipt, run, open: to.opens })
    return send('proof', utf8(JSON.stringify(await wasiProcessProofBundle(own, certificate))))
  }
  const proven = prove()
  proven.catch(() => undefined) // Whoever wants to know asks `proven`
  return { run: bytesToHex(run.stated.run), said, shown, proven }
}
