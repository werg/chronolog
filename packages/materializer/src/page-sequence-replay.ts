/**
 * The replay form of a page-fact sequence statement (docs/VERIFIABLE_SHARING.md, Tier R): the page
 * core (`proofs/sequence/page/core::replay_projection`) compiled to a zero-import wasm module
 * (`rust/page-replay`, pinned as `PAGE_REPLAY_CAS_REF`). A receiver runs it over the signed facts
 * itself: every ML-DSA-65 signature is checked and the program evaluated in one run, and the result
 * is the journal the projection guest would commit, so replay and proof certificates state the same
 * thing. Nothing a publisher sends selects the program.
 */
import { base64ToBytes, encodeCanonicalCbor, type CborValue } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, computeCasHash } from '@chronolog/records'
import { PAGE_REPLAY_CAS_REF } from './page-replay-artifact.js'
import { normalizePageSequenceProgram, readPageSequenceJournal, type PageSequenceProgram, type PageSequenceProjection } from './page-sequence-proof.js'

/** Facts one replay run covers (the core's `REPLAY_MAX_FACTS`). */
export const PAGE_SEQUENCE_REPLAY_MAX_FACTS = 8192

/** One signed fact as the page core reads it: its signed payload (`encodeUnsignedFactPayload`) and signature. */
export interface PageSequenceReplayFact { readonly payload: Uint8Array; readonly signature: Uint8Array }

export interface PageSequenceReplayOptions {
  /** The module's bytes (checked against `PAGE_REPLAY_CAS_REF`); default: the embedded copy. */
  readonly wasm?: Uint8Array
  /** A precompiled module, for runtimes that refuse to compile wasm at run time (static Workers). */
  readonly module?: WebAssembly.Module
}

interface ReplayExports {
  readonly memory: WebAssembly.Memory
  input(len: number): number
  run(): number
  output_ptr(): number
  output_len(): number
}

let embedded: Promise<WebAssembly.Module> | null = null
const compiled = new WeakMap<Uint8Array, Promise<WebAssembly.Module>>()

async function moduleFor(options: PageSequenceReplayOptions): Promise<WebAssembly.Module> {
  if (options.module !== undefined) return options.module
  if (options.wasm !== undefined) {
    const bytes = options.wasm
    let m = compiled.get(bytes)
    if (m === undefined) {
      if (casRef(computeCasHash(bytes, [])) !== PAGE_REPLAY_CAS_REF) throw new Error('PAGE_SEQUENCE_REPLAY_PROGRAM_MISMATCH')
      m = WebAssembly.compile(Uint8Array.from(bytes))
      compiled.set(bytes, m)
    }
    return m
  }
  // The module is large: load it only when a page-sequence replay runs
  embedded ??= import('./page-replay-wasm.js').then(({ PAGE_REPLAY_WASM_BASE64 }) => {
    const bytes = base64ToBytes(PAGE_REPLAY_WASM_BASE64)
    if (casRef(computeCasHash(bytes, [])) !== PAGE_REPLAY_CAS_REF) throw new Error('PAGE_SEQUENCE_REPLAY_PROGRAM_MISMATCH')
    return WebAssembly.compile(Uint8Array.from(bytes))
  })
  return embedded
}

/** The page core's witness (`PageWitness`, mode `replay`): the facts in one batch. */
export function encodePageReplayWitness(input: {
  readonly source: string
  readonly label: string
  readonly program: PageSequenceProgram
  readonly facts: readonly PageSequenceReplayFact[]
}): Uint8Array {
  const map = (entries: readonly (readonly [string, CborValue])[]): ReadonlyMap<string, CborValue> => new Map(entries)
  return encodeCanonicalCbor(map([
    ['mode', 'replay'],
    ['source', input.source],
    ['label', input.label],
    // The batch salt only hides fact ids in a proof's commitment; a replay discloses the facts
    ['batches', [map([['salt', new Uint8Array(32)], ['facts', input.facts.map(f => map([['payload', f.payload], ['signature', f.signature]]))]])]],
    ['program', JSON.stringify(input.program)],
    ['snapshot_salt', new Uint8Array(0)],
  ]))
}

/**
 * Evaluate `program` over exactly these facts of the page log `source` (all carrying `label`) with
 * the pinned replay module. Throws `PAGE_SEQUENCE_REPLAY_REFUSED:<code>` with the core's refusal
 * code (`invalid_signature`, `source_mismatch`, `fact_limit`, ...), or `PAGE_SEQUENCE_REPLAY_TRAP`.
 */
export async function replayPageSequence(input: {
  readonly source: string
  readonly label: string
  readonly program: PageSequenceProgram
  readonly facts: readonly PageSequenceReplayFact[]
}, options: PageSequenceReplayOptions = {}): Promise<PageSequenceProjection> {
  const program = normalizePageSequenceProgram(input.program)
  if (input.facts.length > PAGE_SEQUENCE_REPLAY_MAX_FACTS) throw new Error('PAGE_SEQUENCE_REPLAY_REFUSED:fact_limit')
  const witness = encodePageReplayWitness({ ...input, program })
  const instance = await WebAssembly.instantiate(await moduleFor(options), {})
  const x = instance.exports as unknown as ReplayExports
  let status: number
  let output: Uint8Array
  try {
    const at = x.input(witness.length)
    new Uint8Array(x.memory.buffer, at, witness.length).set(witness)
    status = x.run()
    output = new Uint8Array(x.memory.buffer, x.output_ptr(), x.output_len()).slice()
  } catch (error) {
    if (error instanceof WebAssembly.RuntimeError || error instanceof RangeError) throw new Error('PAGE_SEQUENCE_REPLAY_TRAP', { cause: error })
    throw error
  }
  if (status !== 0) throw new Error(`PAGE_SEQUENCE_REPLAY_REFUSED:${new TextDecoder().decode(output)}`)
  const p = readPageSequenceJournal(output)
  if (p.source !== input.source || p.label !== input.label ||
      canonicalJson(p.program as unknown as JsonValue) !== canonicalJson(program as unknown as JsonValue)) throw new Error('PAGE_SEQUENCE_REPLAY_STATEMENT_MISMATCH')
  return p
}
