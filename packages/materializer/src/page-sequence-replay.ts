/**
 * The replay form of a page-fact sequence statement (docs/VERIFIABLE_SHARING.md, Tier R): the page
 * core (`proofs/sequence/page/core::replay_projection`) compiled to a zero-import wasm module
 * (`rust/page-replay`, pinned as `PAGE_REPLAY_CAS_REF`). A receiver runs it over the signed facts
 * itself: every ML-DSA-65 signature is checked and the program evaluated in one run, and the result
 * is the journal the projection guest would commit, so replay and proof certificates state the same
 * thing. Nothing a publisher sends selects the program.
 */
import { encodeCanonicalCbor, type CborValue } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { PAGE_REPLAY_CAS_REF } from './page-replay-artifact.js'
import { runPinnedProgram, type PinnedProgram, type PinnedProgramOptions } from './pinned-program.js'
import { normalizePageSequenceProgram, readPageSequenceJournal, type PageSequenceProgram, type PageSequenceProjection } from './page-sequence-proof.js'

/** Facts one replay run covers (the core's `REPLAY_MAX_FACTS`). */
export const PAGE_SEQUENCE_REPLAY_MAX_FACTS = 8192

/** One signed fact as the page core reads it: its signed payload (`encodeUnsignedFactPayload`) and signature. */
export interface PageSequenceReplayFact { readonly payload: Uint8Array; readonly signature: Uint8Array }

export type PageSequenceReplayOptions = PinnedProgramOptions

const PAGE_REPLAY: PinnedProgram = {
  code: 'PAGE_SEQUENCE_REPLAY', casRef: PAGE_REPLAY_CAS_REF,
  embedded: () => import(/*! @chronolog-lazy */ './page-replay-wasm.js').then(m => m.PAGE_REPLAY_WASM_BASE64),
}

/** The page core's witness (`PageWitness`, mode `replay`): the facts in one batch. */
export function encodePageReplayWitness(input: {
  readonly source: string
  readonly label: string
  readonly program: PageSequenceProgram
  readonly facts: readonly PageSequenceReplayFact[]
  /** The salt of a `snapshot` output's commitment (32 bytes); none for other outputs. */
  readonly snapshotSalt?: Uint8Array
  /** The source's genesis node (`encodeKernelCbor(genesis)`): the core judges a copy's family commands and imports by it. */
  readonly genesis?: Uint8Array
}): Uint8Array {
  const map = (entries: readonly (readonly [string, CborValue])[]): ReadonlyMap<string, CborValue> => new Map(entries)
  return encodeCanonicalCbor(map([
    ['mode', 'replay'],
    ['source', input.source],
    ['label', input.label],
    // The batch salt only hides fact ids in a proof's commitment; a replay discloses the facts
    ['batches', [map([['salt', new Uint8Array(32)], ['facts', input.facts.map(f => map([['payload', f.payload], ['signature', f.signature]]))]])]],
    ['program', JSON.stringify(input.program)],
    ['snapshot_salt', input.snapshotSalt ?? new Uint8Array(0)],
    ...(input.genesis === undefined ? [] : [['genesis', input.genesis] as const]),
  ]))
}

/**
 * Evaluate `program` over exactly these facts of the page log `source` (all carrying `label`) with
 * the pinned replay module. Throws `PAGE_SEQUENCE_REPLAY_REFUSED:<code>` with the core's refusal
 * code (`invalid_signature`, `source_mismatch`, `fact_limit`, ...), or `PAGE_SEQUENCE_REPLAY_TRAP`.
 * `genesis` (the source's genesis node) is needed for a copy's family commands and for imports.
 */
export async function replayPageSequence(input: {
  readonly source: string
  readonly label: string
  readonly program: PageSequenceProgram
  readonly facts: readonly PageSequenceReplayFact[]
  readonly snapshotSalt?: Uint8Array
  readonly genesis?: Uint8Array
}, options: PageSequenceReplayOptions = {}): Promise<PageSequenceProjection> {
  const program = normalizePageSequenceProgram(input.program)
  if (input.facts.length > PAGE_SEQUENCE_REPLAY_MAX_FACTS) throw new Error('PAGE_SEQUENCE_REPLAY_REFUSED:fact_limit')
  const output = await runPinnedProgram(PAGE_REPLAY, encodePageReplayWitness({ ...input, program }), options)
  const p = readPageSequenceJournal(output)
  if (p.source !== input.source || p.label !== input.label ||
      canonicalJson(p.program as unknown as JsonValue) !== canonicalJson(program as unknown as JsonValue)) throw new Error('PAGE_SEQUENCE_REPLAY_STATEMENT_MISMATCH')
  return p
}
