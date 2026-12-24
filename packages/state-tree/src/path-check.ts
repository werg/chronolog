/**
 * What a log says at a path, for somebody who has neither the log nor a connection: a Worker, a program, another log (docs/STATE_TREE.md §9).
 *
 * The answer never comes alone. With it stand the signers one believes in taking it, and as of when it is: a signature shows that these keys
 * said it, and nothing more. A single key can say what it likes.
 *
 * The way there, all of it from whoever answers:
 *
 *     the log's first signers  →  its steps, each with the entries that made it  →  votes under the last one  →  their root  →  the path
 *
 * The first signers, the domain and the path come from whoever asks.
 */
import type { StepName } from '@chronolog/canonical'
import { keysBeside, type WholeKey } from '@chronolog/kernel'
import { type Answer, check } from './check.js'
import { checkRoot, type LogSigners, type RootAnswer, type ShownEntry, type ShownStep, walkSteps } from './signers.js'
import type { Path } from './value.js'

export interface PathQuestion {
  readonly from: LogSigners
  readonly domain: string
  /** From the top of the domain's state, so the topic comes first. */
  readonly path: Path
  /** What an earlier answer rested on. One that doesn't go through this step, or is older, is refused: else somebody with enough old keys leads back to before a removal. */
  readonly seen?: { readonly step: StepName; readonly throughMs: number }
}

export interface PathEvidence {
  readonly steps: readonly ShownStep[]
  /** One of each signer, all with the same root, with the parts `under` and `root`. */
  readonly votes: readonly ShownEntry[]
  /** The whole keys of those who signed the steps and votes, each once, in any order. */
  readonly keys: readonly WholeKey[]
  readonly proof: Uint8Array
}

export interface PathAnswer extends Omit<RootAnswer, 'root' | 'picture'> {
  /** What stands there; `{ found: false }`: nothing does. */
  readonly answer: Answer
  /** To start from the next time. */
  readonly signers: LogSigners
}

/** Checks all of it and gives the answer with whom it rests on. Throws if anything is wrong or missing. */
export function checkPath({ from, domain, path, seen }: PathQuestion, { steps, votes, keys, proof }: PathEvidence): PathAnswer {
  const keyOf = keysBeside(keys), signers = walkSteps(from, steps, keyOf, seen?.step), { root, picture: _, ...rest } = checkRoot(signers, domain, votes, keyOf, seen?.throughMs)
  return { answer: check(root, path, proof), ...rest, signers }
}
