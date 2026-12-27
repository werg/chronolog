/**
 * That one root of a log follows from another, as far as a private topic goes (docs/PRIVATE_STATE.md, "From one root to another"): the question for `root-follows`, which its owner
 * keeps, and the answer, which a sealed process proof opens. Of the later root nobody has to be believed that the topic was changed by its rules.
 */
import { concatBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import { encodeKernelCbor, shownPart, type ShownRow, type ShownRows } from '@chronolog/kernel'
import type { OpenFields } from '../../materializer/src/wasi-process-proof.js'
import { number, type RunToRead, runToRead, value } from './run-axioms.js'
import { saidBy } from './said-by.js'
import type { PrivateRules } from './private-history.js'
import { PRIVATE_HISTORY_REF, ROOT_FOLLOWS_REF } from './sealed-programs.generated.js'

const ANSWER = 'chronolog-root-follows/v1'
export const ROOT_FOLLOWS_ARGS: readonly string[] = ['root-follows']

/** What has to be shown under both roots (`app.show`). A topic that a template made has its program in a row of its own like any other. */
export const rootFollowsRows = (topic: string): readonly ShownRow[] =>
  [['topic', topic, 'head'], ['program', topic]].map(path => ({ path, taker: null }))

export interface RootFollowsAsk {
  readonly log: string
  readonly topic: string
  /** Whether the answer names the topic. */
  readonly named: boolean
  /** The bytes that the hash of the topic's program is of (`ShownBinding.program`). */
  readonly program: Uint8Array
  readonly from: ShownRows
  readonly to: ShownRows
  /** The one proof of all steps between: a run of `private-history` that shows `PRIVATE_HISTORY_READS`. */
  readonly history: RunToRead
}
/** The input of `root-follows`. It has all that is to be hidden. */
export function rootFollowsInput({ log, topic, named, program, from, to, history }: RootFollowsAsk): Uint8Array {
  // The root alone is nobody's word: whoever reads the answer needs the signers' beside it
  const part = (rows: ShownRows) => value(encodeKernelCbor(shownPart(0, { ...rows, of: null, word: null })))
  return concatBytes(hexToBytes(log), value(utf8(topic)), number(named ? 1 : 0), value(program), part(from), part(to), runToRead(history))
}

export interface RootFollows {
  readonly format: typeof ANSWER
  readonly log: string
  /** What the topic's state was under this root led by its rules to what it is under the other one. */
  readonly from: string
  readonly to: string
  /** Null: which one it is stays hidden. */
  readonly topic: string | null
  /** The module that the log runs for the topic. What the rules mean there, it decides. */
  readonly reducer: string
  /** From the binding's config, which both roots name. Whether the program keeps the `laws` nobody looked at here (`readKeptCode`). */
  readonly rules: PrivateRules
  readonly history: string
  /** The image that the proof of the history was made by, if not by the reference guest: somebody else's could have proved anything. */
  readonly own: string | null
  readonly steps: number
  /** Who took which step with which public words (`privateHistoryWords`). */
  readonly words: string
}

/**
 * What `root-follows` said in a sealed run, from the fields that its proof opens. Throws if another program said it, if it refused, if the log runs another `reducer` than expected, if
 * the steps were proved by another `image` than that (null: the reference guest), or their history by another than `own`. Somebody's own image could have proved anything.
 *
 * The rest is the caller's to compare, and says nothing until they do: `log`, `from` and `to` with roots that the log's signers signed, `topic`, and of `rules` the `program` with its
 * `code` and `axioms`. Whoever binds a topic picks these. If there are `laws`, each needs a proof of its own that `rules.code` keeps it.
 */
export function readRootFollows(open: OpenFields, expect: { readonly reducer: string; readonly image: string | null; readonly own?: string }): RootFollows {
  const no = (code: string): never => { throw new Error(`ROOT_FOLLOWS_${code}`) }
  const said = saidBy(open, { program: [ROOT_FOLLOWS_REF] }, no) as unknown as RootFollows
  if (said.format !== ANSWER || said.history !== PRIVATE_HISTORY_REF) return no('PROGRAM')
  if (said.own !== (expect.own ?? null) || (said.rules.image ?? null) !== expect.image) return no('IMAGE')
  return said.reducer === expect.reducer ? said : no('REDUCER')
}
