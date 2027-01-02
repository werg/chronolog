/**
 * What a device does next with an ask of matching (docs/HOMOMORPHIC.md §10.5): the answerer's devices with each open ask, and the asker with the answer.
 *
 * `match-log.ts` carries out what is said here, and `match-step.tla.ts` runs these very functions with two devices of one answerer, restarts and the log's
 * order (match-model.test.ts). So: no imports, no loops, whole numbers only, and each rule that the test leaves out to see the model fail is one line.
 */

/** What an answerer's device knows of one ask. */
export interface AskSeen {
  /** An answer or a refusal of it stands in the log's final state. */
  readonly closed: boolean
  /**
   * `gone`: the ask names another offer than the answerer has in the log's final state. `mine`: it names that one, and this device's items make it. `current`:
   * it names that one, and another device has its items.
   */
  readonly offer: 'gone' | 'mine' | 'current'
  /** Whether this device opened the query, and whether it answers what it found there. */
  readonly opened: 'no' | 'bad' | 'good'
  /** `final`: the log's final state has the count of its answers. `sent`: this device sent such a count, and it isn't final yet. */
  readonly counted: 'no' | 'sent' | 'final'
}

/**
 * - `leave` it: nothing here is for this device.
 * - `refuse` it: the query is of no use, or asks items that are offered no more.
 * - `open` the query that the ask's file has.
 * - `count` its answers in the log. `wait` until that count is final.
 * - `answer`: the answers, from coins that follow from the ask and the items, so that whoever works them out again gets the same bytes.
 */
export type AnswererMove = 'leave' | 'refuse' | 'open' | 'count' | 'wait' | 'answer'

export function answererDoes(s: AskSeen): AnswererMove {
  if (s.closed) return 'leave'
  if (s.offer === 'gone') return 'refuse'
  if (s.offer === 'current') return 'leave'
  if (s.opened === 'no') return 'open'
  if (s.opened === 'bad') return 'refuse'
  if (s.counted === 'final') return 'answer'
  // Another count would be refused as one more: this saves the entry and no more
  if (s.counted === 'sent') return 'wait'
  return 'count'
}

/** What the asker's device knows of its ask. */
export interface AnswerSeen {
  /** What the log's final state has for it. */
  readonly final: 'nothing' | 'answer' | 'refused'
  /** The seed of the ask's key is in the device's store. */
  readonly key: boolean
  /** The scores were worked out, in memory. */
  readonly scored: boolean
}

/** `open` the answer with the key; `forget` the key; `give` the scores or the refusal to whoever asked. The key is gone before anything is given. */
export type AskerMove = 'wait' | 'open' | 'forget' | 'give'

export function askerDoes(s: AnswerSeen): AskerMove {
  if (s.final === 'nothing') return 'wait'
  if (s.final === 'answer' && s.key && !s.scored) return 'open'
  if (s.key) return 'forget'
  return 'give'
}
