/**
 * What a seat of a group does next, and which messages it takes (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.5).
 *
 * `seat.ts` carries out what is said here, and `split-step.tla.ts` runs these very functions in every order of messages and crashes (step-model.test.ts). So: no imports, no loops,
 * whole numbers only, and each rule that the test leaves out to see the model fail is one line.
 *
 * A seat's engine is a function of its seed and of what it got. What is said in a round follows from the messages of all rounds before it. So these are on disk before it leaves, and a
 * seat that starts anew says the same again.
 */

/** Where a message stands in its run, from its head. Whether the head is true shows when it opens, since all of it is bound. */
export interface MessageSeen {
  readonly attempt: number
  readonly round: number
}

/** `keep` a message of this round, or of the next one: others can be one ahead, and not more, since they lack what this seat says in the next. */
export function messageDoes(m: MessageSeen, s: MessageSeen): 'keep' | 'drop' {
  if (m.attempt !== s.attempt) return 'drop'
  if (m.round < s.round) return 'drop'
  if (m.round > s.round + 1) return 'drop'
  return 'keep'
}

export interface SeatSeen {
  /** The round whose messages are being gathered. */
  readonly round: number
  /** Of how many rounds the others' messages are on disk, counted from the first. */
  readonly stored: number
  /** How many of the others were heard in this round, and how many there are. In a drawn group all of them once the output is on disk: theirs are the same (drawn.ts), so nobody waits for what these are called. */
  readonly heard: number
  readonly others: number
  /** This round's own messages went out since the seat started. Once the output is on disk they are its hash. */
  readonly sent: boolean
  /** `right` comes after the engine's check alone, and after the round in which the others said what this seat needs to be sure of the output (`Ending` of output.ts). That round is like any other. */
  readonly says: 'going' | 'right' | 'wrong'
  /** The sealed output is on disk. */
  readonly closed: boolean
}

/**
 * - `send` this round's messages, `wait` for the others', `store` them, `step` the engine with what is on disk.
 * - `stop`: nothing goes out any more but that it stopped.
 * - `close`: seal the output and store it. Sealing takes new random numbers, so a second time would give other bytes. Then `send` its hash, `wait` for those of the others, and
 *   `end`. The output itself stays here: whether it leaves is for `giveDoes`.
 */
export function seatDoes(s: SeatSeen): 'send' | 'wait' | 'store' | 'step' | 'stop' | 'close' | 'end' {
  if (s.says === 'wrong') return 'stop'
  if (s.says === 'right') {
    if (!s.closed) return 'close'
    if (!s.sent) return 'send'
    return s.heard < s.others ? 'wait' : 'end'
  }
  if (s.stored > s.round) return 'step'
  if (!s.sent) return 'send'
  if (s.heard < s.others) return 'wait'
  return 'store'
}

/** What enough seats agreed on in the log, which are two of three named ones and `c + 1` of a drawn group: nothing yet, an output of this seat that isn't the one on its disk, or this very one. */
export type AgreedOn = 'nothing' | 'another' | 'this'

/**
 * Whether the sealed output may go to the asker. Until two agreed any seat can still end the attempt, and the next one may run on other data: with an output that left before, one request would have
 * two. Once they agreed there is no other attempt. A drawn group has one dealing and so one output, and there nothing is done before they agreed all the same. And in the place of an output that wasn't agreed on, none leaves.
 */
export function giveDoes(agreed: AgreedOn): 'give' | 'keep' {
  if (agreed === 'nothing') return 'keep'
  if (agreed === 'another') return 'keep'
  return 'give'
}
