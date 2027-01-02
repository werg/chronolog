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
  /** How many of the others were heard in this round, and how many there are. */
  readonly heard: number
  readonly others: number
  /** This round's own messages went out since the seat started. */
  readonly sent: boolean
  /** What the engine said last. `right` comes after its check alone. */
  readonly says: 'going' | 'right' | 'wrong'
  /** The sealed output is on disk. */
  readonly closed: boolean
  /** It went out since the seat started, with its hash to the others. */
  readonly given: boolean
}

/**
 * - `send` this round's messages, `wait` for the others', `store` them, `step` the engine with what is on disk.
 * - `stop`: nothing goes out any more but that it stopped.
 * - `close`: seal the output and store it. Sealing takes new random numbers, so a second time would give other bytes. Then `give` it, and `wait` for the hashes of the others' outputs.
 */
export function seatDoes(s: SeatSeen): 'send' | 'wait' | 'store' | 'step' | 'stop' | 'close' | 'give' | 'end' {
  if (s.says === 'wrong') return 'stop'
  if (s.says === 'right') {
    if (!s.closed) return 'close'
    if (!s.given) return 'give'
    return s.heard < s.others ? 'wait' : 'end'
  }
  if (s.stored > s.round) return 'step'
  if (!s.sent) return 'send'
  if (s.heard < s.others) return 'wait'
  return 'store'
}
