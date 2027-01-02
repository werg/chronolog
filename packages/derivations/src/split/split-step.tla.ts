// One honest seat of three, in two attempts of a run with two rounds and the hashes at the end. The two others send whatever they like, whenever they like, in the name of any attempt and
// round, and as often as they like, and the seat crashes at any point. What it does is what the functions of step.ts say, run here themselves. step-model.test.ts checks it, and once
// more with each rule left out.
// The log is what the program `groups` makes of it (specs/tla/GroupLife.tla): an attempt is done when two seats say the same hashes, for good, and until then it can fail at any time. One of
// the two is honest and has this seat's hash from this seat, so what was agreed on has the hash that was told. The asker may work with a liar, and asks this seat for its output whenever it likes.
// An engine is a number that follows from its seed and from what it was given. A content of 2 is a lie, which the check finds.
// The second round stands for the one after the engine's check, in which the others say what the part that this seat lacks is called: what it says there follows from what is on disk too, and it goes on only if both say
// the same (specs/tla/GroupOpens.tla).
import { giveDoes, messageDoes, seatDoes, type SeatSeen } from './step.js'

type Other = 'p' | 'q'
type Attempt = 1 | 2
type Round = 0 | 1 | 2
type Content = 1 | 2
type Wrong = 'nothing' | 'other attempt' | 'other round' | 'not all' | 'two messages' | 'two outputs' | 'opened' | 'two given'
const LAST = 2
const SEED = 1
const MOST_CRASHES = 2
interface Both { p: number; q: number }
const NONE: Both = { p: 0, q: 0 }

let attempt = 1
let crashes = 0
/** In memory: gone at a crash. `here` is what came for this round, `soon` for the next. */
let round = 0
let engine = SEED
let says: 'going' | 'right' | 'wrong' = 'going'
let here: Both = NONE
let soon: Both = NONE
let sent = false
/** On disk: the messages of the first two rounds, and which sealing of the output. `before` is that of the first attempt, once the second runs. */
let stored = 0
let first: Both = NONE
let second: Both = NONE
let sealed = 0
let before = 0
/** What left this seat in each round, and the hash of its output. 0 is nothing yet. */
let toldFirst = 0
let toldSecond = 0
let toldOutput = 0
/** In the log: the output of this seat that was agreed on. And what the asker has from this seat, of the whole request. */
let agreed = 0
let given = 0
let wrong: Wrong = 'nothing'

const has = (content: number) => (content > 0 ? 1 : 0)
const put = (into: Both, from: Other, content: number): Both => (from === 'p' ? { p: content, q: into.q } : { p: into.p, q: content })
const seen = (): SeatSeen => ({ round, stored, heard: has(here.p) + has(here.q), others: 2, sent, says, closed: sealed > 0 })
/** Each sealing has other random numbers, so each gives other bytes. */
const sealing = () => 3 * attempt + crashes

/** @noDeadlock */
export const hear = (from: Other, a: Attempt, r: Round, content: Content) => {
  if (messageDoes({ attempt: a, round: r }, { attempt, round }) !== 'keep') return
  if (a !== attempt) wrong = 'other attempt'
  if (r !== round && r !== round + 1) wrong = 'other round'
  if (r === round + 1) soon = put(soon, from, content)
  else here = put(here, from, content)
}

export const send = () => {
  if (seatDoes(seen()) !== 'send') return
  if (says !== 'going') {
    // Without one on disk it would be sealed anew
    const output = sealed > 0 ? sealed : sealing()
    if (toldOutput !== 0 && toldOutput !== output) wrong = 'two outputs'
    toldOutput = output
  } else if (round === 0) {
    if (toldFirst !== 0 && toldFirst !== engine) wrong = 'two messages'
    toldFirst = engine
  } else {
    if (toldSecond !== 0 && toldSecond !== engine) wrong = 'two messages'
    toldSecond = engine
  }
  sent = true
}

export const store = () => {
  if (seatDoes(seen()) !== 'store') return
  if (round === 0) first = here
  else second = here
  stored = round + 1
}

export const step = () => {
  if (seatDoes(seen()) !== 'step') return
  const disk = round === 0 ? first : second
  const inbox = stored > round ? disk : here
  if (inbox.p === 0 || inbox.q === 0) wrong = 'not all'
  if (round === 0) engine = engine + 3 * inbox.p + inbox.q
  else says = engine === SEED + 4 && inbox.p + inbox.q === 2 ? 'right' : 'wrong'
  round += 1
  here = soon
  soon = NONE
  sent = false
}

export const close = () => {
  if (seatDoes(seen()) !== 'close') return
  if (says !== 'right') wrong = 'opened'
  sealed = sealing()
}

/** Two seats said the same in the log. */
export const agree = () => {
  if (agreed !== 0 || toldOutput === 0) return
  agreed = toldOutput
}

/** Asked for the output of one of the attempts, which needs no running seat. */
export const give = (a: Attempt) => {
  const own = a === attempt ? sealed : before
  if (own === 0) return
  if (giveDoes(agreed === 0 ? 'nothing' : agreed === own ? 'this' : 'another') !== 'give') return
  if (given !== 0 && given !== own) wrong = 'two given'
  given = own
}

export const crash = () => {
  if (crashes >= MOST_CRASHES) return
  crashes += 1
  round = sealed > 0 ? LAST : 0
  says = sealed > 0 ? 'right' : 'going'
  engine = SEED
  here = NONE
  soon = NONE
  sent = false
}

/** Somebody ended the first attempt in the log, which goes until it is done. Another attempt is another seat, with a disk of its own. What was sent in the first can still arrive. */
export const redo = () => {
  if (attempt === 2 || agreed !== 0) return
  attempt = 2
  before = sealed
  round = 0
  engine = SEED
  says = 'going'
  here = NONE
  soon = NONE
  sent = false
  stored = 0
  first = NONE
  second = NONE
  sealed = 0
  toldFirst = 0
  toldSecond = 0
  toldOutput = 0
}

/** No message of one attempt is taken in another. */
export const oneAttempt = () => wrong !== 'other attempt'
/** Nor one of another round than this or the next. */
export const rightRound = () => wrong !== 'other round'
/** The engine never goes on without somebody's message. */
export const fromAll = () => wrong !== 'not all'
/** There are never two different messages for one place, whatever crashes and whatever the others send afterwards. */
export const oneMessage = () => wrong !== 'two messages'
/** Nor the hashes of two different sealed outputs. */
export const oneOutput = () => wrong !== 'two outputs'
/** No output is made before the check, or after one that failed. */
export const checkedFirst = () => wrong !== 'opened'
/** And the asker never has those of two attempts. */
export const oneGiven = () => wrong !== 'two given'
