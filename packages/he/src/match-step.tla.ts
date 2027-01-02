/* eslint-disable prefer-const -- every `let` here is a variable of the model, also where only a field of it changes */
// Two devices of one answerer serve two asks of one asker, whose cap is one answer. Each device restarts whenever it likes and forgets then what it had in memory,
// and one of them may take other items and offer those. The log orders what was sent in any order; what it has ordered is final, and its rules are those of the
// program `match` (rust/he/match-program). Content that a device sent is with the service whether the log takes the entry or not. What the devices and the
// asker do is what the functions of match-step.ts say, run here themselves. match-model.test.ts checks it, and once more with each rule left out.
// An answer is a number: which items made it, and for which ask. Coins that follow from the ask make it the same wherever it is worked out.
import { answererDoes, askerDoes } from './match-step.js'

type Device = 'first' | 'second'
type Ask = 'one' | 'two'
type Wrong = 'nothing' | 'key kept'
const CAP = 1
const MOST_RESTARTS = 1

interface Rows { count: number; refused: number; answer: number }
/** What the log has ordered of each ask. */
let rows: Record<Ask, Rows> = { one: { count: 0, refused: 0, answer: 0 }, two: { count: 0, refused: 0, answer: 0 } }
/** Sent and not ordered yet: counts, an answer's number, a refusal. */
let counts: Record<Ask, number> = { one: 0, two: 0 }
let answers: Record<Ask, number> = { one: 0, two: 0 }
let refusals: Record<Ask, number> = { one: 0, two: 0 }
/** What the asker's cap has used. */
let used = 0
/** The items of the offer that the log has, and of one that was sent. Both asks ask the first. */
let offered = 1
let offering = 0
/** Each device's items, and in its memory which queries it opened and which counts it sent. */
let items: Record<Device, number> = { first: 1, second: 1 }
let opened: Record<Device, Record<Ask, number>> = { first: { one: 0, two: 0 }, second: { one: 0, two: 0 } }
let sent: Record<Device, Record<Ask, number>> = { first: { one: 0, two: 0 }, second: { one: 0, two: 0 } }
let restarts = 0
/** What the service ever had of answers to each ask: nothing, an answer's number, or -1 for two different ones. */
let released: Record<Ask, number> = { one: 0, two: 0 }
/** The asker: its key for each ask, the scores in memory, and whether it did something with them that the answerer sees. */
let key: Record<Ask, number> = { one: 1, two: 1 }
let scored: Record<Ask, number> = { one: 0, two: 0 }
let acted: Record<Ask, number> = { one: 0, two: 0 }
let wrong: Wrong = 'nothing'

const answerOf = (d: Device, x: Ask) => 10 * items[d] + (x === 'one' ? 1 : 2)

/** @noDeadlock */
export const serve = (d: Device, x: Ask) => {
  const r = rows[x]
  const does = answererDoes({
    closed: r.answer > 0 || r.refused > 0,
    offer: offered !== 1 ? 'gone' : items[d] === 1 ? 'mine' : 'current',
    opened: opened[d][x] > 0 ? 'good' : 'no',
    counted: r.count > 0 ? 'final' : sent[d][x] > 0 ? 'sent' : 'no',
  })
  if (does === 'open') opened[d][x] = 1
  if (does === 'count' && counts[x] < 2) {
    sent[d][x] = 1
    counts[x] = counts[x] + 1
  }
  if (does === 'refuse') refusals[x] = 1
  if (does === 'answer') {
    const answer = answerOf(d, x)
    released[x] = released[x] === 0 || released[x] === answer ? answer : -1
    answers[x] = answer
  }
}

/** The program takes a count: once, for the offer that was asked, and within the cap. */
export const orderCount = (x: Ask) => {
  if (counts[x] === 0) return
  counts[x] = counts[x] - 1
  const r = rows[x]
  if (r.count > 0 || r.refused > 0 || r.answer > 0) return
  if (offered !== 1) {
    rows[x].refused = 1
    return
  }
  if (used + 1 > CAP) {
    rows[x].refused = 1
    return
  }
  used = used + 1
  rows[x].count = 1
}

/** It takes an answer after a count, and one for each ask. */
export const orderAnswer = (x: Ask) => {
  if (answers[x] === 0) return
  const answer = answers[x]
  answers[x] = 0
  const r = rows[x]
  if (r.answer > 0 || r.refused > 0 || r.count === 0) return
  rows[x].answer = answer
}

export const orderRefusal = (x: Ask) => {
  if (refusals[x] === 0) return
  refusals[x] = 0
  const r = rows[x]
  if (r.answer > 0 || r.refused > 0) return
  rows[x].refused = 1
}

/** One device takes other items and offers them, once. */
export const change = (d: Device) => {
  if (items.first !== 1 || items.second !== 1) return
  items[d] = 2
  offering = 2
}
export const orderOffer = () => {
  if (offering === 0) return
  offered = offering
  offering = 0
}

export const restart = (d: Device) => {
  if (restarts >= MOST_RESTARTS) return
  restarts = restarts + 1
  opened[d] = { one: 0, two: 0 }
  sent[d] = { one: 0, two: 0 }
}

/** The asker reads what the log has, and acts on the scores where the answerer can see it. */
export const take = (x: Ask) => {
  const r = rows[x]
  const does = askerDoes({ final: r.answer > 0 ? 'answer' : r.refused > 0 ? 'refused' : 'nothing', key: key[x] > 0, scored: scored[x] > 0 })
  if (does === 'open') scored[x] = 1
  if (does === 'forget') key[x] = 0
  if (does === 'give' && scored[x] > 0 && acted[x] === 0) {
    if (key[x] > 0) wrong = 'key kept'
    acted[x] = 1
  }
}

/** The service never has two different answers to one ask, whatever restarts and whichever devices work them out. */
export const oneAnswer = () => released.one !== -1 && released.two !== -1
/** Nor answers to more asks than the cap allows. */
export const withinCap = () => (released.one !== 0 ? 1 : 0) + (released.two !== 0 ? 1 : 0) <= CAP
/** The asker does nothing with scores while it still has the key that opened them: what the answerer learns from it is of a key that is gone. */
export const keyGoneFirst = () => wrong !== 'key kept'
