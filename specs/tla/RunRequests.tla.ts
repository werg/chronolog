// Requests to run something, and what becomes of them in `chronolog/builders`: in every order of entries, dated back as far as the voters let them, with voters
// who close late. It runs the functions of packages/derivations/src/execution-rules.ts themselves. packages/verify/src/tla-specs.test.ts checks it, and once
// more with each rule of RunRequests.controls.json left out.
// Two askers with a request each, two executors. An executor has room for one claim, so a second one needs the first one's place. Only the first request is
// asked about and disputed: that is enough for every rule, and the second would double all of it.
import {
  claimRefusal, declineRefusal, endsAfter, makesRoom, missingRefusal, requestRefusal, roomFor, showRefusal, standing, stateOf,
  type Asked, type Dispute, type RequestPhase,
} from '../../packages/derivations/src/execution-rules.js'

type Req = 'r1' | 'r2'
type Exec = 'e1' | 'e2'
type Time = 0 | 1 | 2 | 3 | 4 | 5
interface Row {
  phase: RequestPhase | 'none'
  executor: Exec
  /** When the claim, the question or its answer came last, by its date. */
  atMs: number
  untilMs: number
  asked: Asked
  dispute: Dispute
  /** What somebody was told of it that is for good. */
  told: 'nothing' | 'late' | 'withheld' | 'accepted'
  /** How often it ended, and how often the output was asked for. */
  ends: number
  asks: number
}
const END = 5
const WINDOW = 2
const DEADLINE: Record<Req, number> = { r1: 2, r2: 5 }
const NONE: Row = { phase: 'none', executor: 'e1', atMs: 0, untilMs: 0, asked: 'no', dispute: 'none', told: 'nothing', ends: 0, asks: 0 }

let now = 0
/** What is dated before this comes too late: the voters have closed the domain up to here. */
let closed = 0
// TLA-ts takes only a `let` for a state variable, also where only its fields change
// eslint-disable-next-line prefer-const
let requests: Record<Req, Row> = { r1: NONE, r2: NONE }
/** Something counted from somebody who has no say in it, or as nobody had asked for it. */
let astray = false
/** A claim made room that could still be disputed, or was. */
let robbed = false
/** Somebody was told that a claim is accepted before everybody had their time. */
let early = false

/** An entry counts with any date that the voters have not closed. */
const counts = (date: number) => date >= closed && date <= now

/** @noDeadlock */
export const tick = () => { if (now < END) now += 1 }
/** Late, or never. */
export const close = (to: Time) => { if (to > closed && to <= now) closed = to }

export const ask = (r: Req, executor: Exec, date: Time) => {
  if (!counts(date)) return
  const inTime = date < DEADLINE[r]
  const was = standing(requests[r].phase, inTime)
  if (requestRefusal({ served: true, trusted: true, offeredFuel: 1, maxFuel: 1, spanMs: 1, was, openOfAsker: 0, openInAll: 0 }, inTime) !== null) return
  requests[r] = { ...NONE, phase: 'open', executor }
}

export const claim = (r: Req, by: Exec, mode: 'trusted' | 'split', units: 1 | 2, date: Time) => {
  if (!counts(date)) return
  const row = requests[r]
  const phase = row.phase
  if (phase === 'none') return
  if (claimRefusal({ phase, executor: row.executor, mode: 'trusted', maxFuel: 1 }, { by, mode, units }, date < DEADLINE[r]) !== null) return
  const other = r === 'r1' ? 'r2' : 'r1'
  const old = requests[other]
  const held = old.phase === 'claimed' && old.executor === by ? 1 : 0
  const room = roomFor(held, 1, makesRoom(date < old.untilMs, old.dispute))
  if (room === 'full') return
  if (by !== row.executor || mode !== 'trusted' || units > 1 || date >= DEADLINE[r]) astray = true
  if (room === 'instead') {
    if (now < old.atMs + WINDOW || old.dispute === 'open') robbed = true
    requests[other] = NONE
  }
  requests[r] = { ...row, phase: 'claimed', atMs: date, untilMs: endsAfter(0, date, WINDOW), ends: row.ends + 1 }
}

export const decline = (r: Req, by: Exec, date: Time) => {
  if (!counts(date)) return
  const row = requests[r]
  const phase = row.phase
  if (phase === 'none') return
  if (declineRefusal({ phase, executor: row.executor, mode: 'trusted', maxFuel: 1 }, by, date < DEADLINE[r]) !== null) return
  if (by !== row.executor) astray = true
  requests[r] = { ...row, phase: 'refused', ends: row.ends + 1 }
}

export const missing = (byAsker: boolean, date: Time) => {
  if (!counts(date)) return
  const row = requests.r1
  const phase = row.phase
  if (phase === 'none') return
  if (missingRefusal(phase, byAsker, row.asked, date < row.untilMs) !== null) return
  if (!byAsker) astray = true
  requests.r1 = { ...row, asked: 'open', atMs: date, untilMs: endsAfter(row.untilMs, date, WINDOW), asks: row.asks + 1 }
}

export const show = (by: Exec, date: Time) => {
  if (!counts(date)) return
  const row = requests.r1
  if (row.phase !== 'claimed' || showRefusal(by === row.executor, row.asked, date < row.untilMs) !== null) return
  if (by !== row.executor) astray = true
  requests.r1 = { ...row, asked: 'answered', atMs: date, untilMs: endsAfter(row.untilMs, date, WINDOW) }
}

/** A claim can be challenged as long as it stands. Who decides that is in RunRequestsVerdict.tla.ts. */
export const challenge = () => {
  if (requests.r1.phase !== 'claimed' || requests.r1.dispute !== 'none') return
  requests.r1 = { ...requests.r1, dispute: 'open' }
}
export const settle = (verdict: 'upheld' | 'refuted') => {
  if (requests.r1.dispute !== 'open') return
  requests.r1 = { ...requests.r1, dispute: verdict }
}

/** Somebody asks how it stands, by the time up to which the domain is final. */
export const look = (r: Req) => {
  const row = requests[r]
  const phase = row.phase
  if (phase === 'none') return
  const said = stateOf({ phase, asked: row.asked, dispute: row.dispute, trusted: true }, closed < DEADLINE[r], closed < row.untilMs)
  if (said === 'late' && row.told === 'nothing') requests[r] = { ...row, told: 'late', ends: row.ends + 1 }
  if (said === 'withheld') requests[r] = { ...row, told: 'withheld' }
  if (said === 'accepted') {
    requests[r] = { ...row, told: 'accepted' }
    if (now < row.atMs + WINDOW || row.asked === 'open' || row.dispute === 'open' || row.dispute === 'refuted') early = true
  }
}

/** A claim counts only from the executor whom the request names, in its mode, within its fuel and before its deadline. Only the executor refuses or shows, and only the asker asks for the output. */
export const onlyAsAsked = () => !astray
/** It ends in one way: claimed, refused or late. Who was told that it is late never sees a claim for it count. */
export const endsOnce = () => requests.r1.ends <= 1 && requests.r2.ends <= 1
/** Room is never made by dropping a claim whose time isn't over, or that is disputed. */
export const noneRobbed = () => !robbed
/** Accepted is only what had its whole time, with no question and no challenge open. Silence after a question never counts for the executor. */
export const acceptedInTime = () => !early
/** The output is asked for once, so nobody keeps a claim waiting for ever. */
export const askedOnce = () => requests.r1.asks <= 1
/** Nothing that somebody was told turns around by what comes later: neither silence nor its end. */
export const heldTo = () => (requests.r1.told !== 'withheld' || requests.r1.asked === 'open') && (requests.r1.told !== 'accepted' || requests.r1.asked !== 'open')
