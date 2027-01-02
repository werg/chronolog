import { openEnds } from './authority-ends.js'
import { opensWrites } from './authority-asked.js'
import { type SignedHostRequest, turnsPage } from './authority-fold.js'
import { domainFinalityAt } from './authority-registers.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { domainLabel } from './domain-records.js'
import { DueWork } from './due-work.js'
import { votesRecord } from './entry-log.js'
import type { ResolvedSettlement } from './log-anchors.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceEntries } from './log-service-entries.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceNews } from './log-service-news.js'
import type { ServiceNotices } from './log-service-notices.js'
import type { ServiceStore } from './log-service-options.js'
import { type HostLogState, idOf, maxFutureSkewMs, policiesOf, shownAuthorTime } from './log-service-state.js'
import type { DateMark, Listed, ServiceVoter, VoteDuty, Voter } from './log-service-voter.js'
import { authorityGenesisOf, domainRecordOf } from './log-session-genesis.js'
import { decodeRecord } from './log-session-storage.js'
import type { StoredLogEntry } from './log-session-types.js'
import { type OwnVote, signVote } from './own-votes.js'
import { settlingTimes } from './periods.js'
import { isSequencePolicy } from './settled-sequence.js'
import { LISTED_AT_ONCE } from './vote-book.js'
import { AskBudget, askedPause, CLOCK_NOISE_MS, closesThrough, deadlineDates, DEADLINES_EACH, keepDeadlines, type OpenDate, rushed, type ToldDeadlines, voteDueAt } from './vote-due.js'
import { bytesToHex, hexToBytes, KEY_SCHEME } from '@chronolog/canonical'
import { decodeEntry, type EntryHead, type EntryPart, readEntry, voteParts } from '@chronolog/kernel'

/** From when a voter closes anything (`VoteDuty.sinceMs`). */
const closesFrom = ({ sinceMs }: VoteDuty, { quietMs, intervalMs }: ResolvedSettlement): number => (sinceMs === undefined ? Number.NEGATIVE_INFINITY : sinceMs + Math.max(quietMs, intervalMs))

/** When the first and the last of the entries came that `vote` hasn't looked at. */
interface Came { readonly fromMs: number; readonly untilMs: number }

/** A domain of a log this service votes in: the policy it votes by (null: others do), whether a batch settles its entries, and how often its topics close where they are settled singly. */
interface VotedDomain { readonly domain: string; readonly signs: ResolvedSettlement | null; readonly topics: Pick<ResolvedSettlement, 'closingEveryMs' | 'oneLiarIn'> | null }

/** A vote this service gave (`vote`). */
export interface ServiceVote extends OwnVote { readonly domain: string }

/** Most entries a run of `vote` lists of one domain, and reads the dates of. */
const VOTE_RUN_ENTRIES = 64 * LISTED_AT_ONCE, SEEN_RUN_ENTRIES = 4096

/** Dates remembered in a domain that somebody waits for: past that the votes come as they do anyway. */
const MAX_ASKED = 256

/** Entries that come within this share of the time a voter waits are one mark: a duty holds a hundred or so, however busy the log is. */
const MARKS_PER_WAIT = 50

/** Whether what somebody sent is a list of times. */
const isTimes = (times: unknown): times is readonly number[] => Array.isArray(times) && times.every(t => Number.isSafeInteger(t) && t >= 0)

/**
 * `marks` with these dates, which came at `now`. Those dated ahead are marks of their own, `[last, first, last]`, each of dates about as
 * far ahead (a tenth): so whoever dates ahead holds up nobody else.
 */
function markDates(marks: readonly DateMark[], times: readonly number[], waitMs: number, now: number, { fromMs, untilMs }: Came): readonly DateMark[] {
  if (times.length === 0) return marks
  const near = waitMs / MARKS_PER_WAIT, here = marks.filter(([t]) => t <= now), ahead = marks.filter(([t]) => t > now)
  const t = times.reduce((a, b) => b > now ? a : Math.max(a, b), Number.NEGATIVE_INFINITY), last = here.at(-1)
  if (t > Number.NEGATIVE_INFINITY) here.splice(last !== undefined && untilMs - last[1] <= near ? -1 : here.length, 1, last !== undefined && untilMs - last[1] <= near ? [Math.max(last[0], t), last[1], untilMs] : [t, fromMs, untilMs])
  for (const t of times) {
    if (t <= now) continue
    const i = ahead.findIndex(([to, from]) => Math.max(to, t) - now <= 1.1 * (Math.min(from, t) - now) + near), one = ahead[i]
    if (one === undefined) ahead.push([t, t, t])
    else if (t > one[0] || t < one[1]) ahead[i] = [Math.max(one[0], t), Math.min(one[1], t), Math.max(one[0], t)]
  }
  return [...here, ...ahead]
}

/** What `ServiceVoting` works with. */
export interface ServiceVotingParts {
  readonly store: ServiceStore
  readonly now: () => number
  readonly autoVote: boolean
  readonly calls: ServiceCallQueue
  readonly callers: Pick<ServiceCallers, 'allows_' | 'checkRequest_'>
  readonly entries: Pick<ServiceEntries, 'storeEntry_'>
  readonly logs: Pick<ServiceLogs, 'getLog_' | 'loaded_'>
  readonly news: Pick<ServiceNews, 'resumeNews_'>
  readonly notices: Pick<ServiceNotices, 'announce_' | 'newIn_'>
  readonly voter: Pick<ServiceVoter, 'askForKey_' | 'countDays_' | 'dutyOf_' | 'dutyPolicy_' | 'signsFor_' | 'voterKey_' | 'voterOf_'>
}

/** The votes this service gives where a log's policy names its key, and when each is due. */
export class ServiceVoting {
  readonly #parts: ServiceVotingParts
  readonly #calls: ServiceCallQueue
  /** By log, its next voting pass (`#wakeVote`). */
  readonly #voteDue = new DueWork()
  /** The entries of each log that `vote` hasn't looked at yet. After a restart they count as having come when it looks. */
  readonly #came = new Map<string, Came>()
  readonly #askBudgets = new Map<string, AskBudget>()

  constructor(parts: ServiceVotingParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * Entries came that this service may owe a vote for. It looks once that is due (`quietMs`), so many of them cost one look, and at once where a
   * calendar says when to vote. When is kept with the entry: a service that stops before then still owes it.
   */
  async cameNow_(log: HostLogState): Promise<void> {
    if (!this.#parts.voter.signsFor_(log)) return
    const { logId } = log.genesis, now = this.#parts.now()
    const came = this.#came.get(logId), domains = this.votedDomains_(log)
    this.#came.set(logId, { fromMs: came?.fromMs ?? now, untilMs: now })
    if (came === undefined) await this.#voteBy(logId, log.authority.signersAsks.size > 0 || domains.some(d => d.topics !== null) ? now : now + Math.min(...domains.flatMap(d => d.signs?.quietMs ?? [])))
  }

  /** `vote` runs at `at` at the latest. */
  async #voteBy(logId: string, at: number): Promise<void> {
    const due = await this.#calls.get_<number>(EntryKeys.nextVote(logId))
    if (due !== null && due <= at) return
    this.#calls.put_(EntryKeys.nextVote(logId), at)
    this.scheduleVote_(logId, at - this.#parts.now())
  }

  /** Run the voting duty of a log this service votes in, after `delayMs` (an earlier run wins). */
  scheduleVote_(logId: string, delayMs: number): void {
    if (!this.#parts.autoVote) return
    const log = this.#parts.logs.loaded_.get(logId)
    if (log === undefined || log.state !== 'open' || !this.#parts.voter.signsFor_(log)) return
    this.#wakeVote(logId, delayMs)
  }

  /** What an earlier service on this store still owed is given when due, with no write and nobody opening the log. */
  resumeVotes_(): Promise<void> {
    return this.#calls.run_(async () => {
      for (const row of await this.#calls.scan_(EntryKeys.owed)) this.#wakeVote(row.key.slice(EntryKeys.owed.length), decodeRecord<number>(row.value) - this.#parts.now())
      await this.#parts.news.resumeNews_()
    })
  }

  /** What came of this log is as good as not come: the call that stored it failed. */
  forgetCame_(logId: string): void { this.#came.delete(logId) }

  #wakeVote(logId: string, delayMs: number): void {
    this.#voteDue.in(logId, delayMs, () => { void this.vote(logId).catch(() => undefined) })
  }

  /**
   * This service's duty as a voter (only in domains whose policy names its key): list the entries it
   * holds and has not listed, and close the time it has known the entries of, when `voteDueAt` says so. The authority is
   * closed past the entries of all the log's domains, since none is final further than it. Runs by itself after writes unless `autoVote` is off; given no log, it runs for every
   * log loaded. Returns the votes it gave; `nextVoteAt` then says when to run it again.
   */
  vote(logId?: string): Promise<readonly ServiceVote[]> {
    return this.#calls.run_(async () => {
      const given: ServiceVote[] = []
      const logs = logId !== undefined ? [logId] : [...this.#parts.logs.loaded_.keys()]
      for (const id of logs) await this.#voteNow(await this.#parts.logs.getLog_(id), given)
      return given
    })
  }

  async #voteNow(log: HostLogState, given: ServiceVote[]): Promise<void> {
    const { logId } = log.genesis, nextAt = await this.#voteIn(log, given)
    // Kept with the log: a host may build a service for one call
    if ((await this.#calls.get_<number>(EntryKeys.nextVote(logId))) !== nextAt) {
      if (nextAt === null) this.#calls.del_(EntryKeys.nextVote(logId)); else this.#calls.put_(EntryKeys.nextVote(logId), nextAt)
    }
    if (nextAt !== null) {
      const delay = nextAt - this.#parts.now()
      queueMicrotask(() => this.scheduleVote_(logId, delay))
    }
  }

  /**
   * Before entries are taken: where a deadline has passed and this service hasn't closed it yet, because it was away, it does so first. Else it would take one dated before it that
   * was written after. Only the first entry after a vote looks, which reads that date anyway.
   */
  async closeDeadlines_(log: HostLogState): Promise<void> {
    const { logId } = log.genesis, now = this.#parts.now()
    if (this.#came.has(logId) || !this.#parts.voter.signsFor_(log)) return
    const owed = await this.#calls.get_<number>(EntryKeys.nextVote(logId))
    if (owed === null || owed > now) return
    const duties = await Promise.all(this.votedDomains_(log).map(d => this.#calls.get_<VoteDuty>(EntryKeys.duty(logId, d.domain))))
    if (duties.some(duty => duty?.due !== undefined && duty.due < now)) await this.#voteNow(log, [])
  }

  /** What this service owes as a voter of `log` now, and when it next owes something (null: nothing is). */
  async #voteIn(log: HostLogState, given: ServiceVote[]): Promise<number | null> {
    const logId = log.genesis.logId, domains = this.votedDomains_(log), now = this.#parts.now()
    if (domains.length === 0 && log.authority.signersAsks.size === 0) return null
    const voter = await this.#parts.voter.voterOf_(log)
    if (voter.journal.lost) { await this.#parts.voter.askForKey_(log, voter); return null }
    let nextAt = (await this.#parts.voter.countDays_(log, voter)) ?? Number.POSITIVE_INFINITY
    // Marks last until every vote that has to pass them has
    const waitMs = Math.max(0, ...domains.map(d => d.signs === null ? 0 : Math.max(d.signs.quietMs, d.signs.intervalMs)))
    const came = this.#came.get(logId) ?? { fromMs: now, untilMs: now }
    const held = await Promise.all(domains.map(async d => ({ ...d, before: await this.#parts.voter.dutyOf_(log, d.domain, voter.key) })))
    const voting = new Set(domains.flatMap(d => policiesOf(log, d.domain).flatMap(p => p.holders.length === 0 ? [] : ['anchor', ...p.holders])))
    const turns: number[] = [], seen = [] as (VotedDomain & { readonly before: VoteDuty; duty: VoteDuty; readonly told: ToldDeadlines | null; readonly deadlines: readonly OpenDate[] })[]
    for (const d of held) {
      const read = await this.#seeDates(log, d, d.before, waitMs, came, voting)
      if (read.more) nextAt = now
      const { due } = read.duty, told = due !== undefined && due <= now ? await this.#calls.get_<ToldDeadlines>(EntryKeys.deadlines(logId, d.domain)) : null
      const deadlines = told !== null ? deadlineDates(told.kept.map(([t]) => t), told.manyUntilMs, Number.NEGATIVE_INFINITY, now) : due === undefined ? [] : deadlineDates([due], undefined, Number.NEGATIVE_INFINITY, now)
      seen.push({ ...d, duty: read.duty, told, deadlines })
      if (read.turns.length > 0) turns.push(...read.turns)
    }
    for (const d of seen) if (d.domain !== AUTHORITY_DOMAIN && turns.length > 0) d.duty = { ...d.duty, open: markDates(d.duty.open, turns, waitMs, now, came) }
    this.#came.delete(logId)
    const authority = seen.find(d => d.domain === AUTHORITY_DOMAIN)
    for (const d of seen) if (d.signs !== null) {
      const voted = await this.#voteOn(log, voter, d.domain, d.signs, d.duty, d === authority ? seen : [d], given)
      d.duty = voted.duty
      nextAt = Math.min(nextAt, voted.nextAt ?? Number.POSITIVE_INFINITY)
    }
    for (const d of seen) {
      const closed = Math.min(...[d, ...authority === undefined ? [] : [authority]].flatMap(({ signs, duty }) => signs === null ? [] : [duty.closed]))
      if (d.told !== null && d.duty.due! <= closed) d.duty = this.#deadlinesLeft(logId, d.domain, d.duty, d.told, closed)
      const duty = { ...d.duty, open: d.duty.open.some(([t]) => t <= closed) ? d.duty.open.filter(([t]) => t > closed) : d.duty.open, asked: d.duty.asked.some(t => t <= closed) ? d.duty.asked.filter(t => t > closed) : d.duty.asked }
      if ((Object.keys(duty) as (keyof VoteDuty)[]).some(name => duty[name] !== d.before[name])) this.#calls.put_(EntryKeys.duty(logId, d.domain), duty satisfies VoteDuty)
    }
    return Number.isFinite(nextAt) ? nextAt : null
  }

  /** Keep what `closed` leaves of a domain's deadlines, and in its duty the next of them. */
  #deadlinesLeft(logId: string, domain: string, { due: _due, ...duty }: VoteDuty, told: ToldDeadlines, closed: number): VoteDuty {
    const kept = told.kept.filter(([t]) => t > closed), many = told.manyUntilMs !== undefined && told.manyUntilMs > closed ? { manyUntilMs: told.manyUntilMs } : {}
    if (kept.length === 0 && many.manyUntilMs === undefined) { this.#calls.del_(EntryKeys.deadlines(logId, domain)); return duty }
    this.#calls.put_(EntryKeys.deadlines(logId, domain), { kept, ...many } satisfies ToldDeadlines)
    return { ...duty, due: deadlineDates(kept.map(([t]) => t), many.manyUntilMs, closed, this.#parts.now())[0]!.t }
  }

  /**
   * When `vote` has to run for `logId` next (service clock), or null: nothing is owed. A write, and whoever waits for one (`askClosing`), brings it forward. For a host that turned `autoVote` off and wakes itself.
   */
  nextVoteAt(logId: string): Promise<number | null> {
    return this.#calls.run_(() => this.#calls.get_<number>(EntryKeys.nextVote(logId)))
  }

  /** The log's domains whose writes this service's votes must close: none when it votes on no domain. */
  votedDomains_(log: HostLogState): readonly VotedDomain[] {
    const domains = log.authority.began.all.map(d => d.domain).flatMap((domain): VotedDomain[] => {
      const policies = policiesOf(log, domain), topics = policies.find(p => p.closingEveryMs !== null) ?? null
      const signs = topics === null ? this.#parts.voter.dutyPolicy_(log, domain) : null, ordered = isSequencePolicy(domainFinalityAt(log.authority, domain, Number.MAX_SAFE_INTEGER)?.policy)
      return ordered || policies.length > 0 ? [{ domain, signs, topics }] : []
    })
    return domains.some(d => d.signs !== null) ? domains : []
  }

  /** Note the dates of the entries that came to `domain` since the last run. `turns`: those of the authority that every domain is closed past (`turnsPage`). The first run on a log that others had written to for long takes it in parts. */
  async #seeDates(log: HostLogState, { domain, topics }: VotedDomain, duty: VoteDuty, waitMs: number, came: Came, voting: ReadonlySet<string>): Promise<{ readonly duty: VoteDuty; readonly more: boolean; readonly turns: readonly number[] }> {
    const now = this.#parts.now(), prefix = EntryKeys.entries(log.genesis.logId, domain), after = prefix + duty.seen.slice(1), skew = maxFutureSkewMs(log, domain)
    let { seen } = duty, read = 0, more = false
    const times: number[] = [], turns: number[] = []
    for await (const row of this.#parts.store.iteratePrefix(prefix, { after })) {
      if (row.key <= after) continue
      if (++read > SEEN_RUN_ENTRIES) { more = true; break }
      const stored = decodeRecord<StoredLogEntry>(row.value), at = shownAuthorTime(stored)
      if (domain === AUTHORITY_DOMAIN && stored.entry !== undefined && turnsPage(readEntry(decodeEntry(stored.entry)), voting, log.authority)) turns.push(at!)
      // One that hides its date is closed past like one dated a moment later (so far clocks differ anyway), and again once it can't be dated ahead any more
      const dates = at === null ? [came.untilMs + CLOCK_NOISE_MS, came.untilMs + skew] : [at]
      times.push(...(topics === null ? dates : dates.flatMap(t => settlingTimes(topics, log.genesis.createdAtMs, t))))
      seen = `s${row.key.slice(prefix.length)}`
    }
    return { duty: read === 0 ? duty : { ...duty, seen, open: markDates(duty.open, times, waitMs, now, came) }, more, turns }
  }

  askBudget_(logId: string): AskBudget {
    let budget = this.#askBudgets.get(logId)
    if (budget === undefined) this.#askBudgets.set(logId, budget = new AskBudget())
    return budget
  }

  /**
   * Somebody waits until `times` are closed. For those that have come this service votes soon where it is a voter, and tells the others who listen
   * (`LogChangeNotice.asked`), as often as entries come and a little more (`AskBudget`). A time to come is a deadline: it closes past that once it has passed, also when nobody is
   * there any more (`keepDeadlines`). It closes past each also where nothing is dated there. Only who may write in the domain can ask, and for the authority who may read the log, which whoever orders a domain waits for. Anything else is dropped, and nobody is told.
   */
  askClosing(logId: string, request: SignedHostRequest<{ readonly domain: string; readonly times: readonly number[] }>): Promise<void> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId), { domain } = request.body, times: unknown = request.body.times, now = this.#parts.now()
      if (!(await this.#parts.callers.checkRequest_(log, request, 'ask_closing', null)).ok || !isTimes(times) || times.length === 0 || times.length > DEADLINES_EACH) return
      const by = idOf(request.signer), policy = policiesOf(log, domain).at(-1), joined = this.#parts.callers.allows_(log, by, domain === AUTHORITY_DOMAIN ? 'read' : 'write', logId)
      if (policy === undefined || !(joined || (domainLabel(domainRecordOf(log.authority.began, domain)) === 'public' && opensWrites(log.authority)))) return
      const signs = this.#parts.voter.dutyPolicy_(log, domain) !== null || this.#parts.voter.dutyPolicy_(log, AUTHORITY_DOMAIN) !== null, person = joined ? log.authority.accountOf(by) ?? by : ''
      const ahead = times.filter(t => t > now), come = Math.max(...times.filter(t => t <= now + policy.maxFutureSkewMs))
      let duty = signs ? await this.#parts.voter.dutyOf_(log, domain, this.#parts.voter.voterKey_(log)) : null
      const had = duty
      if (duty !== null && ahead.length > 0 && policy.closingEveryMs === null) {
        const told = keepDeadlines(await this.#calls.get_<ToldDeadlines>(EntryKeys.deadlines(logId, domain)) ?? { kept: [] }, ahead, person)
        duty = this.#deadlinesLeft(logId, domain, duty, told, duty.closed)
      }
      if (Number.isFinite(come)) {
        if (this.askBudget_(logId).take(domain, person === '' ? by : person, policy.intervalMs, now)) {
          // Closed already, or waited for: more of them change nothing
          if (duty !== null && come <= now && come > duty.closed && !duty.asked.includes(come) && duty.asked.length < MAX_ASKED) {
            // Where nothing here is dated at that time or later, it counts as the date of something that came now
            const open = duty.open.some(([t]) => t >= come && t <= now) ? duty.open : markDates(duty.open, [come], Math.max(policy.quietMs, policy.intervalMs), now, { fromMs: now, untilMs: now })
            duty = { ...duty, open, asked: [...duty.asked, come], rush: rushed(duty.rush, now, policy) }
          }
          this.#parts.notices.newIn_(logId)
          this.#parts.notices.announce_(logId).asked.push([domain, come])
        }
      }
      if (duty === null || duty === had) return
      this.#calls.put_(EntryKeys.duty(logId, domain), duty satisfies VoteDuty)
      await this.#voteBy(logId, duty.asked === had!.asked ? duty.due! + policy.quietMs : now)
    })
  }

  /** Give the votes this service owes on one domain now, which close it past the dates of `over`; when it next owes something (null: nothing is). */
  async #voteOn(log: HostLogState, voter: Voter, domain: string, policy: ResolvedSettlement, duty: VoteDuty, over: readonly (VotedDomain & { readonly duty: VoteDuty; readonly deadlines: readonly OpenDate[] })[], given: ServiceVote[]): Promise<{ readonly duty: VoteDuty; readonly nextAt: number | null }> {
    const now = this.#parts.now(), from = closesFrom(duty, policy), lastAt = async () => (await voter.journal.last(domain, 'entry'))?.n ?? null, unlisted = duty.cursor !== duty.seen || duty.deferred.some(c => c[1]! <= now)
    const openIn = (d: VoteDuty): OpenDate[] => [
      // Whoever had a right until then could still date something before that
      ...openEnds(authorityGenesisOf(log.genesis), log.authority, domain, d.closed).map(end => ({ ...end, unlisted: false })), ...over.flatMap(o => o.deadlines.filter(({ t }) => t > d.closed)), ...over.flatMap(({ domain: of, topics, duty: { open, asked, rush } }) => open.flatMap(([t, , untilMs]) =>
      // The times of a calendar everybody has known for long
      t > d.closed ? [{ t, knownMs: topics !== null ? t : Math.max(untilMs, t), unlisted: of === domain && d === duty && unlisted, asked: topics !== null || asked.some(a => a <= t), pauseMs: askedPause(policy, rush) }] : []))]
    if (openIn(duty).length === 0) return { duty, nextAt: null }
    const last = await lastAt(), due = voteDueAt(policy, openIn(duty), last, now)
    if (due === null || due > now) return { duty, nextAt: due }
    const reached: Listed[] = [], deferred: Listed[] = []
    for (const c of duty.deferred) (c[1] !== null && c[1] > now ? deferred : reached).push(c)
    const prefix = EntryKeys.entries(log.genesis.logId, domain), after = prefix + duty.cursor.slice(1)
    let { cursor } = duty, more = false
    if (duty.cursor !== duty.seen) for await (const row of this.#parts.store.iteratePrefix(prefix, { after })) {
      if (row.key <= after) continue
      if (reached.length >= VOTE_RUN_ENTRIES || cursor === duty.seen) { more = cursor !== duty.seen; break }
      const entry = decodeRecord<StoredLogEntry>(row.value), shown = shownAuthorTime(entry)
      ;(shown !== null && shown > now ? deferred : reached).push([entry.copy, shown])
      cursor = `s${row.key.slice(prefix.length)}`
    }
    const through = more || now < from ? -1 : Math.max(-1, closesThrough(policy, openIn(duty), now))
    const reachedBy = { ...duty, cursor, deferred }, nextAt = (d: VoteDuty, voted: number | null) => {
      const next = more ? now : voteDueAt(policy, openIn(d), voted, now)
      return next === null || more ? next : Math.max(next, from)
    }
    if (reached.length === 0 && through <= duty.closed) return { duty: reachedBy, nextAt: nextAt(reachedBy, last) }
    const said = await this.#say(log, voter, domain, policy, reachedBy, reached, through, given)
    return { duty: said, nextAt: nextAt(said, await lastAt()) }
  }

  /**
   * List these on `domain`, and close it through `through` where that is later than before: one vote, or as many as the list takes.
   * Each is in the journal before it is stored with the duty after it, so no two ever follow the same one. A vote says
   * nothing about what is dated later than itself, so an entry that hides its date is listed again until it can't be.
   */
  async #say(log: HostLogState, { key, journal }: Voter, domain: string, policy: ResolvedSettlement, duty: VoteDuty, reached: readonly Listed[], through: number, given: ServiceVote[]): Promise<VoteDuty> {
    const { genesis: { logId }, authority: { signers: { step: under } } } = log, now = this.#parts.now(), skew = policy.maxFutureSkewMs
    const hidden = new Map([...duty.hidden, ...reached.flatMap(([copy, at]) => at === null ? [[copy, now + skew] as const] : [])])
    // What it has closed it can't list any more
    const list = new Map<string, number | null>([...[...hidden.keys()].map(copy => [copy, null] as const), ...reached.filter(([, at]) => at !== null && at > duty.closed)])
    const all = [...list], record = votesRecord(domainRecordOf(log.authority.began, domain)!), closes = through > duty.closed
    if (all.length === 0 && !closes) return duty
    let before: { readonly n: number; readonly id: string } | null = await journal.last(domain, 'entry')
    for (let from = 0; from === 0 || from < all.length; from += LISTED_AT_ONCE) {
      const at = Math.max(now, (before?.n ?? -1) + 1), last = from + LISTED_AT_ONCE >= all.length
      const parts: EntryPart[] = [['after', before === null ? null : hexToBytes(before.id)], ...voteParts({
        under, list: all.slice(from, from + LISTED_AT_ONCE).map(([copy, t]) => ({ copy: hexToBytes(copy), at: t })), closed: last && closes ? through : null,
      })]
      const head: EntryHead = { log: hexToBytes(logId), domain: record.domain, by: hexToBytes(key.id), at }, place = { domain, kind: 'entry', n: at } as const
      const { id, bytes: entry } = await journal.sign(place, async () => { const { id, entry } = await signVote(key, head, parts); return { id: bytesToHex(id), bytes: entry } })
      // Who hides nothing has one copy, named like the entry
      await this.#parts.entries.storeEntry_(logId, { row: { domain: record.domain, label: domainLabel(record), id, copy: id, at, entry }, said: null, keys: [[KEY_SCHEME, key.publicKey]] }, skew)
      await journal.settled(place, id)
      given.push({ domain, id, atMs: at })
      before = { n: at, id }
    }
    return { ...duty, closed: closes ? through : duty.closed, hidden: [...hidden].filter(([, until]) => until > now) }
  }
}

/** What of it is called on a `LogService`. */
export type ServiceVotingCalls = Pick<ServiceVoting, 'vote' | 'nextVoteAt' | 'askClosing'>
