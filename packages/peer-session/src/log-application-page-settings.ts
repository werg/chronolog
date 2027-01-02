import { heardOf } from './authority-sources.js'
import { DEFAULT_GUEST_LIMITS } from './authority-values.js'
import { DEFAULT_HISTORY_RETENTION, type AuthorityAssertion, type BranchPolicy, type HistoryRetention, type ReleaseFile } from './authority-statements.js'
import { entersNamed, guestLimitsOf, historyRetentionOf, waitsToEnter } from './authority-asked.js'
import { trusting } from './authority-credentials.js'
import type { ReleaseRegister } from './authority-registers.js'
import type { LogAuthorityWriter } from './log-application-authority.js'
import type { LogRights } from './log-application-rights.js'
import type { DecidedOptions, LogProposalResult, LogRules } from './log-application-rules.js'
import type { Approver } from './log-approver.js'
import { approvedFirst, ruleStatement } from './log-session-rules.js'
import { withApproval, type LogSession } from './log-session.js'
import { releaseDigest } from './named-bytes.js'
import type { AskedFirst } from './session-approvals.js'
import { ENTERS, type Place } from '@chronolog/authority'
import { ROOT_TOPIC, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { SOURCE_TOPICS, type GuestLimits } from '@chronolog/kernel'
import type { SourceRecord, SourceRule } from '@chronolog/state-tree/shown'

/** What this log says of another one it goes by (`setSource`). */
export interface LogSourceRule extends Partial<Pick<SourceRule, 'age' | 'old' | 'need' | 'who' | 'stronger' | 'from'>> {
  readonly logId: string
  /** The domain there whose state counts. Left out: its people. */
  readonly domain?: string
  /** The topics of that domain that count. Left out: all of them. */
  readonly topics?: readonly string[]
  /** What came of its entries counts, too. */
  readonly outcomes?: boolean
}

/** A log this one goes by for people's rights. */
export interface LogSource {
  readonly name: string
  readonly logId: string
  /** As of when this log knows who has what there: a list of people says it, so that everybody sees if news has stopped coming. Null: nothing was shown yet. */
  readonly heardMs: number | null
  /** How long that lasts, in ms (docs/SHOWN.md §1). Null: until there is news. */
  readonly age: number | null
  /** Why it counts for nothing any more. */
  readonly ended: SourceRecord['ended']
}

/** Where every device is approved, whoever is in by another log is out so long after the last word of it. */
const STRICT_AGE_MS = 14 * 86_400_000

/** What `LogPageSettings` works with. */
export interface LogPageSettingsParts {
  readonly session: LogSession
  readonly authority: Pick<LogAuthorityWriter, 'say_'>
  readonly rights: Pick<LogRights, 'authorityGenesis_'>
  readonly rules: Pick<LogRules, 'rules' | 'say_'>
}

/** What holds for the whole page or a place: who waits to be let in, limits, sources, issuers, releases and routes. */
export class LogPageSettings {
  readonly #parts: LogPageSettingsParts
  readonly #session: LogSession

  constructor(parts: LogPageSettingsParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** Who waits for somebody to let them in, though a sign-in service of the log speaks for them: whoever wasn't given `read` by name, everybody, or nobody (null). */
  get approvesNewcomers(): 'unnamed' | 'every' | null {
    const regs = this.#session.authority?.latest().registers
    return regs === undefined || !waitsToEnter(regs, false) ? null : entersNamed(regs) ? 'unnamed' : 'every'
  }

  /**
   * Let everybody wait who comes in by themselves, until somebody with `admit` lets them in (`approveJoin`): those whom nobody gave `read` by name, or `every` one; null: nobody waits any more.
   * It is the rule `approvedFirst`, and another `rule` about `enter` asks somebody else. With `every` the log takes no service's word, for a checkpoint neither, and the word of the
   * logs that this one goes by ages, unless their rule says already how fast (`setSource`).
   */
  async approveNewcomers(which: 'unnamed' | 'every' | null, options: DecidedOptions = {}): Promise<LogProposalResult | null> {
    const [last, ...more] = this.#parts.rules.rules('/').filter(rule => rule.at === '/' && rule.to === undefined && rule.may.join() === ENTERS), ageless = which === 'every' ? this.sources().filter(s => s.age === null) : []
    const says: readonly AuthorityAssertion[] = [
      ...(which === null ? [] : [ruleStatement({ ...approvedFirst(which), ...(last === undefined ? {} : { instead: last.id }) })]),
      ...[...(which === null && last !== undefined ? [last] : []), ...more].map(({ id }) => ({ relation: 'end', id }) as const),
      ...await Promise.all(ageless.map(async ({ name }) => this.#sourceWith(name, { age: STRICT_AGE_MS }))),
    ]
    return says.length === 0 ? null : this.#parts.rules.say_(says, options)
  }

  /** How much settled history the log's service keeps of what is at a place (`history_retention`), defaults filled in. */
  historyRetention(at: Place = '/'): Required<HistoryRetention> {
    const regs = this.#session.authority?.latest().registers
    return regs === undefined ? { ...DEFAULT_HISTORY_RETENTION } : historyRetentionOf(regs, at)
  }

  /**
   * Set how much history the service keeps of what is at `at` and below (needs `govern` there): `{ keep: 'all' }` keeps every fact's
   * body; `{ keep: 'auto', minAgeMs?, minEntries? }` (the default) lets it drop old bodies a checkpoint covers; `null`: as the place above says.
   * A log that lets nobody in on a service's word keeps everything whatever this says.
   */
  async setHistoryRetention(retention: HistoryRetention | null, { at = '/' }: { readonly at?: Place } = {}): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'history_retention', at, retention }])
  }

  /**
   * How much guests may write in the domain of `name` (`TopicLimits.guests`), defaults filled in. Each domain counts its own guests, and every device counts alike
   * (`spendGuest`). Who writes as a guest is a grant: `write` to `@signed-in` or `@anyone`, on the page
   * or a `topic:` (`grant`); a device that holds no write of its own then writes as a guest.
   */
  guestLimits(name = ROOT_TOPIC): GuestLimits {
    const registers = this.#session.authority?.latest().registers
    return registers === undefined ? DEFAULT_GUEST_LIMITS : guestLimitsOf(registers, this.#session.domainOf(name))
  }

  /** Set the limits for guests in the domain of `name` (needs `govern`), at most what the topic above it gives; `null`: those of the topic above, for the root the defaults. */
  async setGuestLimits(limits: Partial<GuestLimits> | null, name = ROOT_TOPIC): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'settings', topic: this.#session.domainOf(name), limits: { guests: limits } }])
  }

  /**
   * How many entries this device can still write as a guest in the domain of `name` now, and when the next window begins (`again`); null where it doesn't write as a
   * guest. A write past that waits here until then (`LogOperationInspection.pending`).
   */
  guestAllowance(name?: string): { readonly left: number; readonly again: number } | null {
    return this.#session.guestAllowance(name)
  }

  /**
   * Let what is at the places `on` (`source`, `branch main`) change only with an approval that `ask.origin` asks for: another program or release there, another log behind a name,
   * and taking back what was written in its domain (docs/APPROVALS.md). Null ends it. It takes a passkey of the owner that signs for the log (`whoSigns`): that one is let in here, so it can do what it
   * approves. The same again takes in a passkey that came since. They are ordinary rules, met `together` and `from` one page: what another page gets signed counts for none of them. Where such a
   * rule stands, changing it takes an approval too (`approved`).
   */
  async askFirst(on: Place | readonly Place[], ask: AskedFirst | null, options: DecidedOptions = {}): Promise<LogProposalResult | null> {
    const { approvalChanges } = await import(/*! @chronolog-lazy */ './session-approvals.js'), { registers } = this.#session.authority!.latest()
    const { lets, changes } = approvalChanges(registers, typeof on === 'string' ? [on] : on, ask)
    if (lets.length > 0) await this.#parts.authority.say_(lets)
    return changes.length === 0 ? null : this.#parts.rules.say_(changes, options)
  }

  /** Whether everybody who comes in reads the log from its start: nobody is let in on a service's word (`approveNewcomers`), so nobody takes one for a checkpoint. */
  allReplay_(): boolean {
    const regs = this.#session.authority?.latest().registers
    return regs !== undefined && !entersNamed(regs)
  }

  /** The logs this one goes by for people's rights (docs/SHOWN.md §1), by name. */
  sources(): readonly LogSource[] {
    return [...this.#session.authority?.latest().registers.sources ?? []].flatMap(([name, { record }]) => {
      const { rule, ended } = record as SourceRecord
      return rule.of[1] !== AUTHORITY_DOMAIN ? [] : { name, logId: rule.of[0], heardMs: heardOf(record), age: rule.age, ended }
    }).sort((a, b) => (a.name < b.name ? -1 : 1))
  }

  /**
   * Go by another log, and call it `name` here (docs/SHOWN.md). Without `domain` by its people: whoever is in its audience `writer` is in the group
   * `from:<name>/writer`. With one, by what stands in those of its `topics`, or in all: bindings can follow the releases there (`BindTopicParams.follows`).
   * `for` names a topic of this log: the programs of its domain get rows of it, which then keeps the source itself. Null: no longer, and whoever came in by it is out.
   * Where every device is approved, its word on people ages in 14 days, unless `age` says otherwise. `approved`: where something
   * that goes by it takes an approval (docs/APPROVALS.md).
   */
  async setSource(name: string, source: LogSourceRule | null, { for: topic = AUTHORITY_DOMAIN, approved }: { readonly for?: string; readonly approved?: Approver } = {}): Promise<void> {
    const reader = this.#session.domainOf(topic), ours = reader === AUTHORITY_DOMAIN
    let said: Readonly<Record<string, unknown>> | null = null
    if (source !== null) {
      const { logId, domain = AUTHORITY_DOMAIN, topics, outcomes = false, ...rule } = source, people = domain === AUTHORITY_DOMAIN
      const { goesOnFrom, sourceValue } = await import('@chronolog/state-tree/shown'), from = ours ? null : goesOnFrom(this.#session.getEngine(reader).getTopicState(SOURCE_TOPICS + name), [logId, domain])
      said = sourceValue(name, {
        of: [logId, domain], at: people ? [['seats'], ['audience'], ['registers']] : [...topics?.flatMap(topic => [['topic', topic], ['export', topic]]) ?? [['topic'], ['export']], ...outcomes ? [['history']] : []],
        need: null, who: null, sample: null, old: null, age: people && this.allReplay_() ? STRICT_AGE_MS : null, stronger: 'follow', from, ...rule,
      })
    }
    const { name: _, ...rule } = said ?? { name }
    await this.#parts.authority.say_([{ relation: 'source', name, ...(ours ? {} : { domain: reader }), rule: said === null ? null : rule }], approved === undefined ? undefined : { approved })
  }

  /** What is said of a source with another rule: it goes on from the last step seen. */
  async #sourceWith(name: string, more: Partial<SourceRule>): Promise<AuthorityAssertion> {
    const { record } = this.#session.authority!.latest().registers.sources.get(name)!, { rule, steps } = record as SourceRecord, { number, hash } = steps.at(-1)!
    const { name: _, ...said } = (await import('@chronolog/state-tree/shown')).sourceValue(name, { ...rule, from: number === 0 ? rule.from : { number, hash }, ...more })
    return { relation: 'source', name, rule: said }
  }

  /** Who confirms which person a device belongs to: whole keys. At first those its genesis names. */
  get issuers(): readonly string[] { return trusting(this.#parts.rights.authorityGenesis_, this.#session.authority!.latest().registers).trustedIssuers }

  /**
   * Say who confirms accounts from now on, in place of all there are (needs `govern`; where a rule asks others it is proposed). Whom one confirmed that is taken off
   * stays, unless `outFromMs`: then those are out who came since that time on its word alone.
   * Where an issuer's key was stolen, the log's signers take it off at once: `changeSigners([{ distrust: [principalOf(key)] }])`.
   */
  async setIssuers(issuers: readonly string[], { outFromMs, ...options }: { readonly outFromMs?: number } & DecidedOptions = {}): Promise<LogProposalResult | null> {
    return this.#parts.rules.say_([{ relation: 'issuers', issuers: [...new Set(issuers)].sort(), ...(outFromMs === undefined ? {} : { outFromMs }) }], options)
  }

  /**
   * Publish a release on `branch` (default `main`; needs `bind`): its files' `chronolog-tree/v1`
   * root, HTML entry, and each file's sha256, size and media type. The log's host serves it.
   */
  async publishRelease(params: { readonly branch?: string; readonly treeRoot: string; readonly entry: string; readonly files: Readonly<Record<string, ReleaseFile>>; readonly approved?: Approver }): Promise<void> {
    const branch = params.branch ?? 'main'
    // Whoever approves it is shown what changes, and that has to hold when it counts
    const replaces = params.approved === undefined ? {} : { replaces: releaseDigest(this.#session.authority?.latest().registers.releases.get(branch)) }
    await this.#parts.authority.say_([{ relation: 'release', branch, treeRoot: params.treeRoot, entry: params.entry, files: params.files, ...replaces }], withApproval(params))
  }

  /** Withdraw `branch`'s release (needs `bind`). */
  async unpublishRelease(branch: string, options: { readonly approved?: Approver } = {}): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'unrelease', branch }], withApproval(options))
  }

  /** Route participants matching `key` (`acct:…`, `pid:…`, `invite:…`, `link:…`, `default`) to `branch`; null removes it (needs `admin`). */
  async setRoute(key: string, branch: string | null, options: { readonly approved?: Approver } = {}): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'route', key, branch }], withApproval(options))
  }

  /** Set who may read a published branch as the page host serves it (needs `admin`); null: everyone. */
  async setBranchPolicy(branch: string, policy: BranchPolicy | null): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'branch_policy', branch, policy }])
  }

  /** Each branch's read policy (a branch without one is everyone's). */
  branchPolicies(): Readonly<Record<string, BranchPolicy>> {
    const at = this.#session.authority?.latest()
    return at === undefined ? {} : Object.fromEntries([...(at.registers.branchPolicies ?? new Map())])
  }

  /** Each branch's release, as this device folded the log's authority. */
  releases(): Readonly<Record<string, ReleaseRegister>> {
    const at = this.#session.authority?.latest()
    return at === undefined ? {} : Object.fromEntries([...at.registers.releases])
  }

  /** The log's participant routes (key to branch). */
  routes(): Readonly<Record<string, string>> {
    const at = this.#session.authority?.latest()
    return at === undefined ? {} : Object.fromEntries([...at.registers.routes])
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogPageSettingsCalls = Pick<LogPageSettings, 'approvesNewcomers' | 'approveNewcomers' | 'historyRetention' | 'setHistoryRetention' | 'guestLimits' | 'setGuestLimits' | 'guestAllowance' | 'askFirst' | 'sources' | 'setSource' | 'issuers' | 'setIssuers' | 'publishRelease' | 'unpublishRelease' | 'setRoute' | 'setBranchPolicy' | 'branchPolicies' | 'releases' | 'routes'>
