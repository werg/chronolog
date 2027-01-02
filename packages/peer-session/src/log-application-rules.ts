import { fallbackOf, rulesOnTheWay } from './authority-acts.js'
import { standOf } from './authority-counts.js'
import { rulesAsked, type AuthorityState } from './authority-rights.js'
import { MAX_PROPOSAL_TTL_MS, PROPOSAL_TTL_MS, oldestFirst, proposalIdOf, ruleInFull, type ProposalRegister } from './authority-registers.js'
import { approverKey, voterName } from './authority-asked.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { InlineGroups, type SaidRule } from './inline-groups.js'
import { beginning, type LogAuthorityWriter } from './log-application-authority.js'
import type { LogGroupKeys } from './log-application-group-keys.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import type { LogShowing } from './log-application-showing.js'
import type { LogViews } from './log-application-views.js'
import type { LogWrites } from './log-application-writes.js'
import type { LogApplicationSession } from './log-application.js'
import type { AskingWhy, WhoCan, Why, WhyDesk } from './log-application-why.js'
import type { Approver } from './log-approver.js'
import { ruleStatement, ruleStatements, ruleWarnings, type WhoDecides } from './log-session-rules.js'
import type { ShownWithKeys, TopicOptions } from './log-session-types.js'
import { withApproval, type DomainLogGenesis, type LogPrincipalIdentity, type LogSession } from './log-session.js'
import { decisionTopic, outcomePath } from './votes-binding.js'
import { agreesOf, decidingOf, fewest, rowIdOf, voiceShard, wayTo, type Held, type Place, type RowId, type RuleRow, type Says, type Who } from '@chronolog/authority'
import { bytesToHex } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'

/** An open proposal, with how many say yes to it in each of its ballots. */
export interface LogProposal extends Omit<ProposalRegister, 'ballots'> {
  readonly proposalId: string
  /** One for each rule that asks. `yes`: how many of its people say so, 0 where the voices stand in a domain of their own (`vote`). */
  readonly ballots: readonly (ProposalRegister['ballots'][number] & { readonly yes: number })[]
}

/** What came of a proposal, or of a word on one. */
export interface LogProposalResult {
  readonly proposalId: string
  /** Whether it is no longer pending: carried out, or refused by a vote that is over. */
  readonly applied: boolean
  /** It has passed and waits: anybody's device can carry it out from then on. */
  readonly dueMs?: number
}

/** What came of a rule that an app wrote (`LogApplicationSession.rule`). */
export interface LogRuled {
  /** What `endRule` and `instead` take. */
  readonly id: RowId
  /** Null: it is in force. Else whoever decides there is asked, and then it is. */
  readonly proposal: LogProposalResult | null
  /** The groups by which it names those whom `of`, `stop`, `fallback` or `to` listed: `addGroupMember`, `removeGroupMember` and `fillGroup` change who is in them. */
  readonly groups: readonly string[]
  /** What can't be taken back any more, and where too few are there to agree (`ruleWarnings`, which tells it beforehand). */
  readonly warnings: readonly string[]
}

/** How something is done that may take the agreement of others (`LogApplicationSession.decided`). */
export interface DecidedOptions {
  /** Who signs along with it where a rule is met `together`: an approval window. A function is asked for one only then. */
  readonly approved?: Approver | (() => Approver)
  /** Of a proposal: when it lapses. */
  readonly expiresAtMs?: number
  /** Of a proposal: whose rules shall decide, if several could. */
  readonly at?: Place
}

/** What goes with a proposal (`LogApplicationSession.propose`). */
export interface ProposeOptions extends Omit<DecidedOptions, 'approved'> {
  readonly fallback?: true
  readonly approved?: Approver
}

/**
 * The error of a change that takes the agreement of others where it is made (docs/POWERS.md §5). `propose(error.assertions)` asks them for the same change, and with
 * `together` it is enough that they sign it with its author, as in an approval window. `decided` does either.
 */
export interface RuleAsksError extends Error {
  readonly code: 'AUTHORITY_RULE_ASKS'
  /** The rules that it doesn't meet. */
  readonly rules: readonly RowId[]
  readonly together?: true
  readonly assertions: readonly AuthorityAssertion[]
}

/** Whether `err` is a change that rules ask the agreement of others for (`RuleAsksError`). */
export function asksRules(err: unknown): err is RuleAsksError {
  return err instanceof Error && (err as { code?: unknown }).code === 'AUTHORITY_RULE_ASKS'
}

/** Whoever has one of these can change what holds at a place. */
const CHANGES_RULES: readonly Held[] = ['bind', 'govern', 'seal']
/**
 * How long it takes at least until somebody, wherever their power is from, can change who governs at `at` or what runs there: what people are promised there,
 * from `/` down. 0 where somebody can do it at once, and null where nobody can at all.
 */
export function shortestWaitMs(state: AuthorityState, at: Place): number | null {
  const way = wayTo(at)
  const takes = (rule: RuleRow, given: Place): number => {
    const over = way.indexOf(given) - way.indexOf(rule.at)
    return Math.min(Number.POSITIVE_INFINITY, ...rule.ways.map(w => (typeof w === 'object' ? w.agree.waitMs ?? 0 : (w === 'here' && over >= 0) || (w === 'above' && over < 0) ? 0 : Number.POSITIVE_INFINITY)))
  }
  const least = Math.min(...CHANGES_RULES.flatMap(held => way.map(given => Math.max(0, ...rulesAsked(state, held, at, given).map(rule => takes(rule, given))))))
  return least === Number.POSITIVE_INFINITY ? null : least
}

/** For as many as will show a proof, whom nobody has counted. */
const MANY = 1_000

/** What `LogRules` works with. */
export interface LogRulesParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly authority: Pick<LogAuthorityWriter, 'say_'>
  readonly delivery: Pick<LogKeyDelivery, 'handOnKeys_'>
  readonly groups: Pick<LogGroupKeys, 'rotateStale_'>
  readonly showing: Pick<LogShowing, 'show'>
  readonly views: Pick<LogViews, 'query'>
  readonly writes: Pick<LogWrites, 'submit'>
}

/** Rules and decisions (docs/POWERS.md §2.3, §5): what takes the agreement of others, and the proposals by which they give it. */
export class LogRules {
  readonly #parts: LogRulesParts
  readonly #session: LogSession

  constructor(parts: LogRulesParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /**
   * Say how something is done at a place and below it: `may` names words and acts, and one of `ways` has to be met by whoever does them. `instead` puts it in the place of another.
   * Needs `govern` there. Where the rules in force ask others, it is proposed.
   *
   *     const { groups: [judges] } = await app.rule({ at: 'games/7', may: ['govern'], ways: [agree({ of: ['acct:ann', 'acct:ben', 'acct:eve'], need: 2, waitMs: 86_400_000 }), 'above'] })
   *     await app.decided(() => app.addGroupMember(judges, 'acct:dan'))
   *
   * Several people are a group, which this makes in the same entry (that takes `admit` there), and the same people are the same group each time. Who is in it decides, so a change of that
   * takes what the rule itself asks. `of: 'grp:judges'` names a group of your own.
   *
   * Something that nobody can lift (no `ways`, or `fixed`) is written like any other: `ruleWarnings` tells it beforehand. So is one for which too few are there, and `warnings` says so.
   */
  async rule(rule: SaidRule, options: DecidedOptions = {}): Promise<LogRuled> {
    const groups = new InlineGroups(this.#session.authority?.latest().registers), all = ruleStatements(rule, groups), { done, proposal } = await this.#sayAs(all, options)
    const says = all.at(-1) as ReturnType<typeof ruleStatement>, { state, timeMs } = this.#session.authority!.latest(), { votersOf } = await import('./authority-voters.js')
    const full = ruleInFull(state.regs, says)
    // While it is only proposed its groups aren't there yet
    const coming = (who: Who): number => (proposal === null ? 0 : groups.sizeOf(who) ?? MANY)
    const warnings = ruleWarnings(full, { voters: enough => Math.max(votersOf(state, full, enough, timeMs).length, coming(enough.of)), signers: state.regs.signers.need ?? 1 })
    return { id: rowIdOf(proposal?.proposalId ?? done!, all.length - 1), proposal, groups: groups.names, warnings: [...groups.warnings, ...warnings] }
  }

  /** End a rule: it takes what the rule itself asks for, too. */
  endRule(id: RowId, options: DecidedOptions = {}): Promise<LogProposalResult | null> { return this.say_([{ relation: 'end', id }], options) }

  /** The rules in force on the way to a place, the nearest first. Without one all there are. */
  rules(at?: Place): readonly RuleRow[] {
    const regs = this.#session.authority?.latest().registers
    return regs === undefined ? [] : at === undefined ? [...regs.rules.values()] : [...rulesOnTheWay(regs, at)].reverse()
  }

  /**
   * Whom somebody has to ask who does `held` (a word or an act) at a place by a power given there: each rule with its ways, who counts in them and how many it takes, and how long it waits.
   * `shortestWaitMs` is how soon anybody at all, from `/` down, can change who governs there or what runs there: what whoever joins is promised.
   */
  async whoDecides(held: Held, at: Place = '/'): Promise<WhoDecides> {
    const { state } = this.#session.authority!.latest()
    return { shortestWaitMs: shortestWaitMs(state, at), rules: await this.told_(rulesAsked(state, held, at)) }
  }
  /** These rules with who counts in each way of them, and how many it takes. */
  async told_(rules: readonly RuleRow[]): Promise<WhoDecides['rules']> {
    const { registers, state, timeMs } = this.#session.authority!.latest(), { votersOf } = await import('./authority-voters.js')
    return rules.map(({ id, at, may, ways, fixed }) => ({
      id, at, may, ...(fixed === undefined ? {} : { fixed }),
      ways: ways.map(way => {
        if (typeof way !== 'object') return { way }
        const people = votersOf(state, { id, at, may }, way.agree, timeMs, this.#parts.identity.id)
        return { way: 'agree' as const, agree: way.agree, people, need: fewest(decidingOf(way.agree, registers.signers.need ?? 1), people.length), waitMs: way.agree.waitMs ?? 0 }
      }),
    }))
  }

  /**
   * Why somebody (by default this device) can do `about` at a place, by which powers and until when. Or why not: what is missing, and the calls that would change it, each tried beforehand as
   * the log judges it, with whoever can make them. `about` is a word or an act, or an error or an outcome of this log. It reads alone.
   *
   *     const { text, fixes } = await app.why('bind', { at: 'crm', who: 'acct:agent:helper' })
   *     // fixes[0]: { do: 'lend', with: { to: 'acct:agent:helper', may: ['bind'], at: 'crm' }, by: ['acct:ann'], asks: [] }, and on Ann's device: await app.lend(fixes[0].with)
   */
  async why(about: unknown, asking?: AskingWhy): Promise<Why> { return (await import(/*! @chronolog-lazy */ './log-application-why.js')).why(this.#desk, about, asking) }

  /** Everybody who can do `held` (a word or an act) at a place, by which powers and until when, and last those who can if others agree (`asks`). Sets like `@anyone` stand for whoever is in them. */
  async whoCan(held: string, asking?: Pick<AskingWhy, 'at'>): Promise<readonly WhoCan[]> { return (await import(/*! @chronolog-lazy */ './log-application-why.js')).whoCan(this.#desk, held, asking) }
  get #desk(): WhyDesk { return { session: this.#session, rules: this, me: this.#parts.identity.id } }

  /**
   * Begin a domain at a name that has no topic yet, with what it says for all below it (needs `govern`, or `introduce` where `game/*` says all of it). One with `readers` of its own is private to
   * its own people: whoever was given something above has it there only if they govern there (`onlyHere`, in the same entry, so there is no moment without it). Leave that out with
   * `settings` by hand. `rules` go in the same entry, such as one about `govern`, by which the place governs itself from its first moment.
   */
  async begin(topic: string, { rules = [], ...settings }: TopicOptions & { readonly rules?: readonly Omit<SaidRule, 'at'>[] } = {}, options: DecidedOptions = {}): Promise<LogProposalResult | null> {
    if (this.#session.domainOf(topic) === topic) throw Object.assign(new Error(`DOMAIN_NAME_TAKEN: ${topic} is a domain already`), { code: 'DOMAIN_NAME_TAKEN' })
    const groups = new InlineGroups(this.#session.authority?.latest().registers), says = rules.map(rule => ruleStatement(groups.rule({ ...rule, at: topic })))
    return this.say_([...beginning(topic, settings), ...groups.says, ...says], options)
  }

  /**
   * Do `act`, or what the rules there ask for (`RuleAsksError`): where they are met `together` it is done again with the approval window, and otherwise it is proposed to whoever decides.
   * Resolves the proposal, or null once it is done. `act` is any call that changes the log's authority, and passes on what it gets:
   *
   *     await app.decided(how => app.bindTopic({ topic: 'games/7', module, ...how }), { approved: () => openApproval({ url, object }) })
   */
  async decided(act: (how: { readonly approved?: Approver }) => Promise<unknown>, { approved, ...options }: DecidedOptions = {}): Promise<LogProposalResult | null> {
    try { await act({}) } catch (err) {
      if (!asksRules(err)) throw err
      if (err.together === true && approved !== undefined) await act({ approved: typeof approved === 'function' ? approved() : approved })
      else {
        // What only signatures of one entry can meet is nothing to vote on: whoever called has to ask for them
        const regs = this.#session.authority!.latest().registers, asked = err.rules.flatMap(id => regs.rules.get(id) ?? [])
        if (err.assertions.length === 0 || (err.together === true && !asked.every(rule => agreesOf(rule).some(({ together }) => together !== true)))) throw err
        return this.#propose(err.assertions, options, asked)
      }
    }
    return null
  }

  /** Say something of the authority, or ask for it (`decided`). */
  async say_(says: readonly AuthorityAssertion[], options: DecidedOptions = {}): Promise<LogProposalResult | null> { return (await this.#sayAs(says, options)).proposal }

  /** The same. `done`: the entry that says it, where nobody else had to agree. */
  async #sayAs(says: readonly AuthorityAssertion[], options: DecidedOptions): Promise<{ readonly done?: string; readonly proposal: LogProposalResult | null }> {
    let done: string | undefined
    const proposal = await this.decided(async how => { done = (await this.#parts.authority.say_(says, withApproval(how))).factId }, options)
    if (done === undefined) return { proposal }
    // It may leave key groups to rotate (who governs, a removed keyring), and new readers without keys
    await this.#parts.groups.rotateStale_()
    await this.#parts.delivery.handOnKeys_()
    return { done, proposal }
  }

  /** Open proposals, oldest first: all, or those whose deciding place is `at`. */
  proposals({ at }: { readonly at?: Place } = {}): readonly LogProposal[] {
    const latest = this.#session.authority?.latest()
    if (latest === undefined) return []
    const { registers: regs, state } = latest
    return oldestFirst(regs.proposals, p => p.proposedAtMs).filter(([, p]) => at === undefined || p.at === at).map(([proposalId, p]) => ({ proposalId, ...p, ballots: p.ballots.map(ballot => ({
      ...ballot, yes: Math.max(0, ...standOf(state, p, ballot).map(({ yes }) => yes)),
    })) }))
  }

  /**
   * Ask for the agreement that statements take where they are made (as `RuleAsksError.assertions` has them; `decided` does it by itself). Whoever is in the log can ask. This device says yes
   * to it in each ballot where its person counts and voices stand in the authority. It is done once all ballots pass, and waits first as long as their rules say. `at`: whose rules shall
   * decide, if several could. Lapses at `expiresAtMs` (by default some days after the votes on it). `fallback`: those who stand by put themselves in the place of people who can't decide
   * any more, in the rule about `govern` at `/`; `assertions` is then empty.
   */
  async propose(assertions: readonly AuthorityAssertion[], options: ProposeOptions = {}): Promise<LogProposalResult> {
    return this.#propose(assertions, options, this.rules(options.at))
  }

  /** `rules`: those that may be asked, as far as anybody knows. */
  async #propose(assertions: readonly AuthorityAssertion[], { at, expiresAtMs, fallback, ...options }: ProposeOptions, rules: readonly RuleRow[]): Promise<LogProposalResult> {
    const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(16))), stands = fallback === true ? this.rules('/').map(fallbackOf).find(says => says !== null) ?? null : null
    const says = stands === null ? assertions : [stands], asked = rules.flatMap(agreesOf)
    const until = expiresAtMs ?? this.#session.nowMs() + (fallback === true || asked.some(a => a.votes !== undefined) ? MAX_PROPOSAL_TTL_MS - 3_600_000
      : Math.min(MAX_PROPOSAL_TTL_MS - 3_600_000, PROPOSAL_TTL_MS + Math.max(0, ...asked.map(a => a.voteMs ?? 0))))
    await this.#parts.authority.say_([{ relation: 'propose', nonce, expiresAtMs: until, assertions: says, ...(at === undefined ? {} : { at }), ...(fallback === true ? { fallback } : {}) }], withApproval(options))
    return this.#proposalOutcome(proposalIdOf(this.#parts.genesis.logId, nonce, says))
  }

  /**
   * One's word on an open proposal: yes, no, abstain, or `{ for }` another voter's name (`voterOf`), whose word then counts for one's own too. A
   * person has one voice, which counts in each ballot where they do, and what they said last holds. It goes where the voices stand: into the log's authority, and into the domain that a
   * rule names for them (`Enough.votes`). `stop`: it isn't to be done though enough agreed, by whom a rule names for that.
   */
  async voice(proposalId: string, says: Says | 'stop', options: { readonly approved?: Approver } = {}): Promise<LogProposalResult> {
    const ballots = this.#proposal(proposalId)?.ballots ?? [], words: (() => Promise<unknown>)[] = []
    const elsewhere = says === 'stop' ? [] : ballots.flatMap(ballot => (ballot.passed === undefined ? this.#votesOf(ballot) : []))
    if (elsewhere.length === 0 || ballots.some(({ rolls }) => rolls.some(roll => typeof roll !== 'number'))) words.push(() => this.#parts.authority.say_([{ relation: 'voice', proposalId, says }], withApproval(options)))
    if (elsewhere.length > 0) {
      for (const { votes, vote, at, people } of elsewhere) {
        const topic = `${decisionTopic(votes, vote)}/${voiceShard(this.voterOf(at), people)}`
        words.push(() => this.#lands(this.#parts.writes.submit({ updates: [{ topic, command: 'voice', input: { says: says as JsonValue } }], ...options })))
      }
    }
    // They may count in one of them and not in the others
    let refused: unknown, counted = false
    for (const word of words) {
      try { await word(); counted = true } catch (error) {
        if (!['AUTHORITY_UNAUTHORIZED', 'votes:no_voice'].includes(String((error as { readonly code?: unknown }).code))) throw error
        refused ??= error
      }
    }
    if (!counted) throw refused
    return this.#proposalOutcome(proposalId)
  }

  /** Stop what enough agreed to while it waits, if a rule names this device's person for that (`Enough.stop`). Decided again, the same people can't stop it again. */
  stop(proposalId: string, options: { readonly approved?: Approver } = {}): Promise<LogProposalResult> { return this.voice(proposalId, 'stop', options) }

  /** What somebody is called where voices of a place are counted: whom `voice(id, { for })` names. By default this device's person. Another place has another name for them. */
  voterOf(at: Place = '/', person: string = approverKey(this.#session.authority!.latest().registers, this.#parts.identity.id)): string { return voterName(this.#parts.genesis.logId, at, person) }

  /**
   * Go on with a proposal (any member): count the voices once the vote is over, show the authority what came of those in a domain of their own, and carry it out once
   * its wait is over. It does what can be done now; call it again for the rest. Voices of a domain of their own are shown once that domain's
   * state is final and signed: until then it resolves with nothing changed. `shown`: that row, as somebody else has it (`LogApplicationSession.show`). With another state than the one
   * by which a ballot passed, that has a different outcome or none, it stops the change: neither counts then.
   */
  async carryOut(proposalId: string, shown?: ShownWithKeys): Promise<LogProposalResult> {
    const p = this.#proposal(proposalId)
    const open = shown !== undefined ? [] : p?.ballots.flatMap(ballot => (ballot.passed === undefined ? this.#votesOf(ballot) : [])) ?? []
    // Counted elsewhere and waiting out its time: there is nothing to say yet, and whoever asks is told when
    const waits = shown === undefined && open.length === 0 && (p?.passed?.dueMs ?? 0) > this.#session.nowMs() && p!.ballots.some(ballot => this.#votesOf(ballot).length > 0)
    if (waits) return this.#proposalOutcome(proposalId)
    if (open.length === 0) await this.#parts.authority.say_([{ relation: 'carry_out', proposalId }], shown === undefined ? {} : { shown })
    else {
      for (const { votes, vote } of open) {
        const topic = decisionTopic(votes, vote), counted = await this.#parts.views.query(topic, null).catch(() => null) as { readonly outcome?: string } | null
        if (counted?.outcome === undefined) await this.#lands(this.#parts.writes.submit({ updates: [{ topic, command: 'count', input: null }] }))
        const row = await this.#parts.showing.show(topic, [{ path: outcomePath(votes, vote), taker: null }])
        // The state that is signed may be from before the count
        if (row !== null) await this.#parts.authority.say_([{ relation: 'carry_out', proposalId }], { shown: row }).catch((error: unknown) => { if ((error as { code?: unknown }).code !== 'AUTHORITY_PROPOSAL_WAITS') throw error })
      }
    }
    return this.#proposalOutcome(proposalId)
  }

  /** Where the voices of a ballot stand that aren't in the authority. */
  #votesOf({ rule, rolls, vote, at }: ProposalRegister['ballots'][number]): readonly { readonly votes: string; readonly vote: string; readonly at: Place; readonly people: number }[] {
    const row = this.#session.authority?.latest().registers.rules.get(rule)
    return row === undefined || vote === undefined ? [] : agreesOf(row).flatMap(({ votes }, way) => {
      const people = rolls[way]
      return votes === undefined || typeof people !== 'number' ? [] : [{ votes, vote, at, people }]
    })
  }

  async #lands(write: ReturnType<LogApplicationSession['submit']>): Promise<void> {
    const { outcome, rejectionCode, lacks } = await (await write).materialized()
    if (outcome !== 'accepted') throw Object.assign(new Error(rejectionCode ?? outcome), { code: rejectionCode ?? outcome, ...(lacks === undefined ? {} : { lacks }) })
  }

  #proposal(id: string): ProposalRegister | undefined { return this.#session.authority?.latest().registers.proposals.get(id) }

  /** Withdraw a proposal this device's account made. */
  async withdrawProposal(proposalId: string): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'withdraw_proposal', proposalId }])
  }

  async #proposalOutcome(proposalId: string): Promise<LogProposalResult> {
    const p = this.#proposal(proposalId), applied = p === undefined
    if (applied) {
      // What the proposal changed may leave key groups to rotate (a member removed, a rule written)
      await this.#parts.groups.rotateStale_()
      await this.#parts.delivery.handOnKeys_()
    }
    const due = applied || p.ballots.some(({ passed }) => passed === undefined) ? null : (await import('./authority-decides.js')).dueMs(this.#session.authority!.latest().registers, p)
    return { proposalId, applied, ...(due === null ? {} : { dueMs: due }) }
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogRulesCalls = Pick<LogRules, 'rule' | 'endRule' | 'rules' | 'whoDecides' | 'why' | 'whoCan' | 'begin' | 'decided' | 'proposals' | 'propose' | 'voice' | 'stop' | 'voterOf' | 'carryOut' | 'withdrawProposal'>
