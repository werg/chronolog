import { AuthorityRoots } from './authority-roots.js'
import { logOf } from './authority-sources.js'
import type { AuthorityRegisters } from './authority-registers.js'
import { createAuthorityEntry } from './authority-fold.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { signersIn, votesDomain } from './entry-log.js'
import { keysChanged } from './layered-map.js'
import type { ServiceAuthorityChanges } from './log-service-authority-changes.js'
import type { ServiceAuthority } from './log-service-authority.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceEntries } from './log-service-entries.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceKeys } from './log-service-keys.js'
import type { ServiceLogs } from './log-service-logs.js'
import { type HostLogState, OTHER_HOST_TELLS_MS, registersBeforeIn } from './log-service-state.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { decodeRecord } from './log-session-storage.js'
import type { StoredLogEntry } from './log-session-types.js'
import { type EarlyAuthority, earlyBetween, newsBetween, type SignedAuthority } from './seats-between-logs.js'
import type { ShowRowsAccess } from './show-rows.js'
import { rootsList, showEarly, showRoot, signersOf } from './signed-root.js'
import { voteOf } from './vote-book.js'
import { fromOf } from '@chronolog/authority'
import { bytesToHex, hexToBytes, perfCount, type PrincipalId, sameStep, type StepName } from '@chronolog/canonical'
import { decodeAnyEntry, decodeEntry, readEntry } from '@chronolog/kernel'

/** So many logs' authorities stand ready as trees for the logs that go by them. */
const MAX_TREES = 8

/** So many keys' early words of an authority are looked at, and so often in a row a log is told what is new. */
const MAX_EARLY = 4, TELL_TURNS = 3

/** A root of the authority that a signer signed, and the vote it stands in. */
export interface SignedRights { readonly copy: string; readonly under: StepName; readonly through: number; readonly root: string }

/** What `ServiceNews` works with. */
export interface ServiceNewsParts {
  readonly identity: LogPrincipalIdentity
  readonly now: () => number
  readonly autoVote: boolean
  readonly calls: ServiceCallQueue
  readonly authority: Pick<ServiceAuthority, 'authorityFold_'>
  readonly changes: Pick<ServiceAuthorityChanges, 'submitAuthorityEntry_'>
  readonly entries: Pick<ServiceEntries, 'storedCopy_'>
  readonly keys: Pick<ServiceKeys, 'keysOf_'>
  readonly logs: Pick<ServiceLogs, 'findLog_' | 'loaded_'>
}

/** What the logs here that go by another one's authority hear of it (docs/SHOWN.md §1). */
export class ServiceNews {
  readonly #parts: ServiceNewsParts
  readonly #calls: ServiceCallQueue
  /** The logs whose followers hear of them once this call is over (`tell`). */
  readonly #telling = new Set<string>()
  /** The trees of the authorities that others go by, those asked for last. */
  readonly #trees = new Map<string, AuthorityRoots>()

  constructor(parts: ServiceNewsParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /** Which logs this one goes by, for them. What it goes by now, or somebody who came in by it, may be news already. */
  follow_(logId: string, stored: AuthorityRegisters | null, registers: AuthorityRegisters): void {
    const [had, has] = [stored, registers].map(regs => new Map([...regs?.sources ?? []].map(([name, { record }]) => [name, logOf(record).split('/')[0]!])))
    for (const log of had!.values()) if (![...has!.values()].includes(log)) this.#calls.del_(EntryKeys.followers(log) + logId)
    const came = stored === null ? registers.groupMembers.keys() : keysChanged(stored.groupMembers, registers.groupMembers), moved = new Set<string>()
    if (has!.size > 0) for (const key of came) {
      const member = registers.groupMembers.get(key), from = member?.seen === undefined ? null : fromOf(member.group)
      if (from !== null && member !== stored?.groupMembers.get(key)) moved.add(has!.get(from.source)!)
    }
    for (const [name, log] of has!) {
      if (had!.get(name) !== log) { this.#calls.put_(EntryKeys.followers(log) + logId, 1); moved.add(log) }
    }
    for (const log of moved) this.oweNews_(log)
  }

  oweNews_(logId: string): void {
    this.#calls.put_(EntryKeys.newsOwed + logId, 1)
    this.#telling.add(logId)
  }

  /** A vote on the authority came: the root it signs is its signer's latest. */
  async rightsSigned_(logId: string, { entry, copy }: StoredLogEntry): Promise<void> {
    const outer = decodeAnyEntry(entry!), vote = 'sealing' in outer ? null : voteOf({ id: hexToBytes(copy), ...outer }), root = vote?.root ?? null
    if (vote === null || root === null || root.through === null || root.authority !== root.through) return
    const place = EntryKeys.signedRights(logId) + vote.by, had = await this.#calls.get_<SignedRights>(place)
    if (had !== null && had.through > root.through && sameStep(had.under, vote.under)) return
    this.#calls.put_(place, { copy, under: vote.under, through: root.through, root: root.root } satisfies SignedRights)
    this.oweNews_(logId)
  }

  #treesOf(logId: string): AuthorityRoots {
    const trees = this.#trees.get(logId) ?? new AuthorityRoots()
    this.#trees.delete(logId)
    this.#trees.set(logId, trees)
    for (const [id, old] of this.#trees) { if (this.#trees.size <= MAX_TREES) break; old.close(); this.#trees.delete(id) }
    return trees
  }

  /** The newest state of a log's authority that enough of its signers signed, what single keys said of it since, and what shows rows of both. */
  async #signedAuthority(log: HostLogState): Promise<{ readonly signed: SignedAuthority | null; readonly early: readonly EarlyAuthority[]; readonly access: ShowRowsAccess } | null> {
    const { logId } = log.genesis, { lists } = signersOf(logId, log.authority), { need, signers } = lists.get(rootsList(lists, AUTHORITY_DOMAIN))!, { step, proofs } = log.authority.signers, all: { readonly by: PrincipalId; readonly at: SignedRights }[] = []
    const prefix = EntryKeys.signedRights(logId), given = new Map<string, { weight: number; at: SignedRights[] }>()
    for (const { key, value } of await this.#calls.scan_(prefix)) {
      const at = decodeRecord<SignedRights>(value), signer = signers[key.slice(prefix.length)]
      if (sameStep(at.under, step)) all.push({ by: key.slice(prefix.length) as PrincipalId, at })
      if (signer === undefined || signer.since > step.number || !sameStep(at.under, step) || at.through >= signer.until * 60_000) continue
      const one = given.get(`${at.through}/${at.root}`) ?? { weight: 0, at: [] }
      given.set(`${at.through}/${at.root}`, { weight: one.weight + signer.weight, at: [...one.at, at] })
    }
    const last = [...given.values()].filter(g => g.weight >= need).sort((a, b) => b.at[0]!.through - a.at[0]!.through)[0]?.at
    const later = all.filter(({ at }) => at.through > (last?.[0]!.through ?? 0)).sort((a, b) => Number(b.by in proofs) - Number(a.by in proofs) || b.at.through - a.at.through).slice(0, MAX_EARLY)
    if (last === undefined && later.length === 0) return null
    const fold = await this.#parts.authority.authorityFold_(log), trees = this.#treesOf(logId)
    /** The registers these signed. Null: it says of the log what this service doesn't find in it: not all is here, or its signers lie. */
    const signedOf = ({ through, root }: SignedRights): AuthorityRegisters | null => {
      const registers = registersBeforeIn(log, fold, through + 1)
      return trees.rootOf(registers) === root ? registers : null
    }
    const registers = last === undefined ? null : signedOf(last[0]!)
    const open = async (domain: string, ids: Iterable<string>) => (await Promise.all([...ids].map(id => this.#parts.entries.storedCopy_(logId, domain, id)))).flatMap(row => row?.entry === undefined ? [] : [{ entry: row.entry, sealing: null }])
    const votesOf = (copies: readonly string[]) => open(votesDomain(AUTHORITY_DOMAIN), copies)
    const votes = registers === null ? [] : (await votesOf(last!.map(v => v.copy))).map(showRoot), early: EarlyAuthority[] = []
    for (const { by, at } of later) {
      const state = signedOf(at), [vote] = state === null ? [] : await votesOf([at.copy]), shown = vote === undefined ? null : showEarly(vote, proofs)
      if (state !== null && shown !== null) early.push({ throughMs: at.through, by, ...shown, registers: state })
    }
    const made = await open(AUTHORITY_DOMAIN, [...log.authority.signerSteps.values()].flatMap(s => [s.ask, ...s.words]))
    const by = [...votes.map(v => v.head.by), ...early.map(e => e.vote.head.by), ...made.flatMap(({ entry }) => signersIn(readEntry(decodeEntry(entry))))], known = await this.#parts.keys.keysOf_(logId, [...new Set(by.map(id => bytesToHex(id) as PrincipalId))])
    return {
      signed: registers === null ? null : { throughMs: last![0]!.through, votes, registers }, early,
      access: {
        logId, keyOf: id => known.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null,
        states: { reading: () => Promise.reject(new Error('SHOW_STATE: a service shows only the authority')) },
        genesis: log.genesis, registers: () => log.authority, treeOf: regs => trees.treeOf(regs),
        authorityEntries: ids => open(AUTHORITY_DOMAIN, ids), outcomes: () => Promise.resolve(null),
      },
    }
  }

  /**
   * Tell the logs here that go by this one what its signed authority says of people who are in them: who lost a right, or has it for longer
   * (docs/SHOWN.md §1). Devices that have both logs do the same where they lie with different services. Returns how many entries that made.
   */
  async tell(logId: string): Promise<number> {
    const prefix = EntryKeys.followers(logId), followers = (await this.#calls.run_(async () => {
      this.#calls.del_(EntryKeys.newsOwed + logId)
      return this.#calls.keysUnder_(prefix)
    })).map(key => key.slice(prefix.length))
    let told = 0
    // A call for each: nobody waits for all of them
    for (const follower of followers) for (let turn = 0, more = 1; turn < TELL_TURNS && more > 0; turn++) told += more = await this.#calls.run_(async () => {
      const [log, page] = [await this.#parts.logs.findLog_(logId), await this.#parts.logs.findLog_(follower)], from = log === null || page === null ? null : await this.#signedAuthority(log)
      if (page === null) this.#calls.del_(prefix + follower)
      if (from === null || page === null) return 0
      const signed = from.signed === null ? [] : await newsBetween(page.authority, from.access, from.signed)
      const news = signed.length > 0 ? signed : await earlyBetween(page.authority, from.access, from.signed, from.early)
      for (const [i, { says, shown }] of news.entries()) {
        const { entry, keys } = createAuthorityEntry({ logId: follower, author: this.#parts.identity, authorTimeMs: Math.max(this.#parts.now(), page.authority.timeMs) + i, assertions: says, shown })
        const res = await this.#parts.changes.submitAuthorityEntry_(follower, { entry, keys })
        if (!res.ok) { perfCount(`service.news.refused.${res.code}`); return i }
      }
      return news.length
    })
    return told
  }

  /** What an earlier service on this store didn't tell is told now. */
  async resumeNews_(): Promise<void> {
    for (const key of await this.#calls.keysUnder_(EntryKeys.newsOwed)) this.#telling.add(key.slice(EntryKeys.newsOwed.length))
    this.tellSoon_()
  }

  tellSoon_(): void {
    const logs = [...this.#telling]
    this.#telling.clear()
    if (!this.#parts.autoVote) return
    const tell = (logId: string): void => { void this.tell(logId).catch(() => { perfCount('service.news.failed') }) }
    for (const logId of logs) {
      // The first host of a log tells it. Another one looks a little later, and finds nothing left to say unless that one is away
      const first = this.#parts.logs.loaded_.get(logId)?.authority.hosts?.find(h => h.keeps === 'all')
      if (first === undefined || first.key === this.#parts.identity.id) queueMicrotask(() => { tell(logId) })
      else { const timer = setTimeout(() => { tell(logId) }, OTHER_HOST_TELLS_MS); (timer as { unref?: () => void }).unref?.() }
    }
  }
}

/** What of it is called on a `LogService`. */
export type ServiceNewsCalls = Pick<ServiceNews, 'tell'>
