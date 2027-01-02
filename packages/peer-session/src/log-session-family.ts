import { domainLabel } from './domain-records.js'
import { checkPullProgress, checkedEntry, compareAuthored } from './log-entries.js'
import type { GivenEntry, SubmitEntryResult, DomainRecord, DomainLogGenesis } from './log-session-types.js'
import { bytesToHex, hexToBytes, KEY_SCHEME } from '@chronolog/canonical'
import { roleMay } from '@chronolog/authority'
import { decodeEntry, encodeEntry, readEntry, signDrafts, type CommandOutcomeRecord, type Lacks, type LogEntry } from '@chronolog/kernel'
import { entryHolds, type EntryLogs } from './entry-log.js'
import { keysBeside, type KeyOf, type WholeKey } from './log-keys.js'
import { lettingIn } from './authority-lets-in.js'
import { familyListing, familyRootOf } from './log-session-genesis.js'
import { LOG_BATCH_BYTES, SUBMIT_BATCH_ENTRIES } from './log-session-wire-limits.js'
import type { LogBase } from './log-session-checkpoint-format.js'
import type { LogSession } from './log-session.js'
import type { LogApplicationSession } from './log-application.js'

export interface LogSessionFamilyAccess {
  submitEntries(domain: string, items: readonly GivenEntry[]): Promise<readonly SubmitEntryResult[]>
  readonly host: LogSession['host']
  readonly authority: LogSession['authority']
  readonly logId: LogSession['logId']
  readonly identity: LogSession['identity']
  hostNow(): number
  authorNow(domain: string): number
  readonly domainSpecs: Map<string, DomainRecord>
  readonly submitAuthority: LogSession['submitAuthority']
  readonly checkpointBases: Map<string, LogBase>
  /** `LogSession.holdEarlier`. */
  holdEarlier(domain: string): Promise<void>
  readonly familyFacts: LogSession['familyFacts']
  readonly genesis: DomainLogGenesis
  readonly entries: EntryLogs
  /** An author's whole key, by id. */
  readonly keyOf: KeyOf
  readonly syncWithHost: LogSession['syncWithHost']
  /** Whether the domain's fold took family fact `factId` as an import (`DomainFoldEngine.hasImported`). */
  importedHere(domain: string, factId: string): boolean
  /** Part `part` of fact `factId`'s outcome in the domain's current fold. */
  outcomeOf(domain: string, factId: string, part: number): CommandOutcomeRecord | undefined
  readonly refusalOf: LogSession['refusalOf']
  readonly domainOf: LogSession['domainOf']
}

/** An entry of the family as a log offers it to the others: whole, with the keys of those who signed it. */
export interface FamilyEntry extends GivenEntry { readonly authorTimeMs: number; readonly factId: string; readonly said: LogEntry }

/**
 * `familyFacts`, reaching before the domain's checkpoint when the session started from one: the
 * entries the checkpoint stands in for are fetched from the service (a page at a time), each one's
 * signatures checked, then put in authored order. They are returned, not folded or kept. After the
 * checkpoint, the local history answers.
 */
export async function fetchFamilyFacts(session: LogSessionFamilyAccess,
  domain: string,
  { after, limit = 100 }: { readonly after?: { readonly authorTimeMs: number; readonly factId: string }; readonly limit?: number } = {},
): Promise<readonly FamilyEntry[]> {
  if ((after?.authorTimeMs ?? 0) <= (session.checkpointBases.get(domain)?.throughMs ?? -1)) await session.holdEarlier(domain)
  // What the device's own store has is held now: only a published base stands for entries it lacks
  const base = session.checkpointBases.get(domain)
  if (!base || !session.host || (after && after.authorTimeMs > base.throughMs)) return session.familyFacts(domain, { ...(after ? {after} : {}), limit })
  const genesis = session.genesis
  const spec = session.domainSpecs.get(domain)
  if (!spec || domainLabel(spec) !== 'public') throw new Error('FAMILY_IMPORT_PRIVATE_DOMAIN')
  // The service pages in its own order: gather everything behind the checkpoint, then sort
  const behind: FamilyEntry[] = []
  let cursor = '', votesAfter = ''
  for (let pages = 0; pages < 10_000; pages++) {
    const page = await session.host.pullAfter(session.logId, domain, cursor, { votesAfter })
    checkPullProgress(page, cursor, votesAfter)
    const keyOf = keysBeside(page.keys)
    for (const e of page.entries) {
      // The log took it back, or a checkpoint stands for it
      if (e.entry === undefined || e.at > base.throughMs) continue
      const checked = checkedEntry(genesis, spec, e.entry, keyOf)
      if (checked?.entry == null) throw new Error('FAMILY_HISTORY_INVALID')
      const listed = familyListing(checked.entry, e.entry, keyOf)
      if (listed === null) continue
      if (after && compareAuthored({ t: listed.authorTimeMs, id: listed.factId }, { t: after.authorTimeMs, id: after.factId }) <= 0) continue
      behind.push(listed)
    }
    if (!page.more) break
    votesAfter = page.nextVotes
    cursor = page.next
  }
  behind.sort((a, b) => compareAuthored({ t: a.authorTimeMs, id: a.factId }, { t: b.authorTimeMs, id: b.factId }))
  const out = behind.slice(0, limit)
  if (out.length < limit) out.push(...session.familyFacts(domain, { after: { authorTimeMs: base.throughMs, factId: 'f'.repeat(64) }, limit: limit - out.length }))
  return out
}

/** One entry's answer from `importFamilyFacts`. */
export type FamilyImportResult =
  | {
      readonly factId: string
      readonly ok: true
      /** The log held it already: as one of its own commands, or imported before. */
      readonly known: boolean
      /** The import that carries it here (`SettledCommand.imported`), when this call imported it. */
      readonly importId?: string
    }
  | { readonly factId: string; readonly ok: false; readonly code: string; readonly reason: string; /** The right that its author lacks in this log, where that is why. */ readonly lacks?: Lacks }

/**
 * Take over command entries of another log of this log's fork family, with their original signatures
 * (a union merge, docs/FORKS.md): following a parent, or merging from a copy. One
 * written in another log enters this one inside an entry (part `entry`) that this device
 * signs now and that carries the original: this log folds the command at the import's place, never at
 * its original author time, so a command final in its own log (and so at least a window old) is
 * never refused here as late. Every replica folds an import alike: as the command's author writing
 * here at that place, under this log's rules (an author it does not let write is refused; a guest's
 * command counts toward the domain's limits for guests, by the import's date), once, however many imports carry
 * it (`DomainFoldState.imported`). A command written in this log (its home) is its own: held, or
 * delivered as itself. Only public entries with commands that name this family qualify.
 *
 * `admitAuthors` (an admin's choice, a copy keeping its parent's writers): each author that does not
 * write here as a member is admitted as that role first, authored now and so dated before its
 * imports; neither can be behind a closed window. The answer is the fold's: one is `ok` only when
 * it holds here (or is still provisional), never when this log refuses it.
 */
export async function importFamilyFacts(session: LogSessionFamilyAccess,
  domain: string,
  given: readonly GivenEntry[],
  options?: { readonly admitAuthors?: string },
): Promise<readonly FamilyImportResult[]> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const spec = session.domainSpecs.get(domain)
  if (spec === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  if (domainLabel(spec) !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
  const genesis = session.genesis
  const root = familyRootOf(genesis)
  const known = session.entries.known.get(domain)
  const results: FamilyImportResult[] = []
  /** Entries written here (delivered as themselves) and those of other logs (taken over). */
  const own: { index: number; given: GivenEntry }[] = []
  const foreign: { index: number; given: GivenEntry; entry: LogEntry }[] = []
  for (const one of given) {
    const signed = decodeEntry(one.entry), entry = readEntry(signed), factId = entry.id, id = hexToBytes(factId), t = entry.head.at ?? 0
    const refuse = (code: string, reason: string) => results.push({ factId, ok: false, code, reason })
    if (entry.family !== root) refuse('FAMILY_IMPORT_TARGET', 'the entry does not name this log\'s fork family')
    else if (entry.wrong !== null || entry.commands.length === 0 || entry.says.length > 0) refuse('FAMILY_IMPORT_PARTS', 'only entries with commands are taken over')
    else if (!entryHolds({ entry: signed, id, copy: id }, keysBeside(one.keys))) refuse('INVALID_SIGNATURE', 'the entry\'s signature does not hold')
    else if (known?.has(factId) || session.importedHere(domain, factId)) results.push({ factId, ok: true, known: true })
    else if (t < genesis.createdAtMs) refuse('BEFORE_GENESIS', `BEFORE_GENESIS: written at ${t}, before the log was created at ${genesis.createdAtMs}`)
    else {
      if (bytesToHex(entry.head.log) === genesis.logId) own.push({ index: results.length, given: one })
      else foreign.push({ index: results.length, given: one, entry })
      results.push({ factId, ok: true, known: false })
    }
  }
  const settle = (at: number, res: SubmitEntryResult, importId?: string) => {
    const factId = results[at]!.factId
    if (!res.ok) results[at] = { factId, ok: false, code: res.code, reason: 'reason' in res ? res.reason : res.code }
    else results[at] = { factId, ok: true, known: false, ...(importId !== undefined ? { importId } : {}) }
  }
  if (own.length > 0) {
    const settled = await session.submitEntries(domain, own.map(o => o.given))
    settled.forEach((res, i) => settle(own[i]!.index, res))
  }
  if (foreign.length > 0) {
    const role = options?.admitAuthors
    if (role !== undefined) await admitImportedAuthors(session, foreign, role, results)
    const batch = foreign.filter(f => results[f.index]!.ok)
    // Each is a write of this device, dated now: after every closing and admission it holds
    const log = hexToBytes(session.logId), mine: WholeKey = [KEY_SCHEME, session.identity.publicKey]
    const imports = signDrafts(session.identity, batch.map(({ given }) => ({ log, domain, at: session.authorNow(domain), takes: decodeEntry(given.entry) })))
      .map((signed, i): GivenEntry & { readonly id: string } => ({ entry: encodeEntry(signed), keys: [mine, ...batch[i]!.given.keys], id: readEntry(signed).id }))
    // In requests the service takes: at most SUBMIT_BATCH_ENTRIES entries and LOG_BATCH_BYTES each
    for (let from = 0; from < imports.length;) {
      let to = from, bytes = 0
      while (to < imports.length && to - from < SUBMIT_BATCH_ENTRIES) {
        const size = imports[to]!.entry.length
        if (to > from && bytes + size > LOG_BATCH_BYTES) break
        bytes += size
        to++
      }
      const chunk = imports.slice(from, to)
      const settled = await session.submitEntries(domain, chunk.map(({ entry, keys }) => ({ entry, keys })))
      settled.forEach((res, i) => settle(batch[from + i]!.index, res, chunk[i]!.id))
      from = to
    }
  }
  if (own.length > 0 || foreign.length > 0) {
    await session.syncWithHost()
    // Report what this log decided: an import its fold refused, or one refused as late,
    // is no import
    for (const { index } of [...own, ...foreign]) {
      const r = results[index]!
      if (!r.ok) continue
      const id = r.importId ?? r.factId
      const refused = session.refusalOf(id)
      if (refused !== undefined) { results[index] = { factId: r.factId, ok: false, code: refused.code, reason: refused.reason ?? refused.code }; continue }
      if (r.importId === undefined) continue
      const outcome = session.outcomeOf(domain, r.importId, 0)
      if (outcome === undefined || outcome.status !== 'rejected') continue
      const reason = outcome.reason ?? 'rejected', { lacks } = outcome
      // Another import carried it first: held once
      if (reason.startsWith('FAMILY_IMPORT_DUPLICATE')) results[index] = { factId: r.factId, ok: true, known: true }
      else results[index] = { factId: r.factId, ok: false, code: lacks === undefined ? reason.split(':')[0]! : 'UNAUTHORIZED', reason, ...(lacks === undefined ? {} : { lacks }) }
    }
  }
  return results
}

/**
 * Admit, as `role`, each author of `entries` that does not write their topics here as a member,
 * authored now (so before the imports that follow). A refused admission refuses that author's entries.
 */
async function admitImportedAuthors(
  session: LogSessionFamilyAccess,
  entries: readonly { readonly index: number; readonly entry: LogEntry }[],
  role: string,
  results: FamilyImportResult[],
): Promise<void> {
  await session.syncWithHost()
  const view = session.authority
  const t = session.hostNow()
  const pending = new Map<string, number[]>()
  for (const { index, entry } of entries) {
    const authorHex = entry.by
    const asWritten = { ...entry, head: { ...entry.head, log: hexToBytes(session.logId) }, family: null }
    const member = view !== null && entry.commands.every(({ topic }) => {
      const standing = view.standing(asWritten, topic, session.domainOf(topic), { position: t, dateMs: t })
      return standing !== null && standing.guest === undefined && standing.joins === undefined
    })
    if (member) continue
    pending.set(authorHex, [...(pending.get(authorHex) ?? []), index])
  }
  for (const [principalHex, indexes] of pending) {
    const res = await session.submitAuthority(lettingIn(principalHex, [{ may: [roleMay(role)], at: '/' }]))
    if (res.ok) continue
    for (const index of indexes) results[index] = { factId: results[index]!.factId, ok: false, code: res.code, reason: res.reason }
  }
}

/** `LogApplicationSession.importFamilyFacts`: each entry goes to the domain of its topic here. */
export async function importByDomain(log: Pick<LogApplicationSession, 'session' | 'sync'>, given: readonly GivenEntry[], options?: { readonly admitAuthors?: string }): Promise<readonly { readonly factId: string; readonly ok: boolean; readonly known?: boolean; readonly importId?: string; readonly code?: string; readonly reason?: string }[]> {
  const byDomain = new Map<string, { index: number; entry: GivenEntry }[]>()
  const results = Array.from<unknown, { factId: string; ok: boolean; known?: boolean; importId?: string; code?: string; reason?: string }>(given, () => ({ factId: '', ok: false }))
  given.forEach((entry, index) => {
    const topic = readEntry(decodeEntry(entry.entry)).commands[0]?.topic
    if (topic === undefined || !log.session.hasTopic(topic)) { results[index] = { factId: '', ok: false, code: 'FAMILY_IMPORT_TOPIC', reason: 'this log has no such topic' }; return }
    const domain = log.session.domainOf(topic), list = byDomain.get(domain) ?? []
    list.push({ index, entry })
    byDomain.set(domain, list)
  })
  for (const [domain, list] of byDomain) {
    const out = await log.session.importFamilyFacts(domain, list.map(l => l.entry), options)
    out.forEach((res, i) => { results[list[i]!.index] = { ...res } })
  }
  await log.sync()
  return results
}
