import { domainLabel } from './domain-records.js'
import { checkPullProgress, checkedEntry, compareAuthored } from './log-entries.js'
import { briefCut, signExportedViewCutQuorum, signQuorumRotationCert, type QuorumState } from './log-signatures.js'
import { deriveInitialQuorumFromGenesis } from './release-track.js'
import type { GivenEntry, SubmitEntryResult, DomainRecord, DomainLogGenesis, PublishedExportView } from './log-session-types.js'
import { bytesToHex, hexToBytes, KEY_SCHEME, principalOf, type PrincipalId } from '@chronolog/canonical'
import { decodeEntry, encodeEntry, readEntry, signDrafts, type CommandOutcomeRecord, type LogEntry } from '@chronolog/kernel'
import { entryHolds, keysById, signerKeys, type EntryLogs, type KeyOf } from './entry-log.js'
import type { WholeKey } from './log-keys.js'
import { admitAs, delegationViewEntries, importSigners, viewSigners, type DelegationGrant, type DelegationViewChanges, type SourceGenesis, type HostRequestAction, type SignedHostRequest } from './datalog-authority.js'
import { readDelegationImport } from './delegation-import.js'
import { authorityGenesisOf, familyRootOf, computeGenesisLogId } from './log-session-genesis.js'
import { DEFAULT_DELEGATION_VIEW, LOG_BATCH_BYTES, SUBMIT_BATCH_ENTRIES, isGrantList } from './log-session-wire-limits.js'
import type { LogBase } from './log-session-checkpoint-format.js'
import type { ExportedViewBody, LogServiceApi } from './log-service-runtime.js'
import type { LogSession } from './log-session.js'

export interface LogSessionForeignAccess {
  submitEntries(domain: string, items: readonly GivenEntry[]): Promise<readonly SubmitEntryResult[]>
  request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B>
  readonly host: LogSession['host']
  readonly authority: LogSession['authority']
  readonly logId: LogSession['logId']
  readonly identity: LogSession['identity']
  hostNow(): number
  authorNow(domain: string): number
  readonly domainSpecs: Map<string, DomainRecord>
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  readonly submitAuthority: LogSession['submitAuthority']
  readonly checkpointBases: Map<string, LogBase>
  /** `LogSession.holdEarlier`. */
  holdEarlier(domain: string): Promise<void>
  readonly familyFacts: LogSession['familyFacts']
  logGenesis(): Promise<DomainLogGenesis>
  readonly entries: EntryLogs
  /** An author's whole key, by id. */
  readonly keyOf: KeyOf
  readonly syncWithHost: LogSession['syncWithHost']
  /** Whether the domain's fold took family fact `factId` as an import (`DomainFoldEngine.hasImported`). */
  importedHere(domain: string, factId: string): boolean
  /** Part `part` of fact `factId`'s outcome in the domain's current fold. */
  outcomeOf(domain: string, factId: string, part: number): CommandOutcomeRecord | undefined
  readonly refusalOf: LogSession['refusalOf']
}

function defaultDomainOf(session: LogSessionForeignAccess): string {
  const domain = [...session.domainSpecs.values()].find(d => d.isDefaultDomain)?.domain ?? [...session.domainSpecs.keys()][0]
  if (domain === undefined) throw new Error('DELEGATION_VIEW_NO_DOMAIN')
  return domain
}

/** Steps one entry with an import carries at most: each holds a signature, and a new signer's key. */
const IMPORT_STEPS = 8

/**
 * Publish this log's delegation view (`chronolog-delegation-view/v1`, needs `bind`): the accounts
 * and device keys that hold roles on logs delegating to it (`delegate`). Each publication is a new
 * cut: `grants`, the full set, replaces the last one; or `{ set, removed }` changes the latest one
 * (O(changed) for the service, and for the logs that follow it).
 */
export async function publishDelegationView(session: LogSessionForeignAccess,
  grants: readonly DelegationGrant[] | Pick<DelegationViewChanges, 'set' | 'removed'>,
  options: { readonly viewName?: string; readonly domain?: string } = {},
): Promise<PublishedExportView> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const domain = options.domain ?? defaultDomainOf(session)
  const viewName = options.viewName ?? DEFAULT_DELEGATION_VIEW
  const body = isGrantList(grants)
    ? { domain, viewName, entries: delegationViewEntries(grants), keyMode: 'order-keyed' as const }
    : { domain, viewName, changes: { set: delegationViewEntries(grants.set), removed: [...grants.removed] }, keyMode: 'order-keyed' as const }
  return racing(async () => {
    const { held } = await signersHeld(session, viewName)
    const next = await signersDue(session)
    return publishSigned(session, body, held, next.includes(session.identity.id) ? next : held.signers, session.identity)
  })
}

/** How often a publication another device got ahead of is tried again. */
const VIEW_RACES = 5

/** Run `publish`, again while another device published in between. */
async function racing<T>(publish: () => Promise<T>): Promise<T> {
  for (let i = 1; ; i++) {
    try { return await publish() }
    catch (err) { if (i === VIEW_RACES || !/EXPORT_CUT_(CONFLICT|STALE|INVALID)|EXPORT_SIGNERS_INVALID/u.test(String(err))) throw err }
  }
}

/** The signers of `viewName` its latest cut names (before the first cut: the log's creator), and that cut's domain. */
async function signersHeld(session: LogSessionForeignAccess, viewName: string): Promise<{ readonly held: QuorumState; readonly domain: string | null }> {
  const genesis = await session.logGenesis()
  const latest = await session.host!.readExportedView(session.logId, viewName, { limit: 0 }).catch((err: unknown) => {
    if (/EXPORT_VIEW_NOT_FOUND/u.test(String(err))) return null
    throw err
  })
  return { held: latest?.quorumState ?? deriveInitialQuorumFromGenesis(genesis, viewName), domain: latest?.domain ?? null }
}

/** The signers the log gives now (`viewSigners`). */
async function signersDue(session: LogSessionForeignAccess): Promise<PrincipalId[]> {
  await session.syncWithHost()
  if (session.authority === null) throw new Error('SESSION_NOT_SYNCED')
  return viewSigners(authorityGenesisOf(await session.logGenesis()), session.authority.latest().registers)
}

/** Publish `body` as `signer`, one of the signers `held` names, and hand the signing on to `next` where that is another set. */
function publishSigned(session: LogSessionForeignAccess, body: ExportedViewBody, held: QuorumState, next: readonly PrincipalId[], signer: LogSession['identity']): Promise<PublishedExportView> {
  const { domain, viewName } = body, { logId } = session
  if (!held.signers.includes(signer.id)) {
    return Promise.reject(Object.assign(new Error(`VIEW_SIGNER_REQUIRED: ${viewName} is signed by other devices of this log; one of them takes this one in (updateViewSigners)`), { code: 'VIEW_SIGNER_REQUIRED' }))
  }
  // The service computes the root; the signer signs the cut over it
  return session.withHostClock(async () => {
    const draft = await session.host!.draftExportedView(logId, session.request('publish_export', logId, body))
    const cutTimeMs = session.hostNow(), step = next.join() !== held.signers.join()
    const authoritySeq = held.authoritySeq + (step ? 1 : 0)
    const rotationChain = step ? [signQuorumRotationCert([signer], { logId, authoritySeq, nextSigners: next, nextThreshold: 1, effectiveAtMs: cutTimeMs })] : []
    const cut = signExportedViewCutQuorum([signer], { logId, domain, viewName, cutTimeMs, viewRoot: draft.viewRoot, authoritySeq, rotationChain })
    return session.host!.publishExportedView(logId, session.request('publish_export', logId, { ...body, cut }))
  })
}

/**
 * Bring the signers of view `viewName` up to date with the log (`viewSigners`): publishes the same view once
 * more, with the new set, and does nothing where the set is right. Any signer may call it at any time.
 * `without` leaves out a device or keyring that is removed next, so that it signs nothing after: call it before
 * the removal. `signer` is the keyring this device came back with, where no device that signs is left.
 */
export async function updateViewSigners(session: LogSessionForeignAccess, viewName: string,
  options: { readonly without?: string; readonly signer?: LogSession['identity']; readonly domain?: string } = {},
): Promise<{ readonly changed: boolean; readonly signers: readonly PrincipalId[] }> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const signer = options.signer ?? session.identity
  return racing(async () => {
    const without = options.without === undefined ? null : principalOf(options.without)
    const next = (await signersDue(session)).filter(p => p !== without)
    const { held, domain: published } = await signersHeld(session, viewName)
    if (next.join() === held.signers.join()) return { changed: false, signers: next }
    if (!next.includes(signer.id)) throw Object.assign(new Error('VIEW_SIGNER_REQUIRED: a device that stays an owner\'s signs the next set'), { code: 'VIEW_SIGNER_REQUIRED' })
    const domain = published ?? options.domain ?? defaultDomainOf(session)
    const body: ExportedViewBody = published === null
      ? { domain, viewName, entries: [], keyMode: 'order-keyed' }
      : { domain, viewName, changes: { set: [], removed: [] }, keyMode: 'order-keyed' }
    await publishSigned(session, body, held, next, signer)
    return { changed: true, signers: next }
  })
}

/**
 * Import view `viewName` of `sourceLogId` (served by `sourceHost`) under `alias`, or move a declared
 * import to the source's latest cut (or `cutTimeMs`). A new alias is declared (needs `bind`, the
 * source genesis checked against its id); a declared one is relayed (needs `read`). A delegation
 * view brings what changed in its grants since the cut held (`readDelegationImport`, in as many
 * facts as that takes), so a delegation (`delegate`) can give roles from it.
 */
export async function importExportedView(session: LogSessionForeignAccess, params: {
  readonly sourceHost: LogServiceApi
  readonly alias: string
  readonly sourceLogId?: string
  readonly viewName?: string
  readonly cutTimeMs?: number
}): Promise<{ readonly cutTimeMs: number; readonly viewRoot: string; readonly grants: number | null }> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const registers = session.authority?.latest().registers
  const declared = registers?.imports.get(params.alias)
  const sourceLogId = params.sourceLogId ?? declared?.sourceLogId
  const viewName = params.viewName ?? declared?.viewName
  if (sourceLogId === undefined || viewName === undefined) throw new Error(`IMPORT_UNKNOWN:${params.alias} is not declared: name its source log and view`)
  const relay = declared !== undefined && declared.sourceLogId === sourceLogId && declared.viewName === viewName
  let delegation: Awaited<ReturnType<typeof readDelegationImport>> | null = null
  try {
    delegation = await readDelegationImport(params.sourceHost, {
      sourceLogId, viewName,
      ...(params.cutTimeMs !== undefined ? { cutTimeMs: params.cutTimeMs } : {}),
      ...(relay ? { held: declared } : {}),
    })
  } catch (err) {
    // Not a delegation view: imported as an ordinary one, unless a delegation gives roles through it
    if (registers?.delegations.has(params.alias) === true || !/DELEGATION_VIEW_INVALID|EXPORT_VIEW_NOT_ENUMERABLE|AUTHORITY_MALFORMED/u.test(String(err))) throw err
  }
  const cut = delegation?.cut ?? (await params.sourceHost.readExportedView(sourceLogId, viewName, { ...(params.cutTimeMs !== undefined ? { cutTimeMs: params.cutTimeMs } : {}), limit: 0 }))
  let sourceGenesis: DomainLogGenesis | undefined
  if (!relay) {
    sourceGenesis = await params.sourceHost.genesisOf(sourceLogId)
    if (sourceGenesis.logId !== sourceLogId || computeGenesisLogId(sourceGenesis) !== sourceLogId) throw new Error('FOREIGN_SOURCE_GENESIS_MISMATCH')
  }
  const signed = briefCut(cut.cut, importSigners(registers ?? { imports: new Map() }, { alias: params.alias, sourceLogId, viewName }, sourceGenesis)!)
  // Far behind the source's signers: first to the cut that brought the last step one fact takes
  const between = signed.auth.kind === 'quorum' && signed.auth.rotationChain.length > IMPORT_STEPS ? signed.auth.rotationChain[IMPORT_STEPS - 1]!.effectiveAtMs : undefined
  if (between !== undefined && between < cut.cutTimeMs) {
    await importExportedView(session, { ...params, sourceLogId, viewName, cutTimeMs: between })
    return importExportedView(session, { ...params, sourceLogId, viewName })
  }
  // A large change spans several facts: the first declares the import, the last completes the cut
  for (const [i, grants] of (delegation?.facts ?? [undefined]).entries()) {
    const res = await session.submitAuthority([{
      relation: 'import',
      alias: params.alias,
      sourceLogId,
      viewName,
      ...(sourceGenesis !== undefined && i === 0 ? { sourceGenesis: sourceGenesis as unknown as SourceGenesis } : {}),
      cut: signed,
      ...(grants !== undefined ? { grants } : {}),
    }])
    if (!res.ok) throw Object.assign(new Error(`${res.code}: ${res.reason}`), { code: res.code })
  }
  const grants = delegation === null ? null : session.authority?.latest().registers.imports.get(params.alias)?.grants?.size ?? null
  return { cutTimeMs: cut.cutTimeMs, viewRoot: cut.viewRoot, grants }
}

/** An entry of the family as a log offers it to the others: whole, with the keys of those who signed it. */
export interface FamilyEntry extends GivenEntry { readonly authorTimeMs: number; readonly factId: string; readonly said: LogEntry }

/**
 * How an entry of this log is offered to its family (`familyFacts`): one written here for the family, at
 * its time; one taken over as the entry it carries, at the time of the taking over (its
 * place here); anything else not at all.
 */
export function familyListing(entry: LogEntry, bytes: Uint8Array, keyOf: KeyOf): FamilyEntry | null {
  const { takes } = entry, said = takes?.entry ?? (entry.family === null ? null : entry)
  if (said === null) return null
  const given = takes === null ? bytes : encodeEntry(takes.signed)
  return { authorTimeMs: entry.head.at!, factId: said.id, said, entry: given, keys: signerKeys([given], keyOf) }
}

/**
 * `familyFacts`, reaching before the domain's checkpoint when the session started from one: the
 * entries the checkpoint stands in for are fetched from the service (a page at a time), each one's
 * signatures checked, then put in authored order. They are returned, not folded or kept. After the
 * checkpoint, the local history answers.
 */
export async function fetchFamilyFacts(session: LogSessionForeignAccess,
  domain: string,
  { after, limit = 100 }: { readonly after?: { readonly authorTimeMs: number; readonly factId: string }; readonly limit?: number } = {},
): Promise<readonly FamilyEntry[]> {
  if ((after?.authorTimeMs ?? 0) <= (session.checkpointBases.get(domain)?.throughMs ?? -1)) await session.holdEarlier(domain)
  // What the device's own store has is held now: only a published base stands for entries it lacks
  const base = session.checkpointBases.get(domain)
  if (!base || !session.host || (after && after.authorTimeMs > base.throughMs)) return session.familyFacts(domain, { ...(after ? {after} : {}), limit })
  const genesis = await session.logGenesis()
  const spec = session.domainSpecs.get(domain)
  if (!spec || domainLabel(spec) !== 'public') throw new Error('FAMILY_IMPORT_PRIVATE_DOMAIN')
  // The service pages in its own order: gather everything behind the checkpoint, then sort
  const behind: FamilyEntry[] = []
  let cursor = '', anchorsAfter = ''
  for (let pages = 0; pages < 10_000; pages++) {
    const page = await session.host.pullAfter(session.logId, domain, cursor, { anchorsAfter })
    checkPullProgress(page, cursor, anchorsAfter)
    for (const e of page.entries) {
      // The log took it back, or a checkpoint stands for it
      if (e.entry === undefined || e.at > base.throughMs) continue
      const checked = checkedEntry(genesis, spec, e.entry, page.keys)
      if (checked?.entry == null) throw new Error('FAMILY_HISTORY_INVALID')
      const listed = familyListing(checked.entry, e.entry, keysById(page.keys))
      if (listed === null) continue
      if (after && compareAuthored({ t: listed.authorTimeMs, id: listed.factId }, { t: after.authorTimeMs, id: after.factId }) <= 0) continue
      behind.push(listed)
    }
    if (!page.more) break
    anchorsAfter = page.nextAnchors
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
  | { readonly factId: string; readonly ok: false; readonly code: string; readonly reason: string }

/**
 * Take over command entries of another log of this log's fork family, with their original signatures
 * (a union merge, docs/FORKS.md): following a parent, or merging from a copy. One
 * written in another log enters this one inside an entry (part `entry`) that this device
 * signs now and that carries the original: this log folds the command at the import's place, never at
 * its original author time, so a command final in its own log (and so at least a window old) is
 * never refused here as late. Every replica folds an import alike: as the command's author writing
 * here at that place, under this log's rules (an author it does not let write is refused; a guest's
 * command counts toward the guest limits in the import's window), once, however many imports carry
 * it (`DomainFoldState.imported`). A command written in this log (its home) is its own: held, or
 * delivered as itself. Only public entries with commands that name this family qualify.
 *
 * `admitAuthors` (an admin's choice, a copy keeping its parent's writers): each author that does not
 * write here as a member is admitted as that role first, authored now and so dated before its
 * imports; neither can be behind a closed window. The answer is the fold's: one is `ok` only when
 * it holds here (or is still provisional), never when this log refuses it.
 */
export async function importFamilyFacts(session: LogSessionForeignAccess,
  domain: string,
  given: readonly GivenEntry[],
  options?: { readonly admitAuthors?: string },
): Promise<readonly FamilyImportResult[]> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const spec = session.domainSpecs.get(domain)
  if (spec === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  if (domainLabel(spec) !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
  const genesis = await session.logGenesis()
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
    else if (!entryHolds({ entry: signed, id, copy: id }, one.keys)) refuse('INVALID_SIGNATURE', 'the entry\'s signature does not hold')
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
    // Each is a write of this device, dated now: after every anchor and admission it holds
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
    // Report what this log decided: an import its fold refused, or one refused as late or past
    // the guest limits, is no import
    for (const { index } of [...own, ...foreign]) {
      const r = results[index]!
      if (!r.ok) continue
      const id = r.importId ?? r.factId
      const refused = session.refusalOf(id)
      if (refused !== undefined) { results[index] = { factId: r.factId, ok: false, code: refused.code, reason: refused.reason ?? refused.code }; continue }
      if (r.importId === undefined) continue
      const outcome = session.outcomeOf(domain, r.importId, 0)
      if (outcome === undefined || outcome.status !== 'rejected') continue
      const reason = outcome.reason ?? 'rejected'
      // Another import carried it first: held once
      if (reason.startsWith('FAMILY_IMPORT_DUPLICATE')) results[index] = { factId: r.factId, ok: true, known: true }
      else results[index] = { factId: r.factId, ok: false, code: reason.startsWith('UNAUTHORIZED_WRITE') ? 'UNAUTHORIZED' : reason.split(':')[0]!, reason }
    }
  }
  return results
}

/**
 * Admit, as `role`, each author of `entries` that does not write their topics here as a member,
 * authored now (so before the imports that follow). A refused admission refuses that author's entries.
 */
async function admitImportedAuthors(
  session: LogSessionForeignAccess,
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
    const member = view !== null && entry.commands.every(({ topic }) => view.guest(asWritten, topic, t, t) === undefined && view.can(authorHex, 'write', topic, t))
    if (member) continue
    pending.set(authorHex, [...(pending.get(authorHex) ?? []), index])
  }
  for (const [principalHex, indexes] of pending) {
    const res = await session.submitAuthority(admitAs(principalHex, role))
    if (res.ok) continue
    for (const index of indexes) results[index] = { factId: results[index]!.factId, ok: false, code: res.code, reason: res.reason }
  }
}
