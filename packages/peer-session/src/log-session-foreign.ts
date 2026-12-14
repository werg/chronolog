import { domainLabel } from './domain-records.js'
import { compareAuthored, signExportedViewCut, verifyExportedViewCut, validLogEntry } from './log-entries.js'
import type { StoredLogEntry, SubmitEntryResult } from './log-session-types.js'
import type { ForeignImportCut } from './log-session-types.js'
import { bytesToHex, equalBytes } from '@chronolog/canonical'
import { computeFactId, decodeSignedFact, type CommandOutcomeRecord, encodeSignedFact, importedFactOf, signFact, verifySignedFact, type SignedFact } from '@chronolog/kernel'
import { verifyProllyProof } from '@chronolog/prolly'
import { AUTHORITY_DOMAIN, admitAs, delegationViewEntries, type DelegationGrant, type DelegationViewChanges, type SourceGenesis, type HostRequestAction, type SignedHostRequest } from './datalog-authority.js'
import { readDelegationImport } from './delegation-import.js'
import { familyHomeOf, familyRootOf, computeGenesisLogId, targetMatchesLog } from './log-session-genesis.js'
import type { DomainRecord, DomainLogGenesis, PublishedExportView, ForeignExportSubscription, ForeignImportActivationResult } from './log-session-types.js'
import { DEFAULT_DELEGATION_VIEW, LOG_BATCH_BYTES, SUBMIT_BATCH_ENTRIES, isGrantList } from './log-session-wire-limits.js'
import { encodeLogWire } from './log-wire.js'
import type { LogCheckpointBase } from './log-session-checkpoint-format.js'
import type { LogServiceApi } from './log-service-runtime.js'
import { activateForeignImport } from './log-session-authority-commands.js'
import type { LogSession } from './log-session.js'

export interface LogSessionForeignAccess {
  request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B>
  readonly foreignSubscriptions: Map<string, ForeignExportSubscription>
  readonly host: LogSession['host']
  readonly verifiedForeignLookups: Map<string, boolean>
  readonly latestForeignCut: Map<string, ForeignImportCut>
  readonly authority: LogSession['authority']
  readonly logId: LogSession['logId']
  readonly identity: LogSession['identity']
  hostNow(): number
  authorNow(domain: string): number
  readonly domainSpecs: Map<string, DomainRecord>
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  readonly submitAuthority: LogSession['submitAuthority']
  readonly checkpointBases: Map<string, LogCheckpointBase>
  readonly familyFacts: LogSession['familyFacts']
  logGenesis(): Promise<DomainLogGenesis>
  readonly knownFacts: Map<string, Map<string, SignedFact>>
  readonly syncWithHost: LogSession['syncWithHost']
  /** Whether the domain's fold took family fact `factId` as an import (`DomainFoldEngine.hasImported`). */
  importedHere(domain: string, factId: string): boolean
  /** Part `part` of fact `factId`'s outcome in the domain's current fold. */
  outcomeOf(domain: string, factId: string, part: number): CommandOutcomeRecord | undefined
  readonly refusalOf: LogSession['refusalOf']
}

// --- Cross-Log Export/Import Push Delivery with Exact Committed Dependency Cuts (§8.2) ---
export async function subscribeToForeignExport(session: LogSessionForeignAccess, params: {
  readonly sourceHost: LogServiceApi
  readonly sourceLogId: string
  readonly sourceDomain: string
  readonly viewName: string
  readonly localAlias: string
  readonly trustedClaimers?: ReadonlySet<string>
}): Promise<ForeignExportSubscription> {
  const sourceGenesis = await params.sourceHost.genesisOf(params.sourceLogId)
  if (sourceGenesis.logId !== params.sourceLogId || computeGenesisLogId(sourceGenesis) !== params.sourceLogId) {
    throw new Error('FOREIGN_SOURCE_GENESIS_MISMATCH')
  }
  const sub = await params.sourceHost.registerSubscription(
    session.request('subscribe', params.sourceLogId, {
      group: `export:${params.viewName}`,
      opaqueTags: [],
      layer1Wakeups: true,
    }),
  )
  const record: ForeignExportSubscription = {
    sourceHost: params.sourceHost,
    sourceLogId: params.sourceLogId,
    sourceDomain: params.sourceDomain,
    viewName: params.viewName,
    localAlias: params.localAlias,
    ...(params.trustedClaimers !== undefined ? { trustedClaimers: params.trustedClaimers } : {}),
    subscriptionId: sub.subscriptionId,
    sourceGenesis,
  }
  session.foreignSubscriptions.set(params.localAlias, record)
  return record
}

/**
 * End the subscription `subscribeToForeignExport` made under `localAlias`, at the source's service
 * (`unregisterSubscription`) and here. An alias with no subscription is no change (`false`).
 */
export async function unsubscribeForeignExport(session: LogSessionForeignAccess, localAlias: string): Promise<boolean> {
  const sub = session.foreignSubscriptions.get(localAlias)
  if (sub === undefined) return false
  const { removed } = await sub.sourceHost.unregisterSubscription(session.request('unsubscribe', sub.sourceLogId, { subscriptionId: sub.subscriptionId }))
  if (session.foreignSubscriptions.get(localAlias) === sub) session.foreignSubscriptions.delete(localAlias)
  return removed
}

/**
 * Process a push wakeup from a subscribed source log export:
 *  - Consumes push wakeup from `sourceHost` (or reads latest settled cut),
 *  - Fetches selective-disclosure `ProllyProof` for `lookupKey`,
 *  - Verifies claim signature + pure-JS `verifyProllyProof`,
 *  - Commits ordered activation into target log's `links.foreignImports[localAlias]`.
 */
export async function processForeignExportPush(session: LogSessionForeignAccess,
  localAlias: string,
  lookupKey: Uint8Array,
  options?: { readonly expectedValue?: Uint8Array },
): Promise<ForeignImportActivationResult> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const sub = session.foreignSubscriptions.get(localAlias)
  if (!sub) throw new Error(`FOREIGN_SUBSCRIPTION_NOT_FOUND:${localAlias}`)

  // Only this export's wakeups, read without draining: notices of the source log for other
  // aliases or groups stay queued for whoever processes them, and these are acknowledged only
  // once the import is activated (a failure leaves them to come again)
  const group = `export:${sub.viewName}`
  const wakeups = (await sub.sourceHost.deliverNotices(session.request('deliver_notices', sub.sourceLogId, { consume: false })))
    .filter(n => n.layer === 1 && n.group === group && n.logId === sub.sourceLogId)
  const latestPos = wakeups.length > 0 ? Math.max(...wakeups.map(n => n.atMs)) : undefined

  const bundle = await sub.sourceHost.proveExportedViewLookup(
    sub.sourceLogId,
    sub.viewName,
    lookupKey,
    latestPos,
  )

  // The source's creator signs its exported view cuts
  const exporterHex = sub.sourceGenesis.creatorPublicKeyHex
  if (sub.trustedClaimers && !sub.trustedClaimers.has(exporterHex)) throw new Error('FOREIGN_IMPORT_UNTRUSTED_CLAIMER')
  const {cut} = bundle
  if (!verifyExportedViewCut(cut, exporterHex) || cut.logId !== sub.sourceLogId || cut.domain !== sub.sourceDomain || cut.viewName !== sub.viewName || cut.cutTimeMs !== bundle.cutTimeMs || cut.viewRoot !== bundle.viewRoot) throw new Error('FOREIGN_IMPORT_CUT_INVALID')
  const verified = verifyProllyProof(bundle.viewRoot, bundle.proof, {
    expectedKey: lookupKey,
    expectedDomain: `export:${sub.viewName}`,
  })
  if (!verified.valid) {
    throw new Error(`FOREIGN_IMPORT_PROOF_INVALID:${verified.reason ?? 'unknown'}`)
  }

  const keyIncluded =
    bundle.proof.kind === 'inclusion' &&
    (options?.expectedValue === undefined || equalBytes(bundle.proof.value, options.expectedValue))

  const keyHex = bytesToHex(lookupKey)
  session.verifiedForeignLookups.set(`${localAlias}@${bundle.cutTimeMs}:${keyHex}`, keyIncluded)
  session.latestForeignCut.set(localAlias, {
    cutTimeMs: bundle.cutTimeMs,
    root: bundle.viewRoot,
  })

  // An import a delegation gives roles through moves only with what changed in its grants
  const held = session.authority?.latest().registers.imports.get(localAlias)
  const facts = held?.grants !== undefined
    ? (await readDelegationImport(sub.sourceHost, { sourceLogId: sub.sourceLogId, viewName: sub.viewName, cutTimeMs: bundle.cutTimeMs, held })).facts
    : [undefined]
  let activated: StoredLogEntry | undefined
  for (const grants of facts) {
    activated = await activateForeignImport(session.host, session.logId, {
      activator: session.identity,
      alias: localAlias,
      sourceLogId: sub.sourceLogId,
      viewName: sub.viewName,
      sourceGenesis: sub.sourceGenesis,
      cut: bundle.cut,
      ...(grants !== undefined ? { grants } : {}),
      // This device's author clock: after every authority fact it holds (the declaration included)
      authorTimeMs: session.authorNow(AUTHORITY_DOMAIN),
    })
  }
  const acked = wakeups.flatMap(n => (n.id !== undefined && n.atMs <= bundle.cutTimeMs ? [n.id] : []))
  if (acked.length > 0) await sub.sourceHost.ackNotices(session.request('deliver_notices', sub.sourceLogId, { ids: acked }))

  return {
    localAlias,
    sourceCutTimeMs: bundle.cutTimeMs,
    sourceViewRoot: bundle.viewRoot,
    keyIncluded,
    targetAuthorityTimeMs: activated!.authorTime,
  }
}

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
  const domain = options.domain ?? [...session.domainSpecs.values()].find(d => d.isDefaultDomain)?.domain ?? [...session.domainSpecs.keys()][0]
  if (domain === undefined) throw new Error('DELEGATION_VIEW_NO_DOMAIN')
  const viewName = options.viewName ?? DEFAULT_DELEGATION_VIEW
  const body = isGrantList(grants)
    ? { domain, viewName, entries: delegationViewEntries(grants), keyMode: 'order-keyed' as const }
    : { domain, viewName, changes: { set: delegationViewEntries(grants.set), removed: [...grants.removed] }, keyMode: 'order-keyed' as const }
  // The service computes the root; this device (the log's creator) signs the cut over it
  return session.withHostClock(async () => {
    const draft = await session.host!.draftExportedView(session.logId, session.request('publish_export', session.logId, body))
    const cut = signExportedViewCut(session.identity, { logId: session.logId, domain, viewName, cutTimeMs: session.hostNow(), viewRoot: draft.viewRoot })
    return session.host!.publishExportedView(session.logId, session.request('publish_export', session.logId, { ...body, cut }))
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
    if (registers?.delegations.has(params.alias) === true || !/DELEGATION_VIEW_INVALID|AUTHORITY_MALFORMED/u.test(String(err))) throw err
  }
  const cut = delegation?.cut ?? (await params.sourceHost.readExportedView(sourceLogId, viewName, { ...(params.cutTimeMs !== undefined ? { cutTimeMs: params.cutTimeMs } : {}), limit: 1 }))
  let sourceGenesis: DomainLogGenesis | undefined
  if (!relay) {
    sourceGenesis = await params.sourceHost.genesisOf(sourceLogId)
    if (sourceGenesis.logId !== sourceLogId || computeGenesisLogId(sourceGenesis) !== sourceLogId) throw new Error('FOREIGN_SOURCE_GENESIS_MISMATCH')
  }
  // A large change spans several facts: the first declares the import, the last completes the cut
  for (const [i, grants] of (delegation?.facts ?? [undefined]).entries()) {
    const res = await session.submitAuthority([{
      relation: 'import',
      alias: params.alias,
      sourceLogId,
      viewName,
      ...(sourceGenesis !== undefined && i === 0 ? { sourceGenesis: sourceGenesis as unknown as SourceGenesis } : {}),
      cut: cut.cut,
      ...(grants !== undefined ? { grants } : {}),
    }])
    if (!res.ok) throw Object.assign(new Error(`${res.code}: ${res.reason}`), { code: res.code })
  }
  const grants = delegation === null ? null : session.authority?.latest().registers.imports.get(params.alias)?.grants?.size ?? null
  return { cutTimeMs: cut.cutTimeMs, viewRoot: cut.viewRoot, grants }
}

/** Query whether `lookupKey` was verified included at a specific committed foreign cut! */
export function isForeignKeyIncludedAtCut(session: LogSessionForeignAccess,
  localAlias: string,
  foreignImports: Readonly<Record<string, ForeignImportCut>> | undefined,
  lookupKey: Uint8Array,
): boolean {
  const cut = foreignImports?.[localAlias]
  if (!cut) return false
  return session.verifiedForeignLookups.get(`${localAlias}@${cut.cutTimeMs}:${bytesToHex(lookupKey)}`) === true
}

/**
 * How a fact of this log is offered to its family (`familyFacts`): a family command written here at
 * its author time; an import as the family command it carries, at the import's author time (its
 * place here); anything else not at all.
 */
export function familyListing(fact: SignedFact, factId: string): { authorTimeMs: number; factId: string; fact: SignedFact } | null {
  const t = fact.authorTime ?? 0
  if (fact.target.kind === 'family') return { authorTimeMs: t, factId, fact }
  const inner = importedFactOf(fact)
  return inner === null ? null : { authorTimeMs: t, factId: computeFactId(inner), fact: inner }
}

/**
 * `familyFacts`, reaching before the domain's checkpoint when the session started from one: the
 * facts the checkpoint stands in for are fetched from the service (a page at a time), each fact's
 * signature checked, then put in authored order. They are returned, not folded or kept. After the
 * checkpoint, the local history answers.
 */
export async function fetchFamilyFacts(session: LogSessionForeignAccess,
  domain: string,
  { after, limit = 100 }: { readonly after?: { readonly authorTimeMs: number; readonly factId: string }; readonly limit?: number } = {},
): Promise<readonly { readonly authorTimeMs: number; readonly factId: string; readonly fact: SignedFact }[]> {
  const base = session.checkpointBases.get(domain)
  if (!base || !session.host || (after && after.authorTimeMs > base.throughMs)) return session.familyFacts(domain, { ...(after ? {after} : {}), limit })
  const genesis = await session.logGenesis()
  const spec = session.domainSpecs.get(domain)
  if (!spec || domainLabel(spec) !== 'public') throw new Error('FAMILY_IMPORT_PRIVATE_DOMAIN')
  // The service pages in its own order: gather everything behind the checkpoint, then sort
  const behind: { authorTimeMs: number; factId: string; fact: SignedFact }[] = []
  let cursor = ''
  for (let pages = 0; pages < 10_000; pages++) {
    const page = await session.host.pullAfter(session.logId, domain, cursor)
    for (const e of page.entries) {
      if (!validLogEntry(genesis, spec, e)) throw new Error('FAMILY_HISTORY_INVALID')
      const listed = e.authorTime > base.throughMs || e.publicFact === undefined ? null : familyListing(e.publicFact, e.factId)
      if (listed === null) continue
      if (after && compareAuthored({ t: listed.authorTimeMs, id: listed.factId }, { t: after.authorTimeMs, id: after.factId }) <= 0) continue
      behind.push(listed)
    }
    if (!page.more) break
    if (page.next === cursor) throw new Error('LOG_PAGE_STALLED')
    cursor = page.next
  }
  behind.sort((a, b) => compareAuthored({ t: a.authorTimeMs, id: a.factId }, { t: b.authorTimeMs, id: b.factId }))
  const out = behind.slice(0, limit)
  if (out.length < limit) out.push(...session.familyFacts(domain, { after: { authorTimeMs: base.throughMs, factId: 'f'.repeat(64) }, limit: limit - out.length }))
  return out
}

/** One fact's answer from `importFamilyFacts`. */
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
 * Admit command facts of another log of this log's fork family, with their original signatures
 * (a union merge, REDESIGN §8.5): following a parent, or merging from a copy. A family command
 * written in another log enters this one as an import (`FactPart` `import`), a fact this device
 * signs now that carries the original: this log folds the command at the import's place, never at
 * its original author time, so a command final in its own log (and so at least a window old) is
 * never refused here as late. Every replica folds an import alike: as the command's author writing
 * here at that place, under this log's rules (an author it does not let write is refused; a guest's
 * command counts toward the guest limits in the import's window), once, however many imports carry
 * it (`DomainFoldState.imported`). A command written in this log (its home) is its own: held, or
 * delivered as itself. Only `family`-targeted public command facts of this family qualify.
 *
 * `admitAuthors` (an admin's choice, a copy keeping its parent's writers): each author that does not
 * write here as a member is admitted as that role first, authored now and so dated before its
 * imports; neither can be behind a closed window. The answer is the fold's: a fact is `ok` only when
 * it holds here (or is still provisional), never when this log refuses it.
 */
export async function importFamilyFacts(session: LogSessionForeignAccess,
  domain: string,
  facts: readonly SignedFact[],
  options?: { readonly admitAuthors?: string },
): Promise<readonly FamilyImportResult[]> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const spec = session.domainSpecs.get(domain)
  if (spec === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  if (domainLabel(spec) !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
  const genesis = await session.logGenesis()
  const root = familyRootOf(genesis)
  const known = session.knownFacts.get(domain)
  const results: FamilyImportResult[] = []
  /** Facts written here (delivered as themselves) and facts of other logs (imported). */
  const own: { index: number; fact: SignedFact }[] = []
  const foreign: { index: number; fact: SignedFact }[] = []
  for (const given of facts) {
    const factId = computeFactId(given)
    const refuse = (code: string, reason: string) => results.push({ factId, ok: false, code, reason })
    if (given.target.kind !== 'family' || given.target.rootLogId !== root) refuse('FAMILY_IMPORT_TARGET', 'the fact does not target this log\'s fork family')
    else if (given.label !== 'public') refuse('FAMILY_IMPORT_LABEL', 'only public facts are imported')
    else if (given.parts.some(part => part.kind !== 'command')) refuse('FAMILY_IMPORT_PARTS', 'only command facts are imported')
    else if (!verifySignedFact(given)) refuse('INVALID_SIGNATURE', 'the fact\'s signature does not verify')
    else if (known?.has(factId) || session.importedHere(domain, factId)) results.push({ factId, ok: true, known: true })
    else if ((given.authorTime ?? 0) < genesis.createdAtMs) refuse('BEFORE_GENESIS', `BEFORE_GENESIS: authored at ${given.authorTime ?? 0}, before the log was created at ${genesis.createdAtMs}`)
    else {
      // Exactly the canonical bytes the author signed, whatever object the caller passed
      const fact = decodeSignedFact(encodeSignedFact(given))
      ;(familyHomeOf(fact.target as Extract<SignedFact['target'], { kind: 'family' }>) === genesis.logId ? own : foreign).push({ index: results.length, fact })
      results.push({ factId, ok: true, known: false })
    }
  }
  // A copy made before imports also took untagged family commands as themselves: those it holds
  // (behind its checkpoint too) are no imports
  if (foreign.some(f => targetMatchesLog(f.fact.target, genesis))) {
    const held = await heldFamilyIds(session, domain, Math.min(...foreign.map(f => f.fact.authorTime ?? 0)))
    for (let i = foreign.length - 1; i >= 0; i--) {
      const { index } = foreign[i]!
      if (!held.has(results[index]!.factId)) continue
      results[index] = { factId: results[index]!.factId, ok: true, known: true }
      foreign.splice(i, 1)
    }
  }
  const settle = (at: number, res: SubmitEntryResult, importId?: string) => {
    const factId = results[at]!.factId
    if (!res.ok) results[at] = { factId, ok: false, code: res.code, reason: 'reason' in res ? res.reason : res.code }
    else results[at] = { factId, ok: true, known: false, ...(importId !== undefined ? { importId } : {}) }
  }
  if (own.length > 0) {
    const settled = await session.host.submitEntries(session.logId, { domain, items: own.map(o => ({ publicFact: o.fact })) })
    settled.forEach((res, i) => settle(own[i]!.index, res))
  }
  if (foreign.length > 0) {
    const role = options?.admitAuthors
    if (role !== undefined) await admitImportedAuthors(session, foreign, role, results)
    const batch = foreign.filter(f => results[f.index]!.ok)
    // Each import is a write of this device, dated now: after every anchor and admission it holds
    const imports = batch.map(({ fact }) => signFact({
      v: 1,
      author: session.identity.publicKey,
      authorTime: session.authorNow(domain),
      target: { kind: 'log', logId: session.logId },
      label: 'public',
      parts: [{ kind: 'import', fact }],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
    }, session.identity.signingSeed))
    // In requests the service takes: at most SUBMIT_BATCH_ENTRIES facts and LOG_BATCH_BYTES each
    for (let from = 0; from < imports.length;) {
      let to = from, bytes = 0
      while (to < imports.length && to - from < SUBMIT_BATCH_ENTRIES) {
        const size = encodeLogWire(imports[to]!).length
        if (to > from && bytes + size > LOG_BATCH_BYTES) break
        bytes += size
        to++
      }
      const chunk = imports.slice(from, to)
      const settled = await session.host.submitEntries(session.logId, { domain, items: chunk.map(publicFact => ({ publicFact })) })
      settled.forEach((res, i) => settle(batch[from + i]!.index, res, computeFactId(chunk[i]!)))
      from = to
    }
  }
  if (own.length > 0 || foreign.length > 0) {
    await session.syncWithHost()
    // Report what this log decided: an import its fold refused, or a fact refused as late or past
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
 * Admit, as `role`, each author of `facts` that does not write their topics here as a member,
 * authored now (so before the imports that follow). A refused admission refuses that author's facts.
 */
async function admitImportedAuthors(
  session: LogSessionForeignAccess,
  facts: readonly { readonly index: number; readonly fact: SignedFact }[],
  role: string,
  results: FamilyImportResult[],
): Promise<void> {
  await session.syncWithHost()
  const view = session.authority
  const t = session.hostNow()
  const pending = new Map<string, number[]>()
  for (const { index, fact } of facts) {
    const authorHex = bytesToHex(fact.author)
    const asWritten: SignedFact = { ...fact, target: { kind: 'log', logId: session.logId } }
    const member = view !== null && fact.parts.every(part => part.kind === 'command' &&
      view.guest(asWritten, part.topic, t, t) === undefined && view.can(authorHex, 'write', part.topic, t))
    if (member) continue
    pending.set(authorHex, [...(pending.get(authorHex) ?? []), index])
  }
  for (const [principalHex, indexes] of pending) {
    const res = await session.submitAuthority(admitAs(principalHex, role))
    if (res.ok) continue
    for (const index of indexes) results[index] = { factId: results[index]!.factId, ok: false, code: res.code, reason: res.reason }
  }
}

/** The ids of the family facts this log holds from `fromMs` on, as itself or imported (behind its checkpoint too). */
async function heldFamilyIds(session: LogSessionForeignAccess, domain: string, fromMs: number): Promise<Set<string>> {
  const held = new Set<string>()
  let after = { authorTimeMs: fromMs - 1, factId: 'f'.repeat(64) }
  for (;;) {
    const page = await fetchFamilyFacts(session, domain, { after, limit: 1_000 })
    for (const f of page) held.add(f.factId)
    if (page.length < 1_000) return held
    after = { authorTimeMs: page[page.length - 1]!.authorTimeMs, factId: page[page.length - 1]!.factId }
  }
}
