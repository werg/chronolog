import { domainLabel } from './domain-records.js'
import { compareAuthored, signExportedViewCut, verifyExportedViewCut, validLogEntry } from './log-entries.js'
import type { StoredLogEntry } from './log-session-types.js'
import type { ForeignImportCut } from './log-session-types.js'
import { bytesToHex, equalBytes } from '@chronolog/canonical'
import { computeFactId, verifySignedFact, type SignedFact } from '@chronolog/kernel'
import { verifyProllyProof } from '@chronolog/prolly'
import { AUTHORITY_DOMAIN, delegationViewEntries, type DelegationGrant, type DelegationViewChanges, type SourceGenesis, type AuthorityRole, type HostRequestAction, type SignedHostRequest } from './datalog-authority.js'
import { readDelegationImport } from './delegation-import.js'
import { familyRootOf, computeGenesisLogId } from './log-session-genesis.js'
import type { DomainRecord, DomainLogGenesis, PublishedExportView, ForeignExportSubscription, ForeignImportActivationResult } from './log-session-types.js'
import { DEFAULT_DELEGATION_VIEW, isGrantList } from './log-session-wire-limits.js'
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
      if (e.authorTime > base.throughMs || e.publicFact?.target.kind !== 'family') continue
      if (after && compareAuthored({ t: e.authorTime, id: e.factId }, { t: after.authorTimeMs, id: after.factId }) <= 0) continue
      behind.push({ authorTimeMs: e.authorTime, factId: e.factId, fact: e.publicFact })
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

/**
 * Admit command facts of another log of this log's fork family, with their original signatures
 * (a union merge, REDESIGN §8.5): following a parent, or merging from a copy. The facts keep their
 * authors and author times; this log's rules alone decide each one, as for a write of its own, so
 * an author this log does not let write is refused. Only `family`-targeted public command facts
 * of this family qualify. A fact this log already holds is admitted once (`known`).
 */
export async function importFamilyFacts(session: LogSessionForeignAccess,
  domain: string,
  facts: readonly SignedFact[],
  options?: { readonly admitAuthors?: AuthorityRole },
): Promise<readonly ({ readonly factId: string; readonly ok: true; readonly known: boolean } | { readonly factId: string; readonly ok: false; readonly code: string; readonly reason: string })[]> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const spec = session.domainSpecs.get(domain)
  if (spec === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  if (domainLabel(spec) !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
  const root = familyRootOf(await session.logGenesis())
  const known = session.knownFacts.get(domain)
  const results: ({ factId: string; ok: true; known: boolean } | { factId: string; ok: false; code: string; reason: string })[] = []
  const submit: { index: number; fact: SignedFact }[] = []
  for (const fact of facts) {
    const factId = computeFactId(fact)
    const refuse = (code: string, reason: string) => results.push({ factId, ok: false, code, reason })
    if (fact.target.kind !== 'family' || fact.target.rootLogId !== root) refuse('FAMILY_IMPORT_TARGET', 'the fact does not target this log\'s fork family')
    else if (fact.label !== 'public') refuse('FAMILY_IMPORT_LABEL', 'only public facts are imported')
    else if (fact.parts.some(part => part.kind !== 'command')) refuse('FAMILY_IMPORT_PARTS', 'only command facts are imported')
    else if (!verifySignedFact(fact)) refuse('INVALID_SIGNATURE', 'the fact\'s signature does not verify')
    else if (known?.has(factId)) results.push({ factId, ok: true, known: true })
    else { submit.push({ index: results.length, fact }); results.push({ factId, ok: true, known: false }) }
  }
  const send = async (batch: readonly { index: number; fact: SignedFact }[]) => {
    const settled = await session.host!.submitEntries(session.logId, { domain, items: batch.map(s => ({ publicFact: s.fact })) })
    settled.forEach((res, i) => {
      const at = batch[i]!.index
      results[at] = res.ok ? { factId: results[at]!.factId, ok: true, known: false } : { factId: results[at]!.factId, ok: false, code: res.code, reason: 'reason' in res ? res.reason : res.code }
    })
  }
  if (submit.length > 0) {
    await send(submit)
    const role = options?.admitAuthors
    const refused = role === undefined ? [] : submit.filter(s => { const r = results[s.index]!; return !r.ok && r.code === 'UNAUTHORIZED' })
    if (role !== undefined && refused.length > 0) {
      // Each refused author is admitted from just before its earliest refused fact: in authored
      // order, an admission authored now would not hold where its facts are folded
      const earliest = new Map<string, number>()
      for (const { fact } of refused) {
        const author = bytesToHex(fact.author)
        earliest.set(author, Math.min(earliest.get(author) ?? Number.POSITIVE_INFINITY, fact.authorTime ?? 0))
      }
      const admitted = new Set<string>()
      for (const [principalHex, t] of earliest) {
        const res = await session.submitAuthority([{ relation: 'admit', principalHex, role }], { authorTimeMs: Math.max(0, t - 1) })
        if (res.ok) admitted.add(principalHex)
        else for (const { index, fact } of refused) {
          if (bytesToHex(fact.author) === principalHex) results[index] = { factId: results[index]!.factId, ok: false, code: res.code, reason: res.reason }
        }
      }
      const again = refused.filter(s => admitted.has(bytesToHex(s.fact.author)))
      if (again.length > 0) await send(again)
    }
    await session.syncWithHost()
  }
  return results
}
