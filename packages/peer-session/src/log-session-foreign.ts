import { bytesToHex, equalBytes } from '@chronolog/canonical'
import { extractClaimAssertions } from '@chronolog/derivations'
import {
  computeFactId,
  computeStatementHash,
  verifySignedFact,
  type ForeignImportCutRef,
  type DomainSettlementStatement,
  type SignedFact,
} from '@chronolog/kernel'
import { verifyProllyProof } from '@chronolog/prolly'
import {
  verifyImportCut,
  sequencerChainOf,
  delegationViewEntries,
  type DelegationGrant,
  type DelegationViewChanges,
  type SequencerChain,
  type SequencerTakeover,
  type SourceGenesis,
  type HostRequestAction,
  type SignedHostRequest,
} from './datalog-authority.js'
import { readDelegationImport } from './delegation-import.js'
import { familyRootOf, targetMatchesLog, computeGenesisLogId } from './log-session-genesis.js'
import type {
  DomainSpec,
  DomainLogGenesis,
  StoredLogEntry,
  PublishedExportView,
  ForeignExportSubscription,
  ForeignImportActivationResult,
} from './log-session-types.js'
import { DEFAULT_DELEGATION_VIEW, isGrantList } from './log-session-wire-limits.js'
import type { LogCheckpointBase } from './log-session-checkpoint-format.js'
import type { LogServiceApi } from './log-service-runtime.js'
import { activateForeignImport } from './log-session-authority-commands.js'
import type { LogSession } from './log-session.js'

export interface LogSessionForeignAccess {
  request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B>
  readonly foreignSubscriptions: Map<string, ForeignExportSubscription>
  readonly host: LogSession['host']
  readonly now: () => number
  readonly verifiedForeignLookups: Map<string, boolean>
  readonly latestForeignCut: Map<string, ForeignImportCutRef>
  readonly authority: LogSession['authority']
  readonly logId: LogSession['logId']
  readonly identity: LogSession['identity']
  readonly domainSpecs: Map<string, DomainSpec>
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  readonly submitAuthority: LogSession['submitAuthority']
  readonly checkpointBases: Map<string, LogCheckpointBase>
  readonly familyFacts: LogSession['familyFacts']
  settlingStatements(domain: string, entries: readonly StoredLogEntry[], statements: readonly DomainSettlementStatement[], takeovers: readonly SequencerTakeover[]): Promise<Map<number, DomainSettlementStatement>>
  readonly genesis: DomainLogGenesis | null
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
  const latestPos = wakeups.length > 0 ? Math.max(...wakeups.map(n => n.position)) : undefined

  const bundle = await sub.sourceHost.proveExportedViewLookup(
    sub.sourceLogId,
    sub.viewName,
    lookupKey,
    latestPos,
  )

  const parsedClaims = extractClaimAssertions(bundle.claim)
  if (parsedClaims.length === 0) {
    throw new Error('FOREIGN_IMPORT_CLAIM_SIGNATURE_INVALID')
  }
  if (sub.trustedClaimers && !sub.trustedClaimers.has(parsedClaims[0]!.signerHex)) {
    throw new Error('FOREIGN_IMPORT_UNTRUSTED_CLAIMER')
  }
  // The cut must be one the source's sequencer of its epoch signed (following any takeovers from
  // the genesis sequencer); the proof is then checked against its root
  let chain: SequencerChain
  try {
    chain = sequencerChainOf(sub.sourceGenesis, bundle.takeovers ?? [], { nowMs: session.now() })
  } catch (err) {
    throw new Error(`FOREIGN_IMPORT_CUT_INVALID:${String(err)}`, { cause: err })
  }
  const cut = verifyImportCut({
    sourceLogId: sub.sourceLogId,
    viewName: sub.viewName,
    chain,
    statement: bundle.statement,
  })
  if (!cut.ok) throw new Error(`FOREIGN_IMPORT_CUT_INVALID:${cut.reason}`)
  if (cut.root !== bundle.viewRoot || cut.height !== bundle.height || cut.statementHash !== bundle.statementHash) {
    throw new Error('FOREIGN_IMPORT_CUT_MISMATCH')
  }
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
  session.verifiedForeignLookups.set(`${localAlias}@${bundle.height}:${keyHex}`, keyIncluded)
  session.latestForeignCut.set(localAlias, {
    height: bundle.height,
    statementHash: bundle.statementHash,
    root: bundle.viewRoot,
  })

  // An import a delegation gives roles through moves only with what changed in its grants
  const held = session.authority?.latest().registers.imports.get(localAlias)
  const facts = held?.grants !== undefined
    ? (await readDelegationImport(sub.sourceHost, { sourceLogId: sub.sourceLogId, viewName: sub.viewName, atHeight: bundle.height, held })).facts
    : [undefined]
  let targetStmt: DomainSettlementStatement | undefined
  for (const grants of facts) {
    targetStmt = await activateForeignImport(session.host, session.logId, {
      activator: session.identity,
      alias: localAlias,
      sourceLogId: sub.sourceLogId,
      viewName: sub.viewName,
      sourceGenesis: sub.sourceGenesis,
      statement: bundle.statement,
      takeovers: bundle.takeovers ?? [],
      ...(grants !== undefined ? { grants } : {}),
    })
  }
  const acked = wakeups.flatMap(n => (n.id !== undefined && n.position <= bundle.height ? [n.id] : []))
  if (acked.length > 0) await sub.sourceHost.ackNotices(session.request('deliver_notices', sub.sourceLogId, { ids: acked }))

  return {
    localAlias,
    sourceHeight: bundle.height,
    sourceViewRoot: bundle.viewRoot,
    keyIncluded,
    targetAuthorityHeight: targetStmt!.height,
    targetStatementHash: computeStatementHash(targetStmt!),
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
  return session.withHostClock(() => session.host!.publishExportedView(session.logId, session.request('publish_export', session.logId, body)))
}

/**
 * Import view `viewName` of `sourceLogId` (served by `sourceHost`) under `alias`, or move a declared
 * import to the source's latest cut (or `atHeight`). A new alias is declared (needs `bind`, the
 * source genesis checked against its id); a declared one is relayed (needs `read`). A delegation
 * view brings what changed in its grants since the cut held (`readDelegationImport`, in as many
 * facts as that takes), so a delegation (`delegate`) can give roles from it.
 */
export async function importExportedView(session: LogSessionForeignAccess, params: {
  readonly sourceHost: LogServiceApi
  readonly alias: string
  readonly sourceLogId?: string
  readonly viewName?: string
  readonly atHeight?: number
}): Promise<{ readonly height: number; readonly statementHash: string; readonly grants: number | null }> {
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
      ...(params.atHeight !== undefined ? { atHeight: params.atHeight } : {}),
      ...(relay ? { held: declared } : {}),
    })
  } catch (err) {
    // Not a delegation view: imported as an ordinary one, unless a delegation gives roles through it
    if (registers?.delegations.has(params.alias) === true || !/DELEGATION_VIEW_INVALID|AUTHORITY_MALFORMED/u.test(String(err))) throw err
  }
  const cut = delegation?.cut ?? (await params.sourceHost.readExportedView(sourceLogId, viewName, { ...(params.atHeight !== undefined ? { atHeight: params.atHeight } : {}), limit: 1 }))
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
      statement: cut.statement,
      ...(cut.takeovers.length > 0 ? { takeovers: cut.takeovers } : {}),
      ...(grants !== undefined ? { grants } : {}),
    }])
    if (!res.ok) throw Object.assign(new Error(`${res.code}: ${res.reason}`), { code: res.code })
  }
  const grants = delegation === null ? null : session.authority?.latest().registers.imports.get(params.alias)?.grants?.size ?? null
  return { height: cut.height, statementHash: cut.statementHash, grants }
}

/** Query whether `lookupKey` was verified included at a specific committed foreign cut! */
export function isForeignKeyIncludedAtCut(session: LogSessionForeignAccess,
  localAlias: string,
  foreignImports: Readonly<Record<string, ForeignImportCutRef>> | undefined,
  lookupKey: Uint8Array,
): boolean {
  const cut = foreignImports?.[localAlias]
  if (!cut) return false
  return session.verifiedForeignLookups.get(`${localAlias}@${cut.height}:${bytesToHex(lookupKey)}`) === true
}

/**
 * `familyFacts`, reaching before the domain's checkpoint when the session started from one: the
 * settled facts the checkpoint stands in for are fetched from the service (a page at a time),
 * each in a statement the sequencer signed that commits to it, each fact's signature checked. They
 * are returned, not folded or kept. After the checkpoint, the local history answers.
 */
export async function fetchFamilyFacts(session: LogSessionForeignAccess,
  domain: string,
  { after, limit = 100 }: { readonly after?: { readonly height: number; readonly position: number }; readonly limit?: number } = {},
): Promise<readonly { readonly height: number; readonly position: number; readonly factId: string; readonly fact: SignedFact }[]> {
  const base = session.checkpointBases.get(domain)
  const from = after?.position ?? 0
  if (base === undefined || from >= base.position || !session.host) return session.familyFacts(domain, { ...(after !== undefined ? { after } : {}), limit })
  const spec = session.domainSpecs.get(domain)
  if (spec?.label !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
  const out: { height: number; position: number; factId: string; fact: SignedFact }[] = []
  let cursor = from
  while (out.length < limit && cursor < base.position) {
    const pulled = await session.withHostClock(() => session.host!.pullAfter(session.logId, domain, cursor))
    const settling = await session.settlingStatements(domain, pulled.entries, pulled.statements, pulled.takeovers)
    let reached = cursor
    for (const e of [...pulled.entries].sort((a, b) => a.position - b.position)) {
      if (e.position <= reached) continue
      // In order, each in a statement that verified; anything else ends the page (never skipped)
      if (e.position !== reached + 1 || !settling.has(e.statementHeight)) break
      reached = e.position
      if (e.position > base.position) break
      const fact = e.publicFact
      if (fact === undefined || !targetMatchesLog(fact.target, session.genesis ?? { logId: session.logId }) || !verifySignedFact(fact)) continue
      if (fact.target.kind !== 'family') continue
      out.push({ height: e.statementHeight, position: e.position, factId: e.factId, fact })
      if (out.length >= limit) break
    }
    if (reached === cursor) throw new Error(`FAMILY_HISTORY_UNAVAILABLE:${domain}@${cursor}`)
    cursor = reached
  }
  if (out.length < limit) {
    const last = out[out.length - 1]
    const rest = session.familyFacts(domain, { after: last !== undefined ? { height: last.height, position: last.position } : { height: base.height, position: base.position }, limit: limit - out.length })
    out.push(...rest)
  }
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
): Promise<readonly ({ readonly factId: string; readonly ok: true; readonly known: boolean } | { readonly factId: string; readonly ok: false; readonly code: string; readonly reason: string })[]> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const spec = session.domainSpecs.get(domain)
  if (spec === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  if (spec.label !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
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
  if (submit.length > 0) {
    const settled = await session.host.submitEntries(session.logId, { domain, items: submit.map(s => ({ publicFact: s.fact })) })
    settled.forEach((res, i) => {
      if (res.ok) return
      const at = submit[i]!.index
      results[at] = { factId: results[at]!.factId, ok: false, code: res.code, reason: 'reason' in res ? res.reason : res.code }
    })
    await session.syncWithHost()
  }
  return results
}
