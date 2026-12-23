import { briefCut, signCheckpointClaim, signExportedViewCut, type ExportedViewCut } from './log-signatures.js'
import { defaultTrackRule, type ImportProofBundle } from './release-track.js'
import { assertSettlementOptions, DEFAULT_SETTLEMENT } from './log-anchors.js'
import { assertKnownOptions, bytesToHex, optionKeys } from '@chronolog/canonical'
import type { SignedFact } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, createAuthorityFact, importSigners, signHostRequest, type DelegationViewChanges, type ImportRegister, type SourceGenesis, type AuthorityAssertion, admitAs } from './datalog-authority.js'
import { type GroupLockbox, pseudonymHash } from './log-session-identity.js'
import type { PublishedExportView, LogCheckpoint, DomainLogGenesis, CreateDomainLogOptions, AuthorityFactResult, StoredLogEntry } from './log-session-types.js'
import { anchorBinding, assertGenesisRecords, domainRecordOf } from './domain-records.js'
import { PAGE, SIGNED_IN, STANDARD_AUTHORITY_RULES_REF, STANDARD_ROLES_REF } from '@chronolog/authority'
import { assertCreatorKey, assertForkBaseBeforeGenesis, forkBaseThroughMs, type GroupEpochSpec, computeGenesisLogId } from './log-session-genesis.js'
import { type LogServiceApi, type ExportedViewBody, authorTimeOf } from './log-service-runtime.js'

async function settleAuthorityFact(
  service: LogServiceApi,
  logId: string,
  fact: SignedFact,
  lockboxes?: readonly GroupLockbox[],
): Promise<AuthorityFactResult & { readonly ok: true }> {
  const res = await service.submitAuthorityFact(logId, fact, lockboxes !== undefined ? { lockboxes } : undefined)
  if (!res.ok) throw new Error(`${res.code}: ${res.reason}`)
  return res
}

/**
 * Build a log's genesis and the creator's first authority facts, with no service: its domain
 * records, its rule set, a fresh nonce and the log id hashing it all. `issuerPublicKeyHex` is the default trusted
 * guest-attestation issuer. Members pass the genesis to `LogSession` (`genesis`) and exchange the
 * facts over the peer fabric (`ingestPeerFacts`), or open it on a service (`openLog`).
 */
const CREATE_LOG_OPTIONS = optionKeys<CreateDomainLogOptions>()([
  'finality', 'creator', 'creatorAccountId', 'createdAtMs', 'domains', 'signals', 'badNoticeThreshold', 'trustedIssuers', 'grants', 'maxAttestationSkewMs',
  'ingressRateLimit', 'origin', 'initialGroups', 'initialLockboxes', 'initialAuthority', 'track',
])
const INGRESS_RATE_LIMIT_OPTIONS = optionKeys<NonNullable<CreateDomainLogOptions['ingressRateLimit']>>()(['maxPerWindow', 'windowMs'])
const GENESIS_INFO_OPTIONS = optionKeys<GenesisInfo>()(['issuerPublicKeyHex'])

interface GenesisInfo { readonly issuerPublicKeyHex?: string }

/** Refuse `createLog`/`buildLogGenesis` options with a key they do not know (`OPTION_UNKNOWN:<key>`), at each level. */
function assertCreateLogOptions(options: CreateDomainLogOptions, where: string): void {
  assertKnownOptions(options, CREATE_LOG_OPTIONS, where)
  assertSettlementOptions(options.finality, `${where} finality`)
  assertKnownOptions(options.ingressRateLimit, INGRESS_RATE_LIMIT_OPTIONS, `${where} ingressRateLimit`)
}

export function buildLogGenesis(
  options: CreateDomainLogOptions,
  info: GenesisInfo = {},
): { readonly genesis: DomainLogGenesis; readonly facts: readonly SignedFact[] } {
  assertCreateLogOptions(options, 'buildLogGenesis')
  assertKnownOptions(info, GENESIS_INFO_OPTIONS, 'buildLogGenesis info')
  assertCreatorKey(options.creator.publicKeyHex)
  const createdAtMs = options.createdAtMs ?? Date.now()
  const finality = options.finality ?? DEFAULT_SETTLEMENT
  const domains = (options.domains ?? [{ domain: 'public', isDefaultDomain: true, topics: ['app'] }]).map(d => domainRecordOf(d, finality))
  const body: Omit<DomainLogGenesis, 'logId'> = {
    v: 2,
    nonce: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(16))),
    creatorPublicKeyHex: options.creator.publicKeyHex,
    createdAtMs,
    authorityRules: STANDARD_AUTHORITY_RULES_REF,
    roles: STANDARD_ROLES_REF,
    grants: [...(options.grants ?? [{ subject: SIGNED_IN, role: 'writer', target: PAGE }])],
    authorityFinality: anchorBinding(finality),
    domains,
    signals: options.signals ?? (domains.find(d => d.isDefaultDomain) ?? domains[0])?.domain ?? '',
    badNoticeThreshold: options.badNoticeThreshold ?? 2,
    trustedIssuers: options.trustedIssuers ? [...options.trustedIssuers] : info.issuerPublicKeyHex !== undefined ? [info.issuerPublicKeyHex] : [],
    ...(options.creatorAccountId !== undefined ? { creatorAccountId: options.creatorAccountId } : {}),
    maxAttestationSkewMs: options.maxAttestationSkewMs ?? 300_000,
    ...(options.ingressRateLimit !== undefined ? { ingressRateLimit: options.ingressRateLimit } : {}),
    ...(options.origin !== undefined ? { origin: options.origin } : {}),
  }
  assertGenesisRecords(body, AUTHORITY_DOMAIN)
  assertForkBaseBeforeGenesis(body)
  const genesis: DomainLogGenesis = { ...body, logId: computeGenesisLogId(body) }
  const initial: AuthorityAssertion[] = [
    ...(options.track && options.track !== 'none' ? [{ relation: 'track' as const, id: 'main', rule: defaultTrackRule(options.track) }] : []),
    ...(options.initialAuthority ?? []),
    ...(options.initialGroups ?? []).map(g => ({ relation: 'group_epoch' as const, ...g })),
  ]
  const facts = initial.length > 0
    ? [createAuthorityFact({ logId: genesis.logId, author: options.creator, authorTimeMs: createdAtMs, assertions: initial })]
    : []
  return { genesis, facts }
}

/**
 * Create a log on `service`: build its genesis here (its domain records and finality, a fresh nonce, the log
 * id hashing it all), sign the creator's facts for its first key groups, and open it. The service is
 * only a store: it signs anchors only if the policy names its key (`notaryPolicy(info.anchorKeyHex)`).
 */
export async function createLog(
  service: LogServiceApi,
  options: CreateDomainLogOptions & {
    /** For a fork: roots of the parent log the child keeps (`OpenLogParams.retain`). */
    readonly retain?: readonly string[]
  },
): Promise<DomainLogGenesis> {
  const { retain, ...given } = options
  assertCreateLogOptions(given, 'createLog')
  const info = await service.info()
  // A copy is dated after every fact of its base (`assertForkBaseBeforeGenesis`): a base fact of
  // this same millisecond, or from a parent clock ahead of the service's, is never the copy's fact
  const through = options.origin?.base === undefined ? null : forkBaseThroughMs(options.origin.base)
  const createdAtMs = options.createdAtMs ?? (through === null ? info.nowMs : Math.max(info.nowMs, through + 1))
  const { genesis, facts } = buildLogGenesis({ ...given, createdAtMs },
    info.issuerPublicKeyHex === undefined ? {} : { issuerPublicKeyHex: info.issuerPublicKeyHex })
  return service.openLog({
    genesis,
    facts,
    ...(options.initialLockboxes !== undefined ? { lockboxes: options.initialLockboxes } : {}),
    ...(retain !== undefined && retain.length > 0 ? { retain } : {}),
  })
}

/**
 * Sign and publish a checkpoint of a domain's final state through `throughMs` (its final cut, as
 * `LogSession.finality` reports it). The service keeps it only if `signer` is an owner or admin.
 */
export async function publishCheckpointClaim(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly domain: string
    readonly throughMs: number
    readonly stateRoot: string
    readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    /** Where readers fetch the state (`LogSession.exportCheckpoint`'s bundle, put as content in parts). */
    readonly bundle?: { readonly roots: readonly string[]; readonly refs: readonly unknown[] }
    /** The content the state names (`LogCheckpointBundle.content`). */
    readonly content: readonly string[]
  },
): Promise<LogCheckpoint> {
  const genesis = await service.genesisOf(logId)
  const validDomain = params.domain === AUTHORITY_DOMAIN || genesis.domains.some(d => d.domain === params.domain)
  if (!validDomain) throw new Error(`UNKNOWN_DOMAIN:${params.domain}`)
  const { domain, stateRoot, throughMs, bundle, content } = params
  const claim = signCheckpointClaim(params.signer, { logId, domain, stateRoot, throughMs })
  return service.publishCheckpoint(logId, { domain, stateRoot, throughMs, claim, content, ...(bundle ? { bundle } : {}) })
}

/**
 * `admitter` signs a fact admitting `principalHex` and granting it `role` on the page (by name: a
 * standard or page-defined role); the service sequences it with any lockboxes.
 */
export async function admitPrincipal(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly admitter: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly principalHex: string
    readonly role: string
    readonly accountId?: string
    /** Grants on other targets in the same fact (`admitAs`): `{ role: 'reader', target: 'keys:<g>' }`. */
    readonly also?: readonly { readonly role: string; readonly target: string }[]
    readonly lockboxes?: readonly GroupLockbox[]
    /** The admitter's author time; defaults to the service clock. */
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityTimeMs: number; readonly authorityRoot: string }> {
  const fact = createAuthorityFact({
    logId,
    author: params.admitter,
    authorTimeMs: await authorTimeOf(service, params.authorTimeMs),
    assertions: admitAs(params.principalHex, params.role, params.accountId, params.also),
  })
  const res = await settleAuthorityFact(service, logId, fact, params.lockboxes)
  return { authorityTimeMs: res.entry.authorTime, authorityRoot: res.authorityRoot }
}

async function rotate(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly next: GroupEpochSpec
    readonly newLockboxes: readonly GroupLockbox[]
    readonly removedPrincipalHex?: string
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityTimeMs: number; readonly minWriteEpoch: number; readonly layer1WakeupsEmitted: number }> {
  const { next } = params
  const lockboxes = params.newLockboxes.filter(lb => lb.group === next.group && lb.epoch === next.epoch)
  if (lockboxes.length === 0 || lockboxes.length !== params.newLockboxes.length) {
    throw new Error('ROTATION_LOCKBOXES_MISMATCH: every lockbox must be of the epoch being started')
  }
  const assertions: AuthorityAssertion[] = [
    ...(params.removedPrincipalHex !== undefined
      ? [{ relation: 'revoke_device' as const, principalHex: params.removedPrincipalHex }]
      : []),
    { relation: 'group_epoch', ...next },
  ]
  const fact = createAuthorityFact({
    logId,
    author: params.signer,
    authorTimeMs: await authorTimeOf(service, params.authorTimeMs),
    assertions,
  })
  const res = await settleAuthorityFact(service, logId, fact, lockboxes)
  const epochs = await service.getGroupEpochInfo(logId, next.group)
  return { authorityTimeMs: res.entry.authorTime, minWriteEpoch: epochs.minWriteEpoch, layer1WakeupsEmitted: res.epochWakeups }
}

/** Start a group's next epoch with a signed `group_epoch` fact (needs `admit`), storing its lockboxes with it. */
export async function rotateGroupEpoch(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly rotator: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    /** The epoch to start (`groupEpoch(group, newKey, epoch, pseudonyms)`). */
    readonly next: GroupEpochSpec
    readonly newLockboxes: readonly GroupLockbox[]
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityTimeMs: number; readonly minWriteEpoch: number; readonly layer1WakeupsEmitted: number }> {
  return rotate(service, logId, {
    signer: params.rotator,
    next: params.next,
    newLockboxes: params.newLockboxes,
    ...(params.authorTimeMs !== undefined ? { authorTimeMs: params.authorTimeMs } : {}),
  })
}

/**
 * Remove a device and start the group's next epoch in one signed authority fact, so the removal
 * and the rotation settle together. Writes under earlier epochs stop (`minWriteEpoch`), and
 * subscribers of the group get a Layer-1 `epoch_rotation` wakeup (§9.2).
 */
export async function removeMemberAndRotateGroup(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly remover: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly removedPrincipalHex: string
    readonly next: GroupEpochSpec
    readonly newLockboxes: readonly GroupLockbox[]
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityTimeMs: number; readonly minWriteEpoch: number; readonly layer1WakeupsEmitted: number }> {
  return rotate(service, logId, {
    signer: params.remover,
    next: params.next,
    newLockboxes: params.newLockboxes,
    removedPrincipalHex: params.removedPrincipalHex,
    ...(params.authorTimeMs !== undefined ? { authorTimeMs: params.authorTimeMs } : {}),
  })
}

async function badNoticeFact(
  service: LogServiceApi,
  logId: string,
  signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array },
  authorTimeMs: number | undefined,
  assertion: AuthorityAssertion & { readonly relation: 'bad_notice' | 'bad_notice_confirm' },
): Promise<{ readonly confirmedCount: number; readonly notifyRevoked: boolean }> {
  const fact = createAuthorityFact({
    logId,
    author: signer,
    authorTimeMs: await authorTimeOf(service, authorTimeMs),
    assertions: [assertion],
  })
  const res = await service.submitAuthorityFact(logId, fact)
  if (!res.ok && res.code !== 'DUPLICATE_FACT') throw new Error(`${res.code}: ${res.reason}`)
  return service.badNoticeStatus(logId, assertion.group, assertion.senderHex)
}

/** Report a notice that does not match its fact, as a signed `bad_notice` authority fact. */
export async function reportBadNotice(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly reporter: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly group: string
    readonly senderHex: string
    readonly factHash: string
    readonly viewHash: string
    readonly authorTimeMs?: number
  },
): Promise<{ readonly confirmedCount: number; readonly notifyRevoked: boolean }> {
  return badNoticeFact(service, logId, params.reporter, params.authorTimeMs, {
    relation: 'bad_notice',
    group: params.group,
    senderHex: params.senderHex,
    factHash: params.factHash,
    viewHash: params.viewHash,
  })
}

/** Confirm a reported bad notice after recomputing it, as a signed authority fact. */
export async function confirmBadNotice(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly confirmer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly group: string
    readonly senderHex: string
    readonly factHash: string
    readonly authorTimeMs?: number
  },
): Promise<{ readonly confirmedCount: number; readonly notifyRevoked: boolean }> {
  return badNoticeFact(service, logId, params.confirmer, params.authorTimeMs, {
    relation: 'bad_notice_confirm',
    group: params.group,
    senderHex: params.senderHex,
    factHash: params.factHash,
  })
}

/** List more pseudonyms for a group epoch (members admitted mid-epoch), as a signed fact (needs `admit`). */
export async function addGroupPseudonyms(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly admitter: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly group: string
    readonly epoch: number
    readonly pseudonyms: readonly Uint8Array[]
    readonly lockboxes?: readonly GroupLockbox[]
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityTimeMs: number }> {
  const fact = createAuthorityFact({
    logId,
    author: params.admitter,
    authorTimeMs: await authorTimeOf(service, params.authorTimeMs),
    assertions: [
      {
        relation: 'group_pseudonyms',
        group: params.group,
        epoch: params.epoch,
        pseudonyms: [...new Set(params.pseudonyms.map(pseudonymHash))].sort(),
      },
    ],
  })
  const res = await settleAuthorityFact(service, logId, fact, params.lockboxes)
  return { authorityTimeMs: res.entry.authorTime }
}

/**
 * Import view `viewName` of `sourceLogId` under `alias` (declaring needs `bind` and the source
 * genesis), or move the import to a later cut (needs `read`), as a signed `import` fact.
 */
export async function activateForeignImport(
  service: LogServiceApi,
  targetLogId: string,
  params: {
    readonly activator: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly alias: string
    readonly sourceLogId: string
    readonly viewName: string
    /** The source log's genesis (`genesisOf(sourceLogId)`); required to declare the import. */
    readonly sourceGenesis?: DomainLogGenesis
    readonly cut: ExportedViewCut
    /**
     * The import as the log holds it (`registers.imports`), null for the entry that declares it. The entry
     * brings only the signers' steps past it, and names those the log knows by number (`briefCut`).
     */
    readonly held: ImportRegister | null
    /** A delegation view's changes since the cut the import holds (`readDelegationImport`); a delegated import needs them. */
    readonly grants?: DelegationViewChanges
    /** Selective Prolly inclusion/range proof bundle (`chronolog-release-view/v1`). */
    readonly proofs?: ImportProofBundle
    readonly authorTimeMs?: number
  },
): Promise<StoredLogEntry> {
  const signers = importSigners({ imports: new Map(params.held === null ? [] : [[params.alias, params.held]]) }, params, params.sourceGenesis)
  const fact = createAuthorityFact({
    logId: targetLogId,
    author: params.activator,
    authorTimeMs: await authorTimeOf(service, params.authorTimeMs),
    assertions: [
      {
        relation: 'import',
        alias: params.alias,
        sourceLogId: params.sourceLogId,
        viewName: params.viewName,
        ...(params.sourceGenesis !== undefined ? { sourceGenesis: params.sourceGenesis as unknown as SourceGenesis } : {}),
        cut: signers === undefined ? params.cut : briefCut(params.cut, signers),
        ...(params.grants !== undefined ? { grants: params.grants } : {}),
        ...(params.proofs !== undefined ? { proofs: params.proofs } : {}),
      },
    ],
  })
  const res = await settleAuthorityFact(service, targetLogId, fact)
  return res.entry
}

/**
 * Publish an exported view as the log's creator: the service computes the root the body describes
 * (`draftExportedView`), the creator signs the cut over it, and the service stores the signed cut.
 * Importers trust only cuts the source's creator signed.
 */
export async function publishExportedView(
  service: LogServiceApi,
  logId: string,
  creator: { readonly publicKey: Uint8Array; readonly publicKeyHex: string; readonly signingSeed: Uint8Array },
  body: ExportedViewBody,
  options: { readonly nowMs?: () => number } = {},
): Promise<PublishedExportView> {
  const now = async () => options.nowMs?.() ?? (await service.info()).nowMs
  const draft = await service.draftExportedView(logId, signHostRequest({ logId, action: 'publish_export', body, signer: creator, issuedAtMs: await now() }))
  const cutTimeMs = await now()
  const cut = signExportedViewCut(creator, { logId, domain: body.domain, viewName: body.viewName, cutTimeMs, viewRoot: draft.viewRoot })
  return service.publishExportedView(logId, signHostRequest({ logId, action: 'publish_export', body: { ...body, cut }, signer: creator, issuedAtMs: await now() }))
}
