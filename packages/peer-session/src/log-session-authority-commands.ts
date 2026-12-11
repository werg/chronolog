import { bytesToHex } from '@chronolog/canonical'
import type { LadderCheckpoint } from '@chronolog/derivations'
import type { DomainSettlementStatement, SignedFact } from '@chronolog/kernel'
import {
  createAuthorityFact,
  signHostRequest,
  type DelegationViewChanges,
  type SequencerTakeover,
  type SourceGenesis,
  type AuthorityAssertion,
  type AuthorityRole,
} from './datalog-authority.js'
import { type GroupLockbox, pseudonymHash } from './log-session-identity.js'
import type { DomainLogGenesis, CreateDomainLogOptions, AuthorityFactResult } from './log-session-types.js'
import { type GroupEpochSpec, computeGenesisLogId } from './log-session-genesis.js'
import { signCheckpointClaim } from './log-session-checkpoint-format.js'
import { type LogServiceApi, authorTimeOf } from './log-service-runtime.js'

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
 * Create a log on `service`: build its genesis here (the service's sequencer key, a fresh nonce,
 * the log id hashing it all), sign the creator's facts for its first key groups, and open it.
 */
export async function createLog(
  service: LogServiceApi,
  options: CreateDomainLogOptions & {
    /** For a fork: roots of the parent log the child keeps (`OpenLogParams.retain`). */
    readonly retain?: readonly string[]
  },
): Promise<DomainLogGenesis> {
  const info = await service.info()
  const createdAtMs = options.createdAtMs ?? info.nowMs
  const body: Omit<DomainLogGenesis, 'logId'> = {
    v: 1,
    nonce: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(16))),
    sequencerPublicKeyHex: info.sequencerPublicKeyHex,
    creatorPublicKeyHex: options.creator.publicKeyHex,
    createdAtMs,
    admissionPreset: options.admissionPreset ?? 'attestedAdmission',
    trustAxes: {
      admission: options.trustAxes?.admission ?? 'default',
      dataPath: options.trustAxes?.dataPath ?? 'default',
      metadata: options.trustAxes?.metadata ?? 'default',
    },
    domains: options.domains ?? [
      { domain: 'public', label: 'public', isDefaultDomain: true, topics: ['app'], order: 'authored' },
    ],
    badNoticeThreshold: options.badNoticeThreshold ?? 2,
    trustedIssuers: options.trustedIssuers ? [...options.trustedIssuers] : [info.sequencerPublicKeyHex],
    ...(options.creator.accountId !== undefined ? { creatorAccountId: options.creator.accountId } : {}),
    defaultSelfAdmitRole: options.defaultSelfAdmitRole ?? 'writer',
    // Only an open-admission log starts open to anyone; an attested log opens roles explicitly (`open_roles`)
    openRoles: options.openRoles ? [...options.openRoles] : (options.admissionPreset ?? 'attestedAdmission') === 'openAdmission' ? ['writer', 'reader'] : [],
    maxAttestationSkewMs: options.maxAttestationSkewMs ?? 300_000,
    ...(options.ingressRateLimit !== undefined ? { ingressRateLimit: options.ingressRateLimit } : {}),
    ...(options.origin !== undefined ? { origin: options.origin } : {}),
    ...(options.takeover !== undefined ? { takeover: options.takeover } : {}),
  }
  const genesis: DomainLogGenesis = { ...body, logId: computeGenesisLogId(body) }
  const initial: AuthorityAssertion[] = [
    ...(options.initialAuthority ?? []),
    ...(options.initialGroups ?? []).map(g => ({ relation: 'group_epoch' as const, ...g })),
  ]
  const facts = initial.length > 0
    ? [createAuthorityFact({ logId: genesis.logId, author: options.creator, authorTimeMs: createdAtMs, assertions: initial })]
    : []
  return service.openLog({
    genesis,
    facts,
    ...(options.initialLockboxes !== undefined ? { lockboxes: options.initialLockboxes } : {}),
    ...(options.retain !== undefined && options.retain.length > 0 ? { retain: options.retain } : {}),
  })
}

/**
 * Claim that `stateRoot` is a domain's state at statement `height`, signed by `signer` (a writer of
 * the log), and publish it as a checkpoint readers may choose to trust.
 */
export async function publishCheckpointClaim(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly domain: string
    readonly height: number
    readonly stateRoot: string
    readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    /** Where readers fetch the state (`LogSession.exportCheckpoint`'s bundle, put as content in parts). */
    readonly bundle?: { readonly roots: readonly string[]; readonly refs: readonly unknown[] }
  },
): Promise<LadderCheckpoint> {
  const genesis = await service.genesisOf(logId)
  const spec = genesis.domains.find(d => d.domain === params.domain)
  if (spec === undefined) throw new Error(`UNKNOWN_DOMAIN:${params.domain}`)
  const reader =
    spec.label === 'public'
      ? undefined
      : signHostRequest({
          action: 'pull',
          logId,
          body: { domain: params.domain },
          issuedAtMs: (await service.info()).nowMs,
          signer: params.signer,
        })
  const statement = await service.getStatement(logId, params.domain, params.height, reader !== undefined ? { reader } : undefined)
  if (statement === null) throw new Error(`UNKNOWN_HEIGHT:${params.height}`)
  const claim = signCheckpointClaim({ logId, domain: params.domain, statement, stateRoot: params.stateRoot, signer: params.signer })
  return service.publishCheckpoint(logId, { domain: params.domain, height: params.height, stateRoot: params.stateRoot, claim, ...(params.bundle !== undefined ? { bundle: params.bundle } : {}) })
}

/** `admitter` signs an `admit` fact for `principalHex`; the service sequences it with any lockboxes. */
export async function admitPrincipal(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly admitter: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly principalHex: string
    readonly role: AuthorityRole
    readonly accountId?: string
    readonly lockboxes?: readonly GroupLockbox[]
    /** The admitter's author time; defaults to the service clock. */
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityHeight: number; readonly authorityRoot: string }> {
  const fact = createAuthorityFact({
    logId,
    author: params.admitter,
    authorTimeMs: await authorTimeOf(service, params.authorTimeMs),
    assertions: [
      {
        relation: 'admit',
        principalHex: params.principalHex,
        role: params.role,
        ...(params.accountId !== undefined ? { accountId: params.accountId } : {}),
      },
    ],
  })
  const res = await settleAuthorityFact(service, logId, fact, params.lockboxes)
  return { authorityHeight: res.authorityHeight, authorityRoot: res.authorityRoot }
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
): Promise<{ readonly authorityHeight: number; readonly minWriteEpoch: number; readonly layer1WakeupsEmitted: number }> {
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
  return { authorityHeight: res.authorityHeight, minWriteEpoch: epochs.minWriteEpoch, layer1WakeupsEmitted: res.epochWakeups }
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
): Promise<{ readonly authorityHeight: number; readonly minWriteEpoch: number; readonly layer1WakeupsEmitted: number }> {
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
): Promise<{ readonly authorityHeight: number; readonly minWriteEpoch: number; readonly layer1WakeupsEmitted: number }> {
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
): Promise<{ readonly authorityHeight: number }> {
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
  return { authorityHeight: res.authorityHeight }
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
    /** The source statement settling the cut (`PublishedExportView.statement`). */
    readonly statement: DomainSettlementStatement
    /** The source log's takeovers since the sequencer the import follows (`takeoversOf(sourceLogId)`). */
    readonly takeovers?: readonly SequencerTakeover[]
    /** A delegation view's changes since the cut the import holds (`readDelegationImport`); a delegated import needs them. */
    readonly grants?: DelegationViewChanges
    readonly authorTimeMs?: number
  },
): Promise<DomainSettlementStatement> {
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
        statement: params.statement,
        ...(params.takeovers !== undefined && params.takeovers.length > 0 ? { takeovers: params.takeovers } : {}),
        ...(params.grants !== undefined ? { grants: params.grants } : {}),
      },
    ],
  })
  return (await settleAuthorityFact(service, targetLogId, fact)).authorityStatement
}
