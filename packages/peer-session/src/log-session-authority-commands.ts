import { assertSettlementOptions, DEFAULT_SETTLEMENT } from './log-anchors.js'
import { assertKnownOptions, bytesToHex, optionKeys, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { createAuthorityEntry, type AuthoredEntry } from './authority-fold.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { lettingIn, type Gift } from './authority-lets-in.js'
import { deviceSubjectOf, SIGN_INS } from './authority-values.js'
import { type GroupLockbox, pseudonymHash } from './log-session-identity.js'
import type { DomainLogGenesis, CreateDomainLogOptions, EntryReceipt } from './log-session-types.js'
import { genesisSigners } from './authority-signers.js'
import { assertGenesisRecords, settingsOf } from './domain-records.js'
import { accountSubject, ACCOUNTS, roleMay, STANDARD_WORDS_REF, type Power } from '@chronolog/authority'
import { RIGHTS_REF } from '@chronolog/authority/rights'
import { assertCreatorKey, assertForkBaseBeforeGenesis, forkBaseThroughMs, type GroupEpochSpec } from './log-session-genesis.js'
import type { LogServiceApi } from './log-service-runtime.js'
import { genesisBytes, readGenesis } from './genesis-parts.js'
import { DEFAULT_SQLITE_BUILTIN, QUICKJS_INTERPRETER_REF, SQLITE_BUILTIN_REF } from './program-registry.js'

async function authorTimeOf(service: LogServiceApi, authorTimeMs: number | undefined): Promise<number> {
  return authorTimeMs ?? (await service.info()).nowMs
}

async function settleAuthority(
  service: LogServiceApi,
  logId: string,
  { entry, keys }: AuthoredEntry,
  lockboxes?: readonly GroupLockbox[],
): Promise<{ readonly entry: EntryReceipt }> {
  const [res] = await service.submitEntries(logId, { domain: AUTHORITY_DOMAIN, items: [{ entry, keys, ...(lockboxes !== undefined ? { lockboxes } : {}) }] })
  if (res === undefined) throw new Error('ENTRY_INVALID: the service gave no answer for it')
  if (!res.ok) throw new Error(`${res.code}: ${'reason' in res ? res.reason : ''}`)
  return res
}

/**
 * Build a log's genesis and the creator's first entries of the authority, with no service: what its topics
 * set, the powers it starts with, a fresh seed and the log id over all of it. `issuerPublicKeyHex` is the service that says whose a key is
 * where `trustedIssuers` names none. Members pass the genesis to `LogSession` (`genesis`) and exchange the
 * entries over the peer fabric (`ingestPeerEntries`), or open it on a service (`openLog`).
 */
const CREATE_LOG_OPTIONS = optionKeys<CreateDomainLogOptions>()([
  'finality', 'creator', 'creatorAccountId', 'createdAtMs', 'settings', 'builtins', 'trustedIssuers', 'groups', 'powers', 'maxAttestationSkewMs',
  'ingressRateLimit', 'origin', 'initialGroups', 'initialLockboxes', 'initialAuthority', 'signers',
])
const INGRESS_RATE_LIMIT_OPTIONS = optionKeys<NonNullable<CreateDomainLogOptions['ingressRateLimit']>>()(['maxPerWindow', 'windowMs'])
const GENESIS_INFO_OPTIONS = optionKeys<GenesisInfo>()(['issuerPublicKeyHex', 'voterId'])

interface GenesisInfo { readonly issuerPublicKeyHex?: string; readonly voterId?: string }

/** Refuse `createLog`/`buildLogGenesis` options with a key they do not know (`OPTION_UNKNOWN:<key>`), at each level. */
function assertCreateLogOptions(options: CreateDomainLogOptions, where: string): void {
  assertKnownOptions(options, CREATE_LOG_OPTIONS, where)
  assertSettlementOptions(options.finality, `${where} finality`)
  assertKnownOptions(options.ingressRateLimit, INGRESS_RATE_LIMIT_OPTIONS, `${where} ingressRateLimit`)
}

export function buildLogGenesis(
  options: CreateDomainLogOptions,
  info: GenesisInfo = {},
): { readonly genesis: DomainLogGenesis; readonly entries: readonly AuthoredEntry[] } {
  assertCreateLogOptions(options, 'buildLogGenesis')
  assertKnownOptions(info, GENESIS_INFO_OPTIONS, 'buildLogGenesis info')
  assertCreatorKey(options.creator.publicKeyHex)
  const createdAtMs = options.createdAtMs ?? Date.now()
  const issuers = options.trustedIssuers ?? (info.issuerPublicKeyHex === undefined ? [] : [info.issuerPublicKeyHex])
  const powers: readonly Power[] = [
    { who: options.creatorAccountId === undefined ? deviceSubjectOf(options.creator.id) : accountSubject(options.creatorAccountId), may: ['*'], at: '/' },
    ...[...new Set(issuers.map(deviceSubjectOf))].map(who => ({ who, may: ['vouch'], at: '/' })),
    // A private page is for those who are let in, and a sign-in says only who somebody is
    ...(options.powers ?? ((options.settings?.['/']?.readers ?? 'public') === 'public' ? [{ who: ACCOUNTS, may: [roleMay('writer')], at: '/' }] : [])),
  ]
  const body: Omit<DomainLogGenesis, 'logId'> = {
    seed: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))),
    creator: options.creator.id,
    createdAtMs,
    rights: RIGHTS_REF,
    words: STANDARD_WORDS_REF,
    interpreter: QUICKJS_INTERPRETER_REF,
    builtins: options.builtins ? { ...options.builtins } : { [DEFAULT_SQLITE_BUILTIN]: SQLITE_BUILTIN_REF },
    groups: [...(options.groups?.some(({ group }) => group === ACCOUNTS) === true ? [] : SIGN_INS), ...options.groups ?? []],
    powers,
    signers: genesisSigners(options.creator.publicKeyHex, info.voterId, options.signers),
    settings: settingsOf(options.settings ?? {}, options.finality ?? DEFAULT_SETTLEMENT),
    ...(options.creatorAccountId !== undefined ? { creatorAccountId: options.creatorAccountId } : {}),
    maxAttestationSkewMs: options.maxAttestationSkewMs ?? 300_000,
    ...(options.ingressRateLimit !== undefined ? { ingressRateLimit: options.ingressRateLimit } : {}),
    ...(options.origin !== undefined ? { origin: options.origin } : {}),
  }
  assertGenesisRecords(body)
  assertForkBaseBeforeGenesis(body)
  // As every device reads it, its fields in the same order: what is derived from it is the same bytes on all of them
  const genesis = readGenesis(genesisBytes(body))
  const initial: AuthorityAssertion[] = [
    ...(options.initialAuthority ?? []),
    ...(options.initialGroups ?? []).map(g => ({ relation: 'group_epoch' as const, ...g })),
  ]
  const entries = initial.length > 0
    ? [createAuthorityEntry({ logId: genesis.logId, author: options.creator, authorTimeMs: createdAtMs, assertions: initial })]
    : []
  return { genesis, entries }
}

/**
 * Create a log on `service`: build its genesis here (its settings by topic, a fresh seed, the log
 * id over all of it), sign the creator's entry for its first key groups, and open it. The service is
 * only a store: it votes only if the policy names its key (`notaryPolicy(info.voterId)`).
 */
export async function createLog(
  service: LogServiceApi,
  options: CreateDomainLogOptions,
): Promise<DomainLogGenesis> {
  assertCreateLogOptions(options, 'createLog')
  const info = await service.info()
  // A copy is dated after every entry of its base (`assertForkBaseBeforeGenesis`): one of
  // this same millisecond, or from a parent clock ahead of the service's, is never the copy's own
  const through = options.origin?.base === undefined ? null : forkBaseThroughMs(options.origin.base)
  const createdAtMs = options.createdAtMs ?? (through === null ? info.nowMs : Math.max(info.nowMs, through + 1))
  const { genesis, entries } = buildLogGenesis({ ...options, createdAtMs },
    { ...(info.issuerPublicKeyHex !== undefined ? { issuerPublicKeyHex: info.issuerPublicKeyHex } : {}), ...(info.voterId !== undefined ? { voterId: info.voterId } : {}) })
  if (entries.length === 0 && options.initialLockboxes?.length) throw new Error('LOCKBOX_EPOCH_UNKNOWN: lockboxes need the entries that start their epochs')
  // The lockboxes go with the last entry: by then every epoch is started
  return service.openLog({
    genesis,
    entries: entries.map(({ entry, keys }, i) => ({ domain: AUTHORITY_DOMAIN, entry, keys,
      ...(options.initialLockboxes !== undefined && i === entries.length - 1 ? { lockboxes: options.initialLockboxes } : {}) })),
  })
}

/**
 * `admitter` signs an entry that lets `principalHex` in and gives it `role` at `/` (a standard role or one of the page's),
 * or its account, if it is a device of one; the service sequences it with any lockboxes.
 */
export async function admitPrincipal(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly admitter: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly principalHex: string
    readonly role: string
    readonly accountId?: string
    /** What it is given elsewhere in the same entry: `{ may: ['read'], at: 'keys <g>' }`. */
    readonly also?: readonly Gift[]
    readonly lockboxes?: readonly GroupLockbox[]
    /** The admitter's author time; defaults to the service clock. */
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityTimeMs: number }> {
  const authored = createAuthorityEntry({
    logId,
    author: params.admitter,
    authorTimeMs: await authorTimeOf(service, params.authorTimeMs),
    assertions: lettingIn(params.principalHex, [{ may: [roleMay(params.role)], at: '/' }, ...(params.also ?? [])], params.accountId === undefined ? undefined : { account: params.accountId }),
  })
  const res = await settleAuthority(service, logId, authored, params.lockboxes)
  return { authorityTimeMs: res.entry.at }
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
): Promise<{ readonly authorityTimeMs: number }> {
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
  const authored = createAuthorityEntry({
    logId,
    author: params.signer,
    authorTimeMs: await authorTimeOf(service, params.authorTimeMs),
    assertions,
  })
  const res = await settleAuthority(service, logId, authored, lockboxes)
  return { authorityTimeMs: res.entry.at }
}

/** Start a group's next epoch with a signed `group_epoch` (needs `admit`), storing its lockboxes with it. */
export async function rotateGroupEpoch(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly rotator: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    /** The epoch to start (`groupEpoch(group, newKey, pseudonyms, before)`). */
    readonly next: GroupEpochSpec
    readonly newLockboxes: readonly GroupLockbox[]
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityTimeMs: number }> {
  return rotate(service, logId, {
    signer: params.rotator,
    next: params.next,
    newLockboxes: params.newLockboxes,
    ...(params.authorTimeMs !== undefined ? { authorTimeMs: params.authorTimeMs } : {}),
  })
}

/**
 * Remove a device and start the group's next epoch in one signed authority fact, so the removal
 * and the rotation settle together. Writes under earlier epochs stop.
 */
export async function removeDeviceAndRotateGroup(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly remover: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly removedPrincipalHex: string
    readonly next: GroupEpochSpec
    readonly newLockboxes: readonly GroupLockbox[]
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityTimeMs: number }> {
  return rotate(service, logId, {
    signer: params.remover,
    next: params.next,
    newLockboxes: params.newLockboxes,
    removedPrincipalHex: params.removedPrincipalHex,
    ...(params.authorTimeMs !== undefined ? { authorTimeMs: params.authorTimeMs } : {}),
  })
}

/** List more pseudonyms for a group epoch (members admitted mid-epoch), as a signed fact (needs `admit`). */
export async function addGroupPseudonyms(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly admitter: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly group: string
    readonly epoch: string
    readonly pseudonyms: readonly Uint8Array[]
    readonly lockboxes?: readonly GroupLockbox[]
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityTimeMs: number }> {
  const authored = createAuthorityEntry({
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
  const res = await settleAuthority(service, logId, authored, params.lockboxes)
  return { authorityTimeMs: res.entry.at }
}
