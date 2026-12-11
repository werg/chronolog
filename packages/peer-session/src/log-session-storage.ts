import type { LadderCheckpoint } from '@chronolog/derivations'
import type { SettlementTrackerSnapshot, DomainSettlementStatement, SignedFact } from '@chronolog/kernel'
import type { AuthorityRegisters } from './datalog-authority.js'
import type { SequencerTakeover } from './datalog-authority.js'
import type { RegisterRowOrder } from './authority-index.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import type { DomainLogGenesis } from './log-session-types.js'

/** Where a log service keeps each record in its `BytesStore`. */
const seg = (part: string): string => encodeURIComponent(part)

const pad = (n: number): string => String(n).padStart(15, '0')

/** Most entries one checkpoint's retention pass drops the bodies of (`#pruneHistory`). */
export const PRUNE_BATCH_ENTRIES = 2_000

export const LogStoreKeys = {
  log: (logId: string) => `log/${logId}/`,
  /** A domain's persistent Negentropy index (`NegentropyIndex`); rebuilt, never transferred. */
  negentropy: (logId: string, domain: string) => `log/${logId}/d/${seg(domain)}/n/`,
  meta: (logId: string) => `log/${logId}/meta`,
  clock: (logId: string) => `log/${logId}/clock`,
  auth: (logId: string) => `log/${logId}/auth`,
  /** One row of the authority registers (`registerRowPath`): a fact rewrites only the rows it changed. */
  authorityRow: (logId: string, path: string) => `log/${logId}/ar/${path}`,
  authorityRows: (logId: string) => `log/${logId}/ar/`,
  ingress: (logId: string) => `log/${logId}/ingress`,
  domain: (logId: string, domain: string) => `log/${logId}/d/${seg(domain)}`,
  statement: (logId: string, domain: string, height: number) => `log/${logId}/d/${seg(domain)}/s/${pad(height)}`,
  entry: (logId: string, domain: string, position: number) => `log/${logId}/d/${seg(domain)}/e/${pad(position)}`,
  factIndex: (logId: string, domain: string) => `log/${logId}/d/${seg(domain)}/f/`,
  fact: (logId: string, domain: string, factId: string) => `log/${logId}/d/${seg(domain)}/f/${factId}`,
  lockbox: (logId: string, group: string, epoch: number, recipientHex: string) =>
    `log/${logId}/lb/${seg(group)}/${pad(epoch)}/${recipientHex}`,
  recipientLockboxes: (logId: string, recipientHex: string) => `log/${logId}/lbr/${recipientHex}/`,
  recipientLockbox: (logId: string, recipientHex: string, group: string, epoch: number) =>
    `log/${logId}/lbr/${recipientHex}/${seg(group)}/${pad(epoch)}`,
  view: (logId: string, viewName: string, height: number) => `log/${logId}/xv/${seg(viewName)}/${pad(height)}`,
  latestView: (logId: string, viewName: string) => `log/${logId}/xvl/${seg(viewName)}`,
  subscriptions: (logId: string) => `log/${logId}/sub/`,
  subscription: (logId: string, subscriptionId: string) => `log/${logId}/sub/${seg(subscriptionId)}`,
  notices: (subscriberHex: string, logId: string) => `notice/${subscriberHex}/${logId}/`,
  notice: (subscriberHex: string, logId: string, seq: number) => `notice/${subscriberHex}/${logId}/${pad(seq)}`,
  nonce: (key: string) => `nonce/${seg(key)}`,
  nonceExpiry: (staleAt: number, key: string) => `nonce-expiry/${pad(staleAt)}/${seg(key)}`,
  rootHolder: (root: string, logId: string) => `retain/root/${root}/${logId}`,
  rootHolders: (root: string) => `retain/root/${root}/`,
  logRoot: (logId: string, root: string) => `retain/log/${logId}/${root}`,
  logRoots: (logId: string) => `retain/log/${logId}/`,
  /** Public content a participant put for the log (`putContent`): served to anyone who reads it. */
  content: (logId: string, hash: string) => `log/${logId}/c/${hash}`,
  /** A content root whose every node the log holds (checked once, when a fact first declares it). */
  contentComplete: (logId: string, root: string) => `log/${logId}/cc/${root}`,
  /** A log being adopted from another sequencer (`beginAdoption`), until `completeAdoption`. */
  staging: (logId: string) => `log/${logId}/staging`,
  /** A log being restored from a replica's history (`beginRestore`), until `completeRestore`. */
  restoring: (logId: string) => `log/${logId}/restoring`,
  /** Restored entries without a body (withdrawn facts'), checked against the authority at `completeRestore`. */
  restoredWithdrawn: (logId: string, factId: string) => `log/${logId}/rw/${factId}`,
  restoredWithdrawns: (logId: string) => `log/${logId}/rw/`,
  seq: 'service/seq',
} as const

export interface StoredAdoption {
  readonly genesis: DomainLogGenesis
  readonly takeovers: readonly SequencerTakeover[]
  /** Who began it (`adopt_log` requests): a principal of the takeover clause, or this service. */
  readonly driverHex?: string
}

export interface StoredRestore {
  readonly genesis: DomainLogGenesis
  readonly takeovers: readonly SequencerTakeover[]
  /**
   * The authority evaluation the latest staged authority root was built from: the genesis epoch and
   * the time it was evaluated at (an empty authority height commits the root of the evaluation the
   * service held then, which a restart takes at its tip's time).
   */
  readonly evalEpoch: number
  readonly evalTimeMs: number
}

/** The parts of a log's store a successor adopts (`LogService.adoptLog`); keys are relative to the log. */
export const TRANSFERRED_RECORDS = /^(?:auth|ar\/(?:[vg]\/[^/]+|e\/[^/]+\/[0-9]+|[ms]\/[^/]+\/[^/]+)|clock|ingress|d\/[^/]+(?:\/(?:s|e|f)\/[^/]+)?|lb\/[^/]+\/[0-9]+\/[0-9a-f]+|lbr\/[0-9a-f]+\/[^/]+\/[0-9]+|xv\/[^/]+\/[0-9]+|xvl\/[^/]+|sub\/[^/]+)$/u

const textEncoder = new TextEncoder()

const textDecoder = new TextDecoder()

export const encodeRecord = (value: unknown): Uint8Array => textEncoder.encode(encodeLogWire(value))

export const decodeRecord = <T>(bytes: Uint8Array): T => decodeLogWire(textDecoder.decode(bytes)) as T

export interface StoredDomainHead {
  readonly nextPosition: number
  readonly tip: DomainSettlementStatement | null
  readonly tracker: SettlementTrackerSnapshot
  readonly ladder: readonly LadderCheckpoint[]
  readonly prunedThrough?: number
}

/** The authority's committed root and claim; its registers are stored row by row (`LogStoreKeys.authorityRow`). */
export interface StoredAuthority {
  readonly root: string
  readonly claim: SignedFact | null
}

/** A stored register row (`RegisterRowOrder`): its value, and its place among its field's keys. */
export interface StoredRegisterRecord {
  readonly o?: number
  readonly v: unknown
}

/** Registers as a service stored them, with the order their rows keep. */
export interface StoredRegisters {
  readonly registers: AuthorityRegisters
  readonly order: RegisterRowOrder
}

export interface StoredLogMeta {
  readonly genesis: DomainLogGenesis
  readonly takeovers: readonly SequencerTakeover[]
  readonly deleted: boolean
  readonly frozen?: { readonly anchorHash: string; readonly until: number; readonly since?: number } | null
}
