import { protocolMismatch } from '@chronolog/protocol'
import type { AuthorityRegisters } from './datalog-authority.js'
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
  auth: (logId: string) => `log/${logId}/auth`,
  /** One row of the authority registers (`registerRowPath`): a fact rewrites only the rows it changed. */
  authorityRow: (logId: string, path: string) => `log/${logId}/ar/${path}`,
  authorityRows: (logId: string) => `log/${logId}/ar/`,
  ingress: (logId: string) => `log/${logId}/ingress`,
  domain: (logId: string, domain: string) => `log/${logId}/d/${seg(domain)}`,
  factIndex: (logId: string, domain: string) => `log/${logId}/d/${seg(domain)}/f/`,
  fact: (logId: string, domain: string, factId: string) => `log/${logId}/d/${seg(domain)}/f/${factId}`,
  lockbox: (logId: string, group: string, epoch: number, recipientHex: string) =>
    `log/${logId}/lb/${seg(group)}/${pad(epoch)}/${recipientHex}`,
  recipientLockboxes: (logId: string, recipientHex: string) => `log/${logId}/lbr/${recipientHex}/`,
  recipientLockbox: (logId: string, recipientHex: string, group: string, epoch: number) =>
    `log/${logId}/lbr/${recipientHex}/${seg(group)}/${pad(epoch)}`,
  view: (logId: string, viewName: string, cutTimeMs: number) => `log/${logId}/xv/${seg(viewName)}/${pad(cutTimeMs)}`,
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
  /** A log being restored from a replica's history (`beginRestore`), until `completeRestore`. */
  restoring: (logId: string) => `log/${logId}/restoring`,
  seq: 'service/seq',
} as const

/** What stands first of a log in a store: the number of the build that wrote it (`CHRONOLOG_PROTOCOL`), beside its genesis. */
export interface StoredGenesis {
  readonly protocol: number
  readonly genesis: DomainLogGenesis
}

/** The record as read, or null when there is none. One of another build throws `PROTOCOL_MISMATCH`: such a log is neither read nor taken for a missing one. */
export function ofThisBuild<T extends { readonly protocol: number }>(record: T | null): T | null {
  const protocol: unknown = record?.protocol
  const mismatch = record === null ? null : protocolMismatch(typeof protocol === 'number' ? String(protocol) : null)
  if (mismatch !== null) throw mismatch
  return record
}

const textEncoder = new TextEncoder()

const textDecoder = new TextDecoder()

export const encodeRecord = (value: unknown): Uint8Array => textEncoder.encode(encodeLogWire(value))

export const decodeRecord = <T>(bytes: Uint8Array): T => decodeLogWire(textDecoder.decode(bytes)) as T

/** The authority's committed root and claim; its registers are stored row by row (`LogStoreKeys.authorityRow`). */
export interface StoredAuthority {
  readonly root: string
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

export interface StoredLogMeta extends StoredGenesis {
  readonly deleted: boolean
}
