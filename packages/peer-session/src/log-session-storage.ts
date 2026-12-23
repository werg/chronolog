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
  /** A public content node a log holds (`ContentMark`): served to anyone who reads the log. By node first, so the logs holding one stand together. */
  content: (logId: string, hash: string) => `content/${hash}/${logId}`,
  contentHolders: (hash: string) => `content/${hash}/`,
  /** The content roots an entry or a checkpoint names, by who names them (`contentNamer`). */
  contentNames: (logId: string, namer: string) => `log/${logId}/n/${namer}`,
  /** Nodes put ahead of the root that takes them in, by when: what is still loose a day later goes (`sweepContent`). */
  looseContent: (atMs: number, logId: string, hash: string) => `loose/${pad(atMs)}/${logId}/${hash}`,
  /** A log's exported views (their trees and values), apart from its content: nobody fetches them by hash. */
  viewNodes: (logId: string) => `log/${logId}/x/`,
  /** A log being restored from a replica's history (`beginRestore`), until `completeRestore`. */
  restoring: (logId: string) => `log/${logId}/restoring`,
  seq: 'service/seq',
} as const

/** Who names content: the genesis, an entry, a checkpoint for its bundle, and the state a domain's current checkpoint holds. */
export const contentNamer = {
  genesis: 'g',
  entry: (factId: string) => `e/${factId}`,
  state: (domain: string) => `s/${seg(domain)}`,
  checkpoints: (domain: string) => `cp/${seg(domain)}/`,
  checkpoint: (domain: string, throughMs: number) => `cp/${seg(domain)}/${pad(throughMs)}`,
} as const

/** What a log has of a content node. `LEAF` and `WHOLE`: everything under it too; a leaf links nothing. */
export const ContentState = { NONE: 0, NODE: 1, WHOLE: 2, LEAF: 3 } as const
/**
 * A log's record of a content node: its `ContentState`; how many entries, checkpoints and whole nodes
 * of the log name it; and 1 if it was put as a root that no entry has named yet, which keeps it.
 */
export type ContentMark = readonly [state: number, uses: number, kept: 0 | 1]

export interface StoredRestore { readonly genesis: DomainLogGenesis }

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

export interface StoredLogMeta {
  readonly genesis: DomainLogGenesis
  readonly deleted: boolean
}
