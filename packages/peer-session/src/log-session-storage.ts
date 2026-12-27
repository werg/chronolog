import { nameInKey } from '@chronolog/canonical'
import { protocolMismatch } from '@chronolog/protocol'
import { decodeLogValue, encodeLogValue } from './log-wire.js'
import type { DomainLogGenesis } from './log-session-types.js'
import { readGenesis } from './genesis-parts.js'

const pad = (n: number): string => String(n).padStart(15, '0')

/** Most entries one checkpoint's retention pass drops the bodies of (`#pruneHistory`). */
export const PRUNE_BATCH_ENTRIES = 2_000

/** Where a log service keeps each record in its `BytesStore`. */
export const LogStoreKeys = {
  log: (logId: string) => `log/${logId}/`,
  /** A domain's persistent Negentropy index (`NegentropyIndex`); rebuilt, never transferred. */
  negentropy: (logId: string, domain: string) => `log/${logId}/d/${nameInKey(domain)}/n/`,
  meta: (logId: string) => `log/${logId}/meta`,
  auth: (logId: string) => `log/${logId}/auth`,
  /** One row of the authority registers (`registerRowPath`): a fact rewrites only the rows it changed. */
  authorityRow: (logId: string, path: string) => `log/${logId}/ar/${path}`,
  authorityRows: (logId: string) => `log/${logId}/ar/`,
  ingress: (logId: string) => `log/${logId}/ingress`,
  domain: (logId: string, domain: string) => `log/${logId}/d/${nameInKey(domain)}`,
  fact: (logId: string, domain: string, factId: string) => `log/${logId}/d/${nameInKey(domain)}/f/${factId}`,
  lockbox: (logId: string, group: string, epoch: string, recipientHex: string) =>
    `log/${logId}/lb/${nameInKey(group)}/${epoch}/${recipientHex}`,
  /** Which lockbox came when, kept only where the log has another host, which reads by it. */
  lockboxCame: (logId: string, seq = '') => `log/${logId}/lba/${seq}`,
  lockboxes: (logId: string) => `log/${logId}/lb/`,
  recipientLockboxes: (logId: string, recipientHex: string) => `log/${logId}/lbr/${recipientHex}/`,
  recipientLockbox: (logId: string, recipientHex: string, group: string, epoch: string) =>
    `log/${logId}/lbr/${recipientHex}/${nameInKey(group)}/${epoch}`,
  /** The key behind an id (`LogKeys`), as long as the log is here. */
  key: (logId: string, id: string) => `log/${logId}/id/${id}`,
  view: (logId: string, viewName: string, cutTimeMs: number) => `log/${logId}/xv/${nameInKey(viewName)}/${pad(cutTimeMs)}`,
  latestView: (logId: string, viewName: string) => `log/${logId}/xvl/${nameInKey(viewName)}`,
  nonce: (key: string) => `nonce/${nameInKey(key)}`,
  nonceExpiry: (staleAt: number, key: string) => `nonce-expiry/${pad(staleAt)}/${nameInKey(key)}`,
  /** A public content node a log holds (`ContentMark`): served to anyone who reads the log. By node first, so the logs holding one stand together. */
  content: (logId: string, hash: string) => `content/${hash}/${logId}`,
  contentHolders: (hash: string) => `content/${hash}/`,
  /** The content roots an entry or a checkpoint names, by who names them (`contentNamer`). */
  contentNames: (logId: string, namer: string) => `log/${logId}/n/${namer}`,
  /** Content nodes of the log whose bytes a read found missing, until a device sends them again. */
  /** Content that something in the log names and that never came: a copy got the entry without it. */
  lackedContent: (logId: string, hash = '') => `log/${logId}/lacks/${hash}`,
  lostContent: (logId: string) => `log/${logId}/lost`,
  /** Nodes put ahead of the root that takes them in, by when: what is still loose a day later goes (`sweepContent`). */
  looseContent: (atMs: number, logId: string, hash: string) => `loose/${pad(atMs)}/${logId}/${hash}`,
  /** A log's exported views (their trees and values), apart from its content: nobody fetches them by hash. */
  viewNodes: (logId: string) => `log/${logId}/x/`,
  /** Entries of the authority that one device or host gives from its copy, until it says that they are all (`giveCopy`). */
  given: (logId: string, by: string) => `log/${logId}/given/${by}/`,
  /** Who was giving when, by the hour: what isn't given to the end a day later goes (`sweepContent`). */
  givenAt: (atMs: number, logId: string, by: string) => `given/${pad(Math.floor(atMs / 3_600_000) * 3_600_000)}/${logId}/${by}`,
  /** How far this host has read the lockboxes, here and at another host of the log (`HostCopies`). */
  boxesRead: (logId: string, host: string) => `log/${logId}/host/${host}`,
  /** The logs whose authority lists this host beside others. */
  copied: (logId = '') => `copied/${logId}`,
  seq: 'service/seq',
} as const

/** Who names content: the genesis, an entry, a checkpoint for its bundle, and the state a domain's current checkpoint holds. */
export const contentNamer = {
  genesis: 'g',
  entry: (factId: string) => `e/${factId}`,
  /** What an entry's claims name, which may come after it. */
  results: (copy: string) => `r/${copy}`,
  state: (domain: string) => `s/${nameInKey(domain)}`,
  checkpoints: (domain: string) => `cp/${nameInKey(domain)}/`,
  checkpoint: (domain: string, throughMs: number) => `cp/${nameInKey(domain)}/${pad(throughMs)}`,
} as const

/** What a log has of a content node. `LEAF` and `WHOLE`: everything under it too; a leaf links nothing. */
export const ContentState = { NONE: 0, NODE: 1, WHOLE: 2, LEAF: 3 } as const
/**
 * A log's record of a content node: its `ContentState`; how many entries, checkpoints and whole nodes
 * of the log name it; and 1 if it was put as a root that no entry has named yet, which keeps it.
 */
export type ContentMark = readonly [state: number, uses: number, kept: 0 | 1]

/** What stands first of a log in a store: the number of the build that wrote it (`CHRONOLOG_PROTOCOL`), beside its genesis. */
export interface StoredGenesis {
  readonly protocol: number
  /** `genesisBytes`. */
  readonly genesis: Uint8Array
}
export type OfThisBuild<T extends StoredGenesis> = Omit<T, 'genesis'> & { readonly genesis: DomainLogGenesis }

/** The record as read, or null when there is none. One of another build throws `PROTOCOL_MISMATCH`: such a log is neither read nor taken for a missing one. */
export function ofThisBuild<T extends StoredGenesis>(record: T | null): OfThisBuild<T> | null {
  if (record === null) return null
  const protocol: unknown = record.protocol
  const mismatch = protocolMismatch(typeof protocol === 'number' ? String(protocol) : null)
  if (mismatch !== null) throw mismatch
  return { ...record, genesis: readGenesis(record.genesis) }
}

export const encodeRecord = encodeLogValue

export const decodeRecord = <T>(bytes: Uint8Array): T => decodeLogValue(bytes) as T

/** Which state of the authority is stored; its registers are there row by row (`LogStoreKeys.authorityRow`). */
export interface StoredAuthority {
  readonly version: string
}

export interface StoredLogMeta extends StoredGenesis {
  /** Names this store of the log, drawn as it was opened or restored. Its cursors say it: one given out by an earlier store means nothing here. */
  readonly store: string
  /** `filling`: another copy is giving it, and it isn't all here yet (`LogService.giveCopy`). Nobody finds it before. */
  readonly state: 'open' | 'filling' | 'deleted'
  /**
   * The log was given back by a device, or this service met a vote of its own that it doesn't know: more of it can
   * be elsewhere. A device that governs adds what its copy has beyond this one (`giveCopy`), and a key of this
   * service that has no journal may have voted here before, so it does no more.
   */
  readonly restored?: true
  /** Some of the content that the log names never came (`lackedContent`). */
  readonly lacks?: true
  /** `CopiesCompared.since`. */
  readonly since?: Readonly<Record<string, number>>
}
