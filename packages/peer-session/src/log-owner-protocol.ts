import type {
  LogApplicationSession,
  LogApplicationStatus,
  LogChange,
  LogPeerInfo,
  LogPresenceEntry,
  LogPresenceMember,
  LogRevision,
} from './log-application.js'
import type { LogBranchEntry } from './log-branch.js'
import type { Approver } from './log-approver.js'
import type { LogRefusal } from './log-own-writes.js'
import type { ContentProgress } from './log-content-progress.js'
import type { errorDetails } from './operation-error.js'
import { portProtocol } from './port-protocol.js'

/** The part of a `MessagePort` (or Worker, or worker scope) the protocol needs. */
export interface LogOwnerPort {
  postMessage(message: unknown, transfer?: Transferable[]): void
  addEventListener(type: 'message', listener: (event: MessageEvent) => void): void
  removeEventListener(type: 'message', listener: (event: MessageEvent) => void): void
  start?(): void
}

export interface ApprovedBy { readonly approved?: Approver }
/** With what somebody changes who signs. `device: false`: `approved` alone, for a device that signs nothing there. */
export interface SignersBy extends ApprovedBy { readonly device?: boolean }

export const LOG_OWNER_PROTOCOL = portProtocol('chronolog/log-owner')

export interface Request {
  readonly protocol: typeof LOG_OWNER_PROTOCOL
  readonly id: number
  readonly method: string
  readonly args: readonly unknown[]
}

/**
 * What a client is told beforehand of who may do what, so that `can` answers at once: what this device may at every place there is, and what everybody
 * may on the whole page. The rest it asks for (`rights`). Null: nobody has read the log's authority here.
 */
export interface WireRights {
  readonly mine: Readonly<Record<string, readonly string[]>>
  readonly page: Readonly<Record<string, readonly string[]>>
  /** The words that the log declares. */
  readonly declared: readonly string[]
}

export interface Snapshot {
  readonly logId: string
  readonly publicKeyHex: string
  readonly topics: Readonly<Record<string, unknown>>
  /** Each topic's last accepted write (`topicLastOpId`), null while none. */
  readonly lastOps: Readonly<Record<string, string | null>>
  readonly rights: WireRights | null
  readonly revision: LogRevision
  readonly status: LogApplicationStatus
  readonly presence: {
    readonly entries: readonly LogPresenceEntry[]
    readonly members: readonly LogPresenceMember[]
    readonly state: unknown
  }
  readonly peers: {
    readonly enabled: boolean
    readonly peers: readonly LogPeerInfo[]
  }
}

/** An operation as it crosses the port: enough to rebuild its handle on the client. */
export interface WireOperation {
  readonly id: string
  readonly operationId: string
  readonly commandIds: readonly string[]
}

/** A lease as it crosses the port: the owner holds it under `id`. */
export interface WireLease { readonly id: number; readonly domain: string; readonly topic: string | null; readonly acting: boolean }

export type OwnerMessage =
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly id: number; readonly ok: true; readonly value: unknown }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly id: number; readonly ok: false; readonly code: string; readonly message: string; readonly details?: ReturnType<typeof errorDetails> }
  | {
      readonly protocol: typeof LOG_OWNER_PROTOCOL
      readonly event: 'change'
      readonly change: LogChange
      readonly topics: Readonly<Record<string, unknown>>
      readonly lastOps: Readonly<Record<string, string | null>>
      readonly topicRoots?: Readonly<Record<string, string | null>>
      readonly rights?: WireRights | null
    }
  | {
      readonly protocol: typeof LOG_OWNER_PROTOCOL
      readonly event: 'status'
      readonly status: LogApplicationStatus
      readonly rights?: WireRights | null
    }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'extension'; readonly message: unknown }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'refusal'; readonly refusal: LogRefusal }
  /** The next of what a client reads as it comes (`signals.subscribe`, `deviceNumbers`), or why no more does. */
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'next'; readonly subscription: number; readonly value: unknown }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'broke'; readonly subscription: number; readonly code: string; readonly message: string }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'presence'; readonly entries: readonly LogPresenceEntry[]; readonly members: readonly LogPresenceMember[]; readonly state?: unknown }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'peers'; readonly enabled: boolean; readonly peers: readonly LogPeerInfo[] }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'contentProgress'; readonly progress: ContentProgress }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'branchChange'; readonly branchId: number; readonly pending: readonly LogBranchEntry[] }

/**
 * Methods an application adds to its owner (called as `extensions.call(name, args)`), with the
 * access each needs (default `admin`), and a source of messages pushed to every client.
 */
export interface LogOwnerExtensions {
  readonly methods: Readonly<Record<string, (...args: never[]) => unknown>>
  readonly access?: Readonly<Record<string, LogOwnerAccess>>
  subscribe?(emit: (message: unknown) => void): () => void
}

/** Which methods an attachment may call: reads only, or reads and writes, or everything. */
export type LogOwnerAccess = 'read' | 'write' | 'admin'

/** Whether a call's argument brings an approver, who is asked through a port of their own. */
export const asksSomebody = (arg: unknown): boolean => typeof ((arg as { readonly approved?: unknown } | null | undefined)?.approved ?? undefined) === 'object'
export const approverPort = () => import(/*! @chronolog-lazy */ './approver-port.js')

/** What a client calls of the session as it is, and what it needs for that. Whoever gives the session a method for clients too writes it here, and nowhere else. */
export const PLAIN = {
  queryFinal: 'read', queryOptional: 'read', hasTopic: 'read', caughtUp: 'read', results: 'read', keepPastCheckpoints: 'read', refusals: 'read', givenUp: 'read', leftOut: 'read', ordererToFollow: 'read',
  members: 'read', only: 'read', rights: 'read', needOf: 'read', powers: 'read', words: 'read', groups: 'read', groupMembers: 'read', agents: 'read', audiences: 'read', circles: 'read', openSealed: 'read', invites: 'read', releases: 'read', history: 'read', routes: 'read', rules: 'read', whoDecides: 'read', why: 'read', whoCan: 'read', proposals: 'read', voterOf: 'read',
  approvalObject: 'read', signersWaiting: 'read', takenOver: 'read', sync: 'read', listPersistedBranches: 'read', warmCompute: 'read', setFirstQueries: 'read',
  acknowledgeRefusal: 'write', acknowledgeGivenUp: 'write', followOrderer: 'write', sealFor: 'write', join: 'write', setDisplayName: 'write', setOnline: 'write',
  startCircle: 'admin', changeCircle: 'admin', shareCircleHistory: 'admin', createInvite: 'admin', joinRequests: 'admin', answerJoin: 'admin', admit: 'admin',
  give: 'admin', lend: 'admin', delegate: 'admin', end: 'admin', defineWords: 'admin', declareAudience: 'admin', fillGroup: 'admin', addGroupMember: 'admin', removeGroupMember: 'admin', agent: 'admin', rekey: 'admin', removeDevice: 'admin', removePerson: 'admin',
  bindTopic: 'admin', rebindTopic: 'admin', publishRelease: 'admin', unpublishRelease: 'admin', setRoute: 'admin', askFirst: 'admin', compareDevice: 'admin', deviceDiffers: 'admin',
  takeBack: 'admin', begin: 'admin', rule: 'admin', endRule: 'admin', approveNewcomers: 'admin',
  propose: 'admin', voice: 'admin', stop: 'admin', carryOut: 'admin', withdrawProposal: 'admin',
} as const satisfies { readonly [K in keyof LogApplicationSession]?: LogOwnerAccess }

/** The same calls, answered through the port. */
export type Remote<S> = { readonly [K in keyof S]: S[K] extends (...args: infer A) => infer R ? (...args: A) => Promise<Awaited<R>> : never }
export type PlainCalls = Remote<Pick<LogApplicationSession, keyof typeof PLAIN>>
