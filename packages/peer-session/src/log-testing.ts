import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { epochsByNumber, signHostRequest, type AuthorityRegisters } from './datalog-authority.js'
import {
  createLog,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  LogService,
  LogSession,
  sealGroupLockbox,
  type CreateDomainLogOptions,
  type DomainLogGenesis,
  type GroupLockbox,
  type LogPrincipalIdentity,
  type LogServiceApi,
} from './log-session.js'

/** Two ends of an in-memory lane, for a `PeerFactLink` on each: what a data channel between two peers carries, in one process. */
export { memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'

/** Somebody who approves in an approval window (docs/APPROVALS.md), without a browser. */
export { approvedBy, testApprovalWindow, testPasskey, type TestApprovalWindow } from './approved-by.js'

/** Make a standard program of any release (0 is older than all that shipped), to test what a device does with a bound one. */
export { releaseStandardProgram } from '@chronolog/materializer/std-modules'

/**
 * The runner of batch programs without a log (docs/BATCH_PROGRAMS.md), for whoever writes one: a program run on states in memory, its steps with their evidence, and what it says of a step.
 * `readJudge` and `verdictMessage` are the two ends of a verdict that one program asks of another.
 */
export { loadBatchProgram, type BatchBytes, type BatchFact, type BatchHost, type BatchNode, type BatchOutcome, type BatchProgram, type BatchResult, type BatchRun, type BatchState as BatchTopicState, type BatchStep, type BatchTopic, type BatchTrace, type BatchVerdict } from '@chronolog/materializer/batch-program'
export { readJudge, verdictMessage, type JudgeMessage } from '@chronolog/materializer/batch-messages'
/** The tree of a state, for whoever shows a program's suites what a log would show of all its topics. */
export { Tree } from '@chronolog/state-tree'

/** The name of a group's epoch by its number, from 1, as a session or a service knows the log now. Where there is none, it is a name that no epoch has. */
export function epochNo(of: Pick<LogSession, 'authority'> | Pick<AuthorityRegisters, 'groups'>, group: string, number: number): string {
  const { groups } = 'groups' in of ? of : of.authority!.latest().registers
  return epochsByNumber(groups.get(group)).get(number) ?? '00'.repeat(32)
}
/** The number of the newest epoch of a group. */
export function newestNo(of: Pick<LogSession, 'authority'> | Pick<AuthorityRegisters, 'groups'>, group: string): number {
  const at = ('groups' in of ? of : of.authority!.latest().registers).groups.get(group)
  return at?.epochs.get(at.currentEpoch) ?? 0
}
/** The key `session` has of a group's epoch by its number. */
export const keyNo = (session: Pick<LogSession, 'authority' | 'getGroupKey'>, group: string, number: number): ReturnType<LogSession['getGroupKey']> =>
  session.getGroupKey(group, epochNo(session, group, number))

/** The box of `recipientHex` as the service keeps it for a group's epoch, by its name or its number, asked for by `signer`: the recipient, or a courier of the group. */
export async function keptLockbox(host: Pick<LogServiceApi, 'fetchLockbox' | 'address'> & Pick<LogService, 'authorityRegisters'>, logId: string, group: string, epoch: number | string, recipientHex: string, signer: LogPrincipalIdentity, atMs: number = Date.now()): Promise<GroupLockbox | null> {
  const named = typeof epoch === 'string' ? epoch : epochNo(await host.authorityRegisters(logId), group, epoch)
  return host.fetchLockbox(logId, signHostRequest({ action: 'fetch_lockbox', to: host.address, logId, body: { group, epoch: named, recipientHex }, issuedAtMs: atMs, signer }))
}

export interface LogSessionTestBinding {
  readonly topic: string
  readonly programHash: string
  readonly initialState?: unknown
}

export interface CreateLogSessionTestOptions {
  /** Peer names or count (default: `['alice', 'bob']`; peer 0 is creator). */
  readonly peers?: number | readonly string[]
  /** Domain programs registered on every peer's `LogSession`. */
  readonly programs: readonly DomainProgram[]
  /** The topics, each with the program it runs. */
  readonly bindings: readonly LogSessionTestBinding[]
  /** What only the test's key group reads: each of these names, and what is below it, is a domain with ML-KEM-768 lockboxes. */
  readonly privateTopics?: readonly string[]
  /** The genesis grants (absent: the standard ones, `@signed-in` writes the page). */
  readonly grants?: CreateDomainLogOptions['grants']
  readonly createdAtMs?: number
}

export interface LogSessionTestPeer {
  readonly name: string
  readonly index: number
  readonly identity: LogPrincipalIdentity
  readonly session: LogSession
}

export interface LogSessionTestHandle {
  readonly host: LogService
  readonly logId: string
  readonly genesis: DomainLogGenesis
  readonly privateGroupId: string | null
  readonly peers: readonly LogSessionTestPeer[]
  peer(nameOrIndex?: string | number): LogSessionTestPeer
  command(options: {
    readonly topic: string
    readonly command: string
    readonly input?: unknown
    readonly as?: string | number
    readonly authorTimeMs?: number
  }): Promise<void>
  sync(as?: string | number): Promise<void>
  syncAll(): Promise<void>
  state<T = unknown>(topic: string, as?: string | number): T
  assertConverged<T = unknown>(topic: string): T
}

/**
 * Zero-boilerplate multi-peer test harness for the unified `LogService` / `LogSession` API
 * (Datalog authority presets, Prolly-tree inclusion proofs, encrypted private domains,
 * ML-KEM-768 lockboxes, and Negentropy sync).
 */
export async function createLogSessionTest(options: CreateLogSessionTestOptions): Promise<LogSessionTestHandle> {
  const peerNames = options.peers === undefined
    ? ['alice', 'bob']
    : typeof options.peers === 'number'
      ? Array.from({ length: Math.max(1, Math.floor(options.peers)) }, (_, i) => ['alice', 'bob', 'carol', 'dave'][i] ?? `peer-${i + 1}`)
      : options.peers
  if (peerNames.length === 0) throw new Error('LOG_SESSION_TEST_REQUIRES_AT_LEAST_ONE_PEER')

  const createdAtMs = options.createdAtMs ?? 1_700_000_000_000
  let clockMs = createdAtMs + 1_000
  const now = () => {
    clockMs += 10
    return clockMs
  }

  const host = new LogService({ now })
  const identities = peerNames.map(() => createLogIdentity())
  const { privateTopics = [] } = options, hasPrivate = privateTopics.length > 0
  const privateGroupId = hasPrivate ? bytesToHex(sha256Sync(utf8('group:test-private'))) : null
  const epoch1Key = hasPrivate ? generateEpochKey() : null

  const genesis = await createLog(host, {
    creator: identities[0]!,
    creatorAccountId: `acct:${peerNames[0]!}`,
    createdAtMs,
    ...(options.grants !== undefined ? { grants: options.grants } : {}),
    trustedIssuers: [host.identity.publicKeyHex],
    ...(privateGroupId !== null ? { settings: Object.fromEntries(privateTopics.map(topic => [topic, { readers: { group: privateGroupId } }])) } : {}),
    ...(hasPrivate && privateGroupId !== null && epoch1Key !== null ? { initialGroups: [groupEpoch(privateGroupId, epoch1Key)] } : {}),
  })

  const lockboxes = hasPrivate && privateGroupId !== null && epoch1Key !== null
    ? await Promise.all(identities.map(id => sealGroupLockbox({
        logId: genesis.logId,
        group: privateGroupId,
        epochKey: epoch1Key,
        recipientHex: id.publicKeyHex,
        recipientWrapPublicKey: id.wrapPublicKey,
      })))
    : []

  if (lockboxes.length > 0) {
    await host.storeLockboxes(
      genesis.logId,
      signHostRequest({
        action: 'store_lockboxes',
        to: host.address,
        logId: genesis.logId,
        body: { lockboxes: [lockboxes[0]!] },
        issuedAtMs: now(),
        signer: identities[0]!,
      }),
    )
  }

  const peers: LogSessionTestPeer[] = []
  for (let i = 0; i < identities.length; i++) {
    const id = identities[i]!
    const session = new LogSession({
      logId: genesis.logId,
      identity: id,
      host,
      genesis,
      programs: options.programs,
      initialBindings: options.bindings,
      now,
    })
    if (i === 0) {
      if (hasPrivate && privateGroupId !== null && epoch1Key !== null) {
        session.setGroupKey(privateGroupId, epoch1Key)
      }
    } else {
      await session.selfAdmit({
        accountId: `acct:${peerNames[i]!}`,
        attestation: host.issueJoinAttestation(genesis.logId, {
          deviceHex: id.publicKeyHex,
          accountId: `acct:${peerNames[i]!}`,
          issuedAtMs: now(),
        }),
        ...(lockboxes[i] === undefined ? {} : { lockboxes: [lockboxes[i]!] }),
      })
      if (hasPrivate && privateGroupId !== null && epoch1Key !== null) {
        session.setGroupKey(privateGroupId, epoch1Key)
      }
    }
    peers.push({ name: peerNames[i]!, index: i, identity: id, session })
  }

  const resolvePeer = (nameOrIndex?: string | number): LogSessionTestPeer => {
    if (nameOrIndex === undefined) return peers[0]!
    if (typeof nameOrIndex === 'number') {
      const p = peers[nameOrIndex]
      if (!p) throw new Error(`LOG_SESSION_TEST_PEER_NOT_FOUND:${nameOrIndex}`)
      return p
    }
    const p = peers.find(peer => peer.name === nameOrIndex)
    if (!p) throw new Error(`LOG_SESSION_TEST_PEER_NOT_FOUND:${nameOrIndex}`)
    return p
  }

  const sync = async (as?: string | number): Promise<void> => {
    await resolvePeer(as).session.syncWithHost()
  }

  const syncAll = async (): Promise<void> => {
    for (const p of peers) await p.session.syncWithHost()
    for (const p of peers) await p.session.syncWithHost()
  }

  const state = <T = unknown>(topic: string, as?: string | number): T => resolvePeer(as).session.getEngine(topic).getTopicState(topic) as T

  const assertConverged = <T = unknown>(topic: string): T => {
    const first = state<T>(topic, 0)
    const expectedJson = JSON.stringify(first)
    for (let i = 1; i < peers.length; i++) {
      const cur = state<T>(topic, i)
      if (JSON.stringify(cur) !== expectedJson) {
        throw new Error(
          `LOG_SESSION_TEST_CONVERGENCE_MISMATCH: ${topic} diverged between ${peers[0]!.name} (${expectedJson}) and ${peers[i]!.name} (${JSON.stringify(cur)})`,
        )
      }
    }
    return first
  }

  return {
    host,
    logId: genesis.logId,
    genesis,
    privateGroupId,
    peers,
    peer: resolvePeer,
    async command(cmd) {
      await resolvePeer(cmd.as).session.authorCommand({
        topic: cmd.topic,
        command: cmd.command,
        input: cmd.input ?? {},
        ...(cmd.authorTimeMs === undefined ? {} : { authorTimeMs: cmd.authorTimeMs }),
      })
    },
    sync,
    syncAll,
    state,
    assertConverged,
  }
}
