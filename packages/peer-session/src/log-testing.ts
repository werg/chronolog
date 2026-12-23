import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { signHostRequest } from './datalog-authority.js'
import {
  createLog,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  LogService,
  LogSession,
  sealGroupLockbox,
  type CreateDomainLogOptions,
  type DomainOptions,
  type DomainLogGenesis,
  type GroupLockbox,
  type LogPrincipalIdentity,
  type LogServiceApi,
} from './log-session.js'

/** Two ends of an in-memory lane, for a `PeerFactLink` on each: what a data channel between two peers carries, in one process. */
export { memoryFrameLanePair } from './log-peer-facts.js'

/** Make a standard program of any release (0 is older than all that shipped), to test what a device does with a bound one. */
export { releaseStandardProgram } from '@chronolog/materializer/std-modules'

/** The box of `recipientHex` as the service keeps it, asked for by `signer`: the recipient, or a courier of the group. */
export function keptLockbox(host: Pick<LogServiceApi, 'fetchLockbox' | 'address'>, logId: string, group: string, epoch: number, recipientHex: string, signer: LogPrincipalIdentity, atMs: number = Date.now()): Promise<GroupLockbox | null> {
  return host.fetchLockbox(logId, signHostRequest({ action: 'fetch_lockbox', to: host.address, logId, body: { group, epoch, recipientHex }, issuedAtMs: atMs, signer }))
}

export interface LogSessionTestBinding {
  readonly domain: string
  readonly topic: string
  readonly programHash: string
  readonly initialState?: unknown
}

export interface CreateLogSessionTestOptions {
  /** Peer names or count (default: `['alice', 'bob']`; peer 0 is creator). */
  readonly peers?: number | readonly string[]
  /** Domain programs registered on every peer's `LogSession`. */
  readonly programs: readonly DomainProgram[]
  /** Topic bindings across `'public'` and/or `'private'` domains. */
  readonly bindings: readonly LogSessionTestBinding[]
  /** Include an encrypted `'private'` domain with ML-KEM-768 lockboxes (auto-enabled if any binding targets `'private'`). */
  readonly privateDomain?: boolean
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
    readonly domain: string
    readonly topic: string
    readonly command: string
    readonly input?: unknown
    readonly as?: string | number
    readonly authorTimeMs?: number
  }): Promise<void>
  sync(as?: string | number): Promise<void>
  syncAll(): Promise<void>
  state<T = unknown>(domain: string, topic: string, as?: string | number): T
  assertConverged<T = unknown>(domain: string, topic: string): T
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
  const hasPrivate = options.privateDomain === true || options.bindings.some(b => b.domain === 'private')
  const privateGroupId = hasPrivate ? bytesToHex(sha256Sync(utf8('group:test-private'))) : null
  const epoch1Key = hasPrivate ? generateEpochKey() : null

  const publicTopics = [...new Set(options.bindings.filter(b => b.domain === 'public').map(b => b.topic))]
  const privateTopics = [...new Set(options.bindings.filter(b => b.domain === 'private').map(b => b.topic))]

  const domains: DomainOptions[] = []
  if (publicTopics.length > 0 || !hasPrivate) {
    domains.push({ domain: 'public', isDefaultDomain: true, topics: publicTopics.length > 0 ? publicTopics : ['default'] })
  }
  if (hasPrivate && privateGroupId !== null) {
    domains.push({ domain: 'private', isDefaultDomain: domains.length === 0, topics: privateTopics.length > 0 ? privateTopics : ['private'], privacy: { content: { group: privateGroupId } } })
  }

  const genesis = await createLog(host, {
    creator: identities[0]!,
    creatorAccountId: `acct:${peerNames[0]!}`,
    createdAtMs,
    ...(options.grants !== undefined ? { grants: options.grants } : {}),
    trustedIssuers: [host.identity.publicKeyHex],
    domains,
    ...(hasPrivate && privateGroupId !== null && epoch1Key !== null ? { initialGroups: [groupEpoch(privateGroupId, epoch1Key)] } : {}),
  })

  const lockboxes = hasPrivate && privateGroupId !== null && epoch1Key !== null
    ? await Promise.all(identities.map(id => sealGroupLockbox({
        logId: genesis.logId,
        group: privateGroupId,
        epoch: 1,
        epochKey: epoch1Key,
        recipientPublicKeyHex: id.publicKeyHex,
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
      domains: genesis.domains,
      programs: options.programs,
      initialBindings: options.bindings,
      now,
    })
    if (i === 0) {
      if (hasPrivate && privateGroupId !== null && epoch1Key !== null) {
        session.setGroupKey(privateGroupId, 1, epoch1Key)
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
        session.setGroupKey(privateGroupId, 1, epoch1Key)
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

  const state = <T = unknown>(domain: string, topic: string, as?: string | number): T => {
    return resolvePeer(as).session.getEngine(domain).getTopicState(topic) as T
  }

  const assertConverged = <T = unknown>(domain: string, topic: string): T => {
    const first = state<T>(domain, topic, 0)
    const expectedJson = JSON.stringify(first)
    for (let i = 1; i < peers.length; i++) {
      const cur = state<T>(domain, topic, i)
      if (JSON.stringify(cur) !== expectedJson) {
        throw new Error(
          `LOG_SESSION_TEST_CONVERGENCE_MISMATCH: ${domain}/${topic} diverged between ${peers[0]!.name} (${expectedJson}) and ${peers[i]!.name} (${JSON.stringify(cur)})`,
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
        domain: cmd.domain,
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
