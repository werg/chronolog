/**
 * Typed client for a canonical Chronolog Source + Release Channel Log
 * (docs/SOVEREIGN_UPDATES.md §3–§4, §8).
 *
 * Places `source`, `builders`, `packages`, and `releases` in the log's root domain (public, or
 * read by one key group on private org channels), so a promotion moves the refs and publishes the packages in the write that decides it (`applies`).
 */
import { bytesToHex, sha256Sync, principalOf } from '@chronolog/canonical'
import type {
  LogOperation,
  DomainLogGenesis,
  GenesisSigners,
  LogApplicationSession,
  LogPrincipalIdentity,
  LogServiceApi,
  MigrationProgramSpec,
  SettlementPolicy,
} from '@chronolog/peer-session'
import type { UpdatePushBundle } from './update-push.js'

export const RELEASE_STREAMS = Object.freeze({
  dev: 'channel/dev',
  staging: 'channel/staging',
  production: 'channel/production',
} as const)

async function stdImports(cas: LogApplicationSession['cas']) {
  const { seedStandardModules } = await import('@chronolog/peer-session/kernel')
  return seedStandardModules(cas)
}

export interface CreateReleaseChannelLogOptions {
  readonly creator: LogPrincipalIdentity
  readonly finality?: SettlementPolicy
  /** Optional signer roster & quorum for signing state roots (`shown` proofs, e.g. 2-of-2 maintainers). */
  readonly signers?: Partial<GenesisSigners>
  /** Optional private key-group label for an encrypted org Release Channel Log. */
  readonly privateGroup?: string
}

/** Create a Release Channel Log with `source`, `builders`, `packages`, and `releases` in its root domain. */
export async function createReleaseChannelLog(
  service: LogServiceApi,
  options: CreateReleaseChannelLogOptions,
): Promise<DomainLogGenesis> {
  const { createLog } = await import('@chronolog/peer-session')
  return createLog(service, {
    creator: options.creator,
    finality: options.finality ?? { signers: { roles: ['owner', 'admin'] }, quorum: 'majority' },
    ...(options.signers !== undefined ? { signers: options.signers } : {}),
    ...(options.privateGroup !== undefined ? { settings: { '/': { readers: { group: options.privateGroup } } } } : {}),
  })
}

/** A release as it stands in the state, at `['topic', 'releases', 'streams', stream, key]`: what others show of the log (docs/SHOWN.md). */
export interface ReleaseChannelEntry {
  readonly version: string
  readonly seq: number
  readonly commitSha?: string
  readonly pkgRef?: string
  readonly libRoot?: string
  readonly treeRoot?: string
  readonly drvRef?: string
  readonly ref?: string
  readonly profile?: string
  readonly entry?: string
  readonly sha256?: string
  readonly manifestHash?: string
  readonly urls?: readonly string[]
  readonly files?: Readonly<Record<string, { readonly hash: string; readonly size: number; readonly type: string }>>
  /** What of the package runs, and what it is given (as `bindTopic` takes them). */
  readonly exportName?: string
  readonly imports?: Readonly<Record<string, string>>
  readonly builtins?: Readonly<Record<string, string>>
  readonly requiredInterpreter?: string
  readonly stateSchemaVersion?: string
  readonly compatibleSchemaVersions?: readonly string[]
  readonly migration?: 'none' | 'auto-drv' | 'manual'
  readonly migrationProgram?: MigrationProgramSpec
  readonly security: 'normal' | 'critical'
  readonly publishedAtMs: number
  readonly revoked: boolean
  /** Why it was taken back. */
  readonly reason?: string
  /** Previous version that was yanked when this entry is a monotonic roll-forward rollback. */
  readonly yankedVersion?: string
  /** Target known-good version for a roll-forward rollback. */
  readonly rollbackToVersion?: string
  /** The hash of all that a log takes from it (`releaseCode`). */
  readonly code?: string
  /** Canonical SHA-256 digest of the full release entry body (proven in compact `shown` push bundles). */
  readonly entryHash?: string
  readonly mirrorHints?: readonly string[]
}

export type AdvisorySeverity = 'critical' | 'security' | 'recommended' | 'info'
export type UpdatePushKind = 'release' | 'yank' | 'security-advisory' | 'rollback' | 'deprecation'

export interface AdvisoryAffected {
  readonly key?: string
  readonly versions?: readonly string[]
  readonly hashes?: readonly string[]
  readonly minSeq?: number
  readonly maxSeq?: number
}

export interface ReleaseAdvisory {
  readonly id: string
  readonly version: string
  readonly seq: number
  readonly kind: string
  readonly severity: string
  readonly audiences: readonly string[]
  readonly title: string
  readonly summary: string
  readonly body: string
  readonly docsPath: string | null
  readonly targetKey?: string | null
  readonly affected?: AdvisoryAffected | null
  readonly targetVersion?: string | null
  readonly targetRef?: string | null
  readonly rollbackTo?: string | null
  readonly requiresMigration?: boolean
  readonly actionHint?: string | null
  readonly match: unknown
  readonly action: unknown
  readonly sunsetAtMs: number | null
  readonly supersedes: string | null
  readonly expiresAtMs: number | null
  readonly security: 'normal' | 'critical'
  readonly publishedAtMs: number
  readonly revoked: boolean
  /** Canonical SHA-256 digest of the full advisory body (proven in compact `shown` push bundles). */
  readonly advisoryHash?: string
}

export interface PublishAdvisoryInput {
  readonly id: string
  readonly stream?: string
  readonly kind?: UpdatePushKind | 'upgrade' | 'security' | 'notice' | (string & {})
  readonly severity?: AdvisorySeverity | (string & {})
  readonly audiences?: readonly string[]
  readonly title: string
  readonly summary?: string
  readonly body?: string
  readonly docsPath?: string
  readonly targetKey?: string
  readonly affected?: AdvisoryAffected
  readonly targetVersion?: string
  readonly targetRef?: string
  readonly rollbackTo?: string
  readonly requiresMigration?: boolean
  readonly actionHint?: string
  readonly match?: unknown
  readonly action?: unknown
  readonly sunsetAtMs?: number
  readonly supersedes?: string
  readonly expiresAtMs?: number
  readonly revoked?: boolean
}

export interface StageEntryInput {
  readonly key: string
  readonly version: string
  readonly commitSha?: string
  readonly pkgRef?: string
  readonly libRoot?: string
  readonly treeRoot?: string
  readonly drvRef?: string
  readonly ref?: string
  readonly profile?: string
  readonly entry?: string
  readonly sha256?: string
  readonly manifestHash?: string
  readonly urls?: readonly string[]
  /** What of the package runs, and what it is given (as `bindTopic` takes them). */
  readonly exportName?: string
  readonly imports?: Readonly<Record<string, string>>
  readonly builtins?: Readonly<Record<string, string>>
  readonly requiredInterpreter?: string
  readonly stateSchemaVersion?: string
  readonly compatibleSchemaVersions?: readonly string[]
  readonly migration?: 'none' | 'auto-drv' | 'manual'
  readonly migrationProgram?: MigrationProgramSpec
  readonly security?: 'normal' | 'critical'
  readonly mirrorHints?: readonly string[]
}

export interface CandidatePromotionStatus {
  readonly candidateId: string
  readonly commitSha: string
  readonly targetStream: string
  readonly approvals: readonly string[]
  readonly quorumThreshold: number
  readonly quorumMet: boolean
  readonly builderParityByKey: Readonly<Record<string, { readonly matchingBuilders: number; readonly agreedHash: string | null }>>
  readonly minBuilders: number
  readonly buildersMet: boolean
  readonly passedAuditors: readonly string[]
  readonly failedAuditors: readonly string[]
  readonly missingVerifiers: readonly string[]
  readonly auditsMet: boolean
  readonly promotionEligible: boolean
}

export class ReleaseChannelClient {
  constructor(readonly session: LogApplicationSession) {}

  /** Bind `source`, `builders`, `packages`, and `releases`. */
  static async bind(
    session: LogApplicationSession,
    options: {
      readonly protectedBranches?: Readonly<Record<string, string>>
    } = {},
  ): Promise<ReleaseChannelClient> {
    const imports = await stdImports(session.cas)
    const bind = async (binding: Parameters<typeof session.session.bindTopic>[0]) => {
      const result = await session.session.bindTopic(binding)
      if (!result.ok) throw new Error('RELEASE_BIND_FAILED:' + String(binding.topic) + ':' + result.reason)
    }
    const protectedBranches = options.protectedBranches ?? {
      staging: 'release.stage',
      production: 'release.publish',
    }
    await bind({
      topic: 'source',
      module: imports['chronolog/source']!,
      exportName: 'sourceRepo',
      imports,
      config: { defaultBranch: 'main', protectedBranches, releaseTopic: 'releases', takesFrom: ['releases'] },
    })
    await bind({
      topic: 'builders',
      module: imports['chronolog/builders']!,
      exportName: 'attestedBuilders',
      imports,
    })
    await bind({
      topic: 'packages',
      module: imports['chronolog/registry']!,
      exportName: 'packageRegistryComponent',
      config: { releaseTopic: 'releases', takesFrom: ['releases'] },
      imports,
    })
    await bind({
      topic: 'releases',
      module: imports['chronolog/release-channel']!,
      exportName: 'releaseChannel',
      imports,
    })
    return new ReleaseChannelClient(session)
  }

  async #write(action: string, payload: Record<string, unknown>): Promise<void> {
    if (payload['candidateId'] === undefined && ['approve', 'recordBuild', 'recordAudit'].includes(action)) {
      const { candidateId } = await this.candidateStatus(String(payload['commitSha']))
      payload = { ...payload, candidateId }
    }
    const op = await this.session.submit({
      updates: [{ topic: 'releases', command: action, input: payload }],
    })
    const res = await op.materialized()
    if (res.outcome !== 'accepted') {
      throw Object.assign(new Error(`RELEASE_CHANNEL_REJECTED:${res.rejectionCode ?? res.outcome}`), res.lacks === undefined ? {} : { lacks: res.lacks })
    }
    this.#last = op
    await this.session.sync()
  }
  #last: LogOperation | null = null

  /**
   * Sign what this log says now, so that logs which follow a line here can be shown it (docs/SHOWN.md §3). A device that signs states and stays open does it by
   * itself after a while; a tool that ends calls this until it is true. False: the last write here isn't final yet, or others have to sign, too.
   */
  async sign(): Promise<boolean> {
    await this.session.sync()
    if (this.#last !== null && !(await this.#last.inspect()).finalized) return false
    return (await this.session.publishCheckpoint('/')).length > 0
  }

  /** The people named, by their keys or the ids of these. */
  async configure(config: {
    readonly maintainers?: readonly string[]
    readonly quorumThreshold?: number
    readonly builders?: readonly string[]
    readonly minBuilders?: number
    readonly requiredStagingVerifiers?: readonly string[]
    readonly streams?: readonly string[]
  }): Promise<void> {
    const ids = (who: readonly string[] | undefined) => who?.map(principalOf)
    const { maintainers, builders, requiredStagingVerifiers } = config
    await this.#write('configure', {
      ...config, ...(maintainers && { maintainers: ids(maintainers) }), ...(builders && { builders: ids(builders) }),
      ...(requiredStagingVerifiers && { requiredStagingVerifiers: ids(requiredStagingVerifiers) }),
    })
  }

  async recordBuild(input: {
    /** Pin the reviewed manifest even if the same commit is staged again. */
    readonly candidateId?: string
    readonly commitSha: string
    readonly key: string
    readonly artifactHash: string
    readonly drvRef?: string
    readonly treeRoot?: string
    readonly pkgRef?: string
  }): Promise<void> {
    await this.#write('recordBuild', input)
  }

  async recordAudit(input: {
    /** Pin the reviewed manifest even if the same commit is staged again. */
    readonly candidateId?: string
    readonly commitSha: string
    readonly verdict: 'pass' | 'fail'
    readonly stream?: string
    readonly notes?: string
    readonly traceRef?: string
  }): Promise<void> {
    await this.#write('recordAudit', input)
  }

  async stage(stream: string, entries: readonly StageEntryInput[]): Promise<void> {
    await this.#write('stage', { stream, entries })
  }

  async approve(input: {
    /** Pin the reviewed manifest even if the same commit is staged again. */
    readonly candidateId?: string
    readonly commitSha: string
    readonly fromStream?: string
    readonly toStream?: string
  }): Promise<CandidatePromotionStatus> {
    await this.#write('approve', input)
    return this.candidateStatus(input.commitSha, input.toStream ?? RELEASE_STREAMS.production)
  }

  async publishAdvisory(advisory: PublishAdvisoryInput): Promise<void> {
    await this.#write('publishAdvisory', advisory as unknown as Record<string, unknown>)
  }

  async yank(input: {
    readonly stream?: string
    readonly key: string
    readonly rollbackToVersion?: string
    /** What the pages that run it are told. */
    readonly reason?: string
    readonly reverseMigrationProgram?: MigrationProgramSpec
  }): Promise<void> {
    await this.#write('yank', input)
  }

  async candidateStatus(commitSha: string, targetStream: string = RELEASE_STREAMS.production): Promise<CandidatePromotionStatus> {
    return this.session.query<CandidatePromotionStatus>('releases', { kind: 'candidate', commitSha, targetStream })
  }

  async streamEntries(stream: string = RELEASE_STREAMS.production): Promise<readonly [string, ReleaseChannelEntry][]> {
    const res = await this.session.query<{ readonly entries: readonly [string, ReleaseChannelEntry][] }>('releases', { kind: 'stream', stream })
    return res.entries
  }

  async advisories(stream: string = RELEASE_STREAMS.production): Promise<readonly ReleaseAdvisory[]> {
    return this.session.query<readonly ReleaseAdvisory[]>('releases', { kind: 'advisories', stream })
  }

  /**
   * Export a compact, self-verifying `UpdatePushBundle` for a single release key or advisory
   * (`advisory/<id>`). Returns `null` if the release log has not signed the current `seq` yet.
   */
  async exportPushBundle(options: {
    readonly stream?: string
    readonly key: string
    readonly includeCas?: boolean
    readonly pushedAtMs?: number
  }): Promise<UpdatePushBundle | null> {
    const { createUpdatePushBundle } = await import('./update-push.js')
    return createUpdatePushBundle(this.session, {
      stream: options.stream ?? RELEASE_STREAMS.production,
      key: options.key,
      ...(options.includeCas !== undefined ? { includeCas: options.includeCas } : {}),
      ...(options.pushedAtMs !== undefined ? { pushedAtMs: options.pushedAtMs } : {}),
    })
  }

  /** Export `UpdatePushBundle`s for every signed entry and advisory on a stream (optionally filtered by keys or `sinceSeq`). */
  async exportStreamPushBundles(
    stream: string = RELEASE_STREAMS.production,
    options: {
      readonly keys?: readonly string[]
      readonly sinceSeq?: Readonly<Record<string, number>>
      readonly includeCas?: boolean
    } = {},
  ): Promise<readonly UpdatePushBundle[]> {
    const { createUpdatePushBundle } = await import('./update-push.js')
    const entries = await this.streamEntries(stream)
    const bundles: UpdatePushBundle[] = []
    for (const [key, entry] of entries) {
      if (options.keys !== undefined && !options.keys.includes(key)) continue
      const minSeq = options.sinceSeq?.[key] ?? 0
      if (entry.seq <= minSeq) continue
      const bundle = await createUpdatePushBundle(this.session, {
        stream,
        key,
        ...(options.includeCas !== undefined ? { includeCas: options.includeCas } : {}),
      })
      if (bundle !== null) bundles.push(bundle)
    }
    return bundles
  }
}

const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u

/** A release from its JSON, or null where it is none. */
export function parseReleaseChannelEntry(bytes: Uint8Array): ReleaseChannelEntry | null {
  try {
    const raw = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
    if (typeof raw['version'] !== 'string' || !Number.isSafeInteger(raw['seq']) || (raw['seq'] as number) < 1) return null
    if (!Number.isSafeInteger(raw['publishedAtMs']) || (raw['publishedAtMs'] as number) < 0) return null
    if (raw['security'] !== 'normal' && raw['security'] !== 'critical') return null
    if (typeof raw['revoked'] !== 'boolean') return null
    for (const field of ['pkgRef', 'ref', 'treeRoot', 'libRoot']) {
      if (raw[field] !== undefined && (typeof raw[field] !== 'string' || !CAS_REF.test(raw[field]))) return null
    }
    for (const field of ['stateSchemaVersion', 'requiredInterpreter', 'entry', 'profile']) {
      if (raw[field] !== undefined && typeof raw[field] !== 'string') return null
    }
    if (raw['compatibleSchemaVersions'] !== undefined && (!Array.isArray(raw['compatibleSchemaVersions']) || raw['compatibleSchemaVersions'].some(v => typeof v !== 'string'))) return null
    if (raw['migration'] !== undefined && raw['migration'] !== 'none' && raw['migration'] !== 'auto-drv' && raw['migration'] !== 'manual') return null
    if (raw['migrationProgram'] !== undefined) {
      const mp = raw['migrationProgram'] as Record<string, unknown>
      if (
        mp === null || typeof mp !== 'object'
        || typeof mp['pkgRef'] !== 'string' || !CAS_REF.test(mp['pkgRef'])
        || (mp['profile'] !== 'quickjs-inline' && mp['profile'] !== 'wasi-proc-v3')
        || !Array.isArray(mp['fromSchemaVersions']) || mp['fromSchemaVersions'].some(v => typeof v !== 'string')
        || (mp['testPkgRef'] !== undefined && (typeof mp['testPkgRef'] !== 'string' || !CAS_REF.test(mp['testPkgRef'])))
        || (mp['exportName'] !== undefined && mp['exportName'] !== 'default')
        || ['maxFuel', 'maxMemoryBytes'].some(k => mp[k] !== undefined && (!Number.isSafeInteger(mp[k]) || (mp[k] as number) < 1))
        || typeof mp['toSchemaVersion'] !== 'string'
      ) return null
    }
    return raw as unknown as ReleaseChannelEntry
  } catch {
    return null
  }
}

/**
 * Verify an outer-shell binary or kit archive against a `shell/<product>/<platform>`
 * entry of the Release Channel Log (replaces raw HTTPS `SHA256SUMS` trust in `tendril upgrade`).
 */
export function verifyOuterShellArtifact(
  bytes: Uint8Array,
  entry: ReleaseChannelEntry,
): { readonly ok: true; readonly sha256: string; readonly version: string } | { readonly ok: false; readonly reason: string } {
  if (entry.revoked) return { ok: false, reason: 'release entry is revoked' }
  if (typeof entry.sha256 !== 'string' || !/^[0-9a-f]{64}$/iu.test(entry.sha256)) {
    return { ok: false, reason: 'release entry lacks a valid SHA-256 digest' }
  }
  const actual = bytesToHex(sha256Sync(bytes))
  if (actual !== entry.sha256.toLowerCase()) {
    return { ok: false, reason: `SHA-256 mismatch: expected ${entry.sha256.toLowerCase()}, got ${actual}` }
  }
  return { ok: true, sha256: actual, version: entry.version }
}
