import { canonicalJson, type JsonValue } from '@chronolog/protocol'
/**
 * Typed client for a canonical Chronolog Source + Release Channel Log
 * (docs/SOVEREIGN_UPDATES.md §3–§4, §8).
 *
 * Places `source`, `builders`, `packages`, and `releases` inside one shared domain (`domain: 'release'`,
 * public on public channels or one shared private key-group domain on private org channels) so
 * multi-topic `applyFrom` promotions transact atomically.
 */
import { bytesToHex, sha256Sync, utf8, principalOf } from '@chronolog/canonical'
import type {
  DomainLogGenesis,
  ExportedViewCut,
  LogApplicationSession,
  LogPrincipalIdentity,
  LogServiceApi,
  MigrationProgramSpec,
  PublishedExportView,
  QuorumRotationCert,
  ReleaseChannelEntry,
  SettlementPolicy,
} from '@chronolog/peer-session'

export const RELEASE_DOMAIN = 'release'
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
  readonly domain?: string
  /** Optional private key-group label for an encrypted org Release Channel Log. */
  readonly privateGroup?: string
}

/** Create a Release Channel Log with `source`, `builders`, `packages`, and `releases` co-located in one domain. */
export async function createReleaseChannelLog(
  service: LogServiceApi,
  options: CreateReleaseChannelLogOptions,
): Promise<DomainLogGenesis> {
  const domain = options.domain ?? RELEASE_DOMAIN
  const { createLog } = await import('@chronolog/peer-session')
  return createLog(service, {
    creator: options.creator,
    ...(options.finality !== undefined ? { finality: options.finality } : {}),
    domains: [
      {
        domain,
        isDefaultDomain: true,
        ...(options.privateGroup !== undefined ? { label: options.privateGroup } : {}),
        topics: ['source', 'builders', 'packages', 'releases'],
      },
    ],
  })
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
  constructor(
    readonly session: LogApplicationSession,
    readonly domain: string = RELEASE_DOMAIN,
  ) {}

  /** Bind `source`, `builders`, `packages`, and `releases` into the shared domain. */
  static async bind(
    session: LogApplicationSession,
    options: {
      readonly domain?: string
      readonly protectedBranches?: Readonly<Record<string, string>>
    } = {},
  ): Promise<ReleaseChannelClient> {
    const domain = options.domain ?? RELEASE_DOMAIN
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
      domain,
      topic: 'source',
      module: imports['chronolog/source']!,
      exportName: 'sourceRepo',
      imports,
      config: { defaultBranch: 'main', protectedBranches, releaseTopic: 'releases' },
    })
    await bind({
      domain,
      topic: 'builders',
      module: imports['chronolog/builders']!,
      exportName: 'attestedBuilders',
      imports,
    })
    await bind({
      domain,
      topic: 'packages',
      module: imports['chronolog/registry']!,
      exportName: 'packageRegistryComponent',
      config: { releaseTopic: 'releases' },
      imports,
    })
    await bind({
      domain,
      topic: 'releases',
      module: imports['chronolog/release-channel']!,
      exportName: 'releaseChannel',
      imports,
    })
    return new ReleaseChannelClient(session, domain)
  }

  async #write(action: string, payload: Record<string, unknown>): Promise<void> {
    if (payload['candidateId'] === undefined && ['approve', 'recordBuild', 'recordAudit'].includes(action)) {
      const { candidateId } = await this.candidateStatus(String(payload['commitSha']))
      payload = { ...payload, candidateId }
    }
    const atomic = action === 'approve' || (action === 'stage' && payload['stream'] === RELEASE_STREAMS.staging)
    const op = await this.session.submit({
      updates: [{ topic: 'releases', command: action, input: payload },
        ...(atomic ? ['source', 'packages'].map(topic => ({ topic, command: 'applyFrom', input: { action: 'applyFrom', topic: 'releases' } })) : [])],
    })
    const res = await op.materialized()
    if (res.outcome !== 'accepted') {
      throw new Error(`RELEASE_CHANNEL_REJECTED:${res.rejectionCode ?? res.outcome}`)
    }
    await this.session.sync()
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

  async publishAdvisory(advisory: {
    readonly id: string
    readonly stream?: string
    readonly kind?: string
    readonly severity?: string
    readonly audiences?: readonly string[]
    readonly title: string
    readonly summary?: string
    readonly body?: string
    readonly docsPath?: string
    readonly match?: unknown
    readonly action?: unknown
    readonly sunsetAtMs?: number
    readonly supersedes?: string
    readonly expiresAtMs?: number
    readonly revoked?: boolean
  }): Promise<void> {
    await this.#write('publishAdvisory', advisory)
  }

  async yank(input: {
    readonly stream?: string
    readonly key: string
    readonly rollbackToVersion?: string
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

  async advisories(stream: string = RELEASE_STREAMS.production): Promise<readonly Record<string, unknown>[]> {
    return this.session.query<readonly Record<string, unknown>[]>('releases', { kind: 'advisories', stream })
  }

  /**
   * Publish the current state of `stream` as an `order-keyed` `chronolog-release-view/v1` Prolly
   * tree signed by M-of-N quorum approvers (`ExportedViewCut`).
   */
  async publishStreamCutQuorum(
    host: LogServiceApi,
    options: {
      readonly stream?: string
      readonly publisher: LogPrincipalIdentity
      readonly approvers: readonly LogPrincipalIdentity[]
      readonly authoritySeq?: number
      readonly rotationChain?: readonly QuorumRotationCert[]
      readonly cutTimeMs?: number
    },
  ): Promise<{ readonly published: PublishedExportView; readonly cut: ExportedViewCut }> {
    const stream = options.stream ?? RELEASE_STREAMS.production
    const { signExportedViewCutQuorum, signHostRequest } = await import('@chronolog/peer-session')
    const items = await this.streamEntries(stream)
    const entries: [string, Uint8Array][] = items.map(([k, v]) => [k, utf8(canonicalJson(v as unknown as JsonValue))])
    const nowMs = options.cutTimeMs ?? (await host.info()).nowMs
    const body = { domain: this.domain, viewName: stream, keyMode: 'order-keyed' as const, entries }
    const draft = await host.draftExportedView(
      this.session.logId,
      signHostRequest({ logId: this.session.logId, to: host.address, action: 'publish_export', body, signer: options.publisher, issuedAtMs: nowMs }),
    )
    const cut = signExportedViewCutQuorum(options.approvers, {
      logId: this.session.logId,
      domain: this.domain,
      viewName: stream,
      cutTimeMs: nowMs,
      viewRoot: draft.viewRoot,
      authoritySeq: options.authoritySeq ?? 0,
      ...(options.rotationChain !== undefined ? { rotationChain: options.rotationChain } : {}),
    })
    const published = await host.publishExportedView(
      this.session.logId,
      signHostRequest({ logId: this.session.logId, to: host.address, action: 'publish_export', body: { ...body, cut }, signer: options.publisher, issuedAtMs: nowMs }),
    )
    return { published, cut }
  }
}

/**
 * Verify an outer-shell binary or kit archive against a quorum-verified `shell/<product>/<platform>`
 * entry from the Release Channel Log (replaces raw HTTPS `SHA256SUMS` trust in `tendril upgrade`).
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
