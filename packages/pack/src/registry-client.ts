import type { PackedCasNode } from './packer.js'
import type { LogOperation, LogApplicationSession } from '@chronolog/peer-session'
import { CLAIM_FORMAT, importSigningPrivateKey, type SigningPrivateKey, signClaim, verifyClaim, type JsonValue, type SignedClaim } from '@chronolog/protocol'
import { parseCasRef, type ChronologBuiltinName, type ChronologPackageRuntime } from '@chronolog/records'

export interface RegistryPackageMatch {
  readonly name: string
  readonly description: string
  readonly latestVersion: string
  readonly publisher: string
  readonly updatedAt: number
}

export interface RegistryResolvedPackage {
  readonly name: string
  readonly version: string
  readonly pkgRef: string
  readonly drvRef: string | null
  readonly runtime: ChronologPackageRuntime
  readonly builtins: readonly ChronologBuiltinName[]
  readonly describeSchema: JsonValue | null
  readonly publisher: string
  readonly publishedAt: number
  readonly revoked: boolean
  readonly attestations: readonly {
    readonly kind: 'build' | 'audit'
    readonly verdict: string | null
    readonly signer: string
    readonly signature: string
    readonly drvRef: string | null
    readonly runtime: string | null
    readonly notes: string | null
  }[]
}

export type RegistryVersion = Pick<RegistryResolvedPackage, 'name' | 'version' | 'pkgRef' | 'drvRef' | 'runtime' | 'revoked'>

async function registryImports(cas: LogApplicationSession['cas']) {
  const { seedStandardModules } = await import('@chronolog/peer-session/kernel')
  return seedStandardModules(cas)
}

/** Open an existing packages topic, or bind the standard registry once with RegistryClient.bind. */
export class RegistryClient {
  constructor(readonly session: LogApplicationSession) {}

  static async bind(session: LogApplicationSession): Promise<RegistryClient> {
    const imports = await registryImports(session.cas)
    await session.bindTopic({ topic: 'packages', module: imports['chronolog/registry']!, exportName: 'packageRegistry', imports })
    return new RegistryClient(session)
  }

  private async submit(command: string, args: unknown): Promise<LogOperation> {
    const operation = await this.session.write('packages', command, { command, arguments: args })
    await operation.materialized()
    return operation
  }

  private query<T>(query: string, args: unknown): Promise<T> {
    return this.session.query<T>('packages', { query, arguments: args })
  }

  async publish(options: {
    readonly name: string
    readonly version: string
    readonly pkgRef: string
    readonly drvRef?: string
    readonly runtime?: ChronologPackageRuntime
    readonly builtins?: readonly ChronologBuiltinName[]
    readonly description?: string
    readonly describeSchema?: JsonValue
    readonly casNodes?: readonly PackedCasNode[]
  }): Promise<LogOperation> {
    const { casNodes, ...release } = options
    if (casNodes !== undefined) {
      if (casNodes.some(node => node.partition !== 'public')) throw new Error('REGISTRY_PUBLIC_NODES_REQUIRED')
      await this.session.cas.putManyVerified(casNodes)
    }
    const roots = [parseCasRef(release.pkgRef)]
    if (release.drvRef !== undefined) roots.push(parseCasRef(release.drvRef))
    await this.session.session.publishContent(roots)
    return this.submit('publish', { runtime: 'esm-quickjs', builtins: [], description: '', ...release })
  }

  async attestBuild(options: {
    readonly drvRef: string
    readonly outputRef: string
    readonly runtime: string
    readonly signer?: string
    readonly privateKey?: SigningPrivateKey
  }): Promise<{ readonly attestation: SignedClaim<'build'>; readonly operation: LogOperation }> {
    const attestation = await signClaim<'build'>(
      { kind: 'build', drvRef: options.drvRef, outputRef: options.outputRef, runtime: options.runtime },
      options.signer ?? this.session.publicKeyHex,
      options.privateKey ?? await importSigningPrivateKey(this.session.identity.signingSeed, false),
    )
    const operation = await this.submit('attest', { attestation })
    return { attestation, operation }
  }

  async attestAudit(options: {
    readonly pkgRef: string
    readonly drvRef?: string
    readonly verdict: 'approved' | 'revoked'
    readonly notes?: string
    readonly signer?: string
    readonly privateKey?: SigningPrivateKey
  }): Promise<{ readonly attestation: SignedClaim<'audit'>; readonly operation: LogOperation }> {
    const attestation = await signClaim<'audit'>(
      {
        kind: 'audit',
        outputRef: options.pkgRef,
        ...(options.drvRef === undefined ? {} : { drvRef: options.drvRef }),
        verdict: options.verdict,
        ...(options.notes === undefined ? {} : { notes: options.notes }),
      },
      options.signer ?? this.session.publicKeyHex,
      options.privateKey ?? await importSigningPrivateKey(this.session.identity.signingSeed, false),
    )
    const operation = await this.submit('attest', { attestation })
    return { attestation, operation }
  }

  async search(q: string, limit = 25): Promise<readonly RegistryPackageMatch[]> {
    return this.query('search', { q, limit })
  }

  /** Page all releases in registry order. Apply range semantics locally and resolve the selected pin for attestations. */
  async versions(name: string): Promise<readonly RegistryVersion[]> {
    const versions: RegistryVersion[] = []
    const seen = new Set<string>()
    let after = ''
    for (;;) {
      const value = await this.query<unknown>('versions', { name, after, limit: 100 })
      if (!Array.isArray(value) || value.length > 100) throw new Error('REGISTRY_VERSIONS_INVALID')
      for (const row of value as readonly RegistryVersion[]) {
        if (row?.name !== name || typeof row.version !== 'string' || !row.version || seen.has(row.version) ||
            typeof row.pkgRef !== 'string' || typeof row.revoked !== 'boolean') throw new Error('REGISTRY_VERSIONS_INVALID')
        seen.add(row.version)
        versions.push(row)
        after = row.version
      }
      if (value.length < 100) return versions
    }
  }

  async resolve(name: string, version?: string): Promise<RegistryResolvedPackage | null> {
    return this.query('resolve', { name, ...(version === undefined ? {} : { version }) })
  }

  async resolveByHash(pkgRef: string): Promise<JsonValue> {
    return this.query('resolveByHash', { pkgRef })
  }

  /** Verify requested signatures against explicit trust lists before binding one destination topic. */
  async installInto(
    targetSession: LogApplicationSession,
    options: {
      readonly name: string
      readonly version?: string
      readonly topic?: string
      readonly domain?: string
      readonly exportName?: string
      readonly config?: JsonValue
      readonly minBuildAttestations?: number
      readonly requireAudit?: boolean
      readonly trustedBuilders?: readonly string[]
      readonly trustedAuditors?: readonly string[]
    },
  ): Promise<RegistryResolvedPackage> {
    const resolved = await this.resolve(options.name, options.version)
    if (resolved === null) throw new Error(`REGISTRY_PACKAGE_NOT_FOUND:${options.name}`)
    if (resolved.revoked) throw new Error(`REGISTRY_PACKAGE_REVOKED:${options.name}@${resolved.version}`)

    if (options.minBuildAttestations !== undefined && (!Number.isSafeInteger(options.minBuildAttestations) || options.minBuildAttestations < 1)) {
      throw new Error('REGISTRY_MIN_BUILD_ATTESTATIONS_INVALID')
    }
    const buildSigners = new Set<string>()
    const auditSigners = new Set<string>()
    for (const a of resolved.attestations) {
      if (a.kind === 'build' && a.drvRef !== null && a.runtime !== null) {
        const signed: SignedClaim = {
          payload: {
            format: CLAIM_FORMAT,
            kind: 'build',
            drvRef: a.drvRef,
            outputRef: resolved.pkgRef,
            runtime: a.runtime,
          },
          signer: a.signer,
          signature: a.signature,
        }
        if (a.drvRef === resolved.drvRef && verifyClaim(signed, 'build')) {
          if (options.trustedBuilders?.includes(a.signer) === true) {
            buildSigners.add(a.signer)
          }
        }
      } else if (a.kind === 'audit' && (a.verdict === 'approved' || a.verdict === 'revoked')) {
        const signed: SignedClaim = {
          payload: {
            format: CLAIM_FORMAT,
            kind: 'audit',
            outputRef: resolved.pkgRef,
            ...(a.drvRef === null ? {} : { drvRef: a.drvRef }),
            verdict: a.verdict,
            ...(a.notes === null ? {} : { notes: a.notes }),
          },
          signer: a.signer,
          signature: a.signature,
        }
        if (a.drvRef !== null && a.drvRef !== resolved.drvRef) continue
        if (!verifyClaim(signed, 'audit')) continue
        const trusted = options.trustedAuditors?.includes(a.signer) === true
        if (a.verdict === 'revoked' && (trusted || options.trustedBuilders?.includes(a.signer) === true)) {
          throw new Error(`REGISTRY_PACKAGE_REVOKED_BY_AUDITOR:${resolved.pkgRef}:${a.signer}`)
        }
        if (trusted && a.verdict === 'approved') auditSigners.add(a.signer)
      }
    }

    if (options.minBuildAttestations !== undefined && buildSigners.size < options.minBuildAttestations) {
      throw new Error(`REGISTRY_BUILD_ATTESTATIONS_INSUFFICIENT:${buildSigners.size}<${options.minBuildAttestations}`)
    }
    if (options.requireAudit === true && auditSigners.size < 1) {
      throw new Error(`REGISTRY_AUDIT_REQUIRED:${resolved.pkgRef}`)
    }

    const pkgHash = parseCasRef(resolved.pkgRef)
    const limits = { maxNodes: 4096, maxBytes: 32 * 1024 * 1024 }
    await this.session.session.fetchContent([pkgHash], { ...limits, maxRoots: 1, maxEdges: 65536 })
    const nodes = await this.session.cas.collectSubgraph([pkgHash], { allowedPartition: 'public', ...limits })
    await targetSession.cas.putManyVerified(nodes)
    const imports = await registryImports(targetSession.cas)
    await targetSession.bindTopic({
      topic: options.topic ?? resolved.name,
      module: resolved.pkgRef,
      imports,
      ...(options.domain === undefined ? {} : { domain: options.domain }),
      ...(options.exportName === undefined ? {} : { exportName: options.exportName }),
      ...(options.config === undefined ? {} : { config: options.config }),
    })
    return resolved
  }
}
