import type { PackedCasNode } from './packer.js'
import type { LogOperation, LogApplicationSession } from '@chronolog/peer-session'
import { principalOf } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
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
    /** The id of whoever said it. */
    readonly signer: string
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

  /** Say that this device built `drvRef` and got the package `outputRef`. */
  attestBuild({ drvRef, outputRef, runtime }: { readonly drvRef: string; readonly outputRef: string; readonly runtime: string }): Promise<LogOperation> {
    return this.submit('attest', { kind: 'build', drvRef, outputRef, runtime })
  }

  /** Say what the member of this device thinks of a package. */
  attestAudit({ pkgRef, ...said }: { readonly pkgRef: string; readonly drvRef?: string; readonly verdict: 'approved' | 'revoked'; readonly notes?: string }): Promise<LogOperation> {
    return this.submit('attest', { kind: 'audit', outputRef: pkgRef, ...said })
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

  /** Bind a package to a topic of another log, if enough of those that `trustedBuilders` and `trustedAuditors` name (by key or id) said what is asked. */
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
    const builders = new Set(options.trustedBuilders?.map(principalOf)), auditors = new Set(options.trustedAuditors?.map(principalOf))
    const buildSigners = new Set<string>()
    const auditSigners = new Set<string>()
    for (const { kind, signer, drvRef, verdict } of resolved.attestations) {
      const id = principalOf(signer)
      if (kind === 'build') {
        if (builders.has(id) && drvRef !== null && drvRef === resolved.drvRef) buildSigners.add(id)
      } else if (drvRef === null || drvRef === resolved.drvRef) {
        if (verdict === 'revoked' && (auditors.has(id) || builders.has(id))) throw new Error(`REGISTRY_PACKAGE_REVOKED_BY_AUDITOR:${resolved.pkgRef}:${id}`)
        if (verdict === 'approved' && auditors.has(id)) auditSigners.add(id)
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
