/**
 * Content and CAS surface of an `ApplicationSession`: raw CAS reads and exports for peers,
 * pulling missing subgraphs from untrusted HTTP CAS mirrors, `$publications` releases,
 * `chronolog-pkg/v1` package installs and `chronolog-drv/v1` derivations. Blob storage itself is
 * `ApplicationContent` (content.ts); this module wires it to the log.
 */
import { equalBytes, utf8 } from '@chronolog/canonical'
import {
  casRef,
  computeBlobDagHash,
  encodeTreeNode,
  parseCasRef,
  putPackageDag,
  tryParseCasRef,
  type BytesStore,
  type CasPartition,
  type CasPublication,
  type ContentAddressedStore,
  type PutPackageInput,
} from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { check } from '@chronolog/authority'
import {
  evaluateDerivation,
  type DerivationMemoCache,
  type DerivationEvalResult,
  type QuickJsSandbox,
  type WasiDerivationRunner,
} from '@chronolog/materializer'
import { createCasMirrorClient } from './cas-mirror.js'
import type { ApplicationContent } from './content.js'
import { opFields } from './key-groups.js'
import type { ApplicationOperation, ApplicationSubmission } from './operation.js'
import type { SessionCasNode } from './session-model.js'
import { standardModuleHashes } from './standard-modules.js'
import { holdOwnedRead, retainDeclaredInputs } from './cas-ownership.js'

type OpOptions = { readonly operationId?: string; readonly authorTimestampMs?: bigint }
const isHash = (value: string): boolean => /^[0-9a-f]{64}$/u.test(value)
function declaredRoots(value: JsonValue): string[] {
  const roots = new Set<string>(), pending = [value]
  while (pending.length > 0) {
    const item = pending.pop()!
    if (typeof item === 'string') {
      const hash = tryParseCasRef(item) ?? item
      if (isHash(hash)) roots.add(hash)
    } else if (item !== null && typeof item === 'object') pending.push(...Object.values(item))
  }
  return [...roots]
}

export interface SessionContentOptions {
  readonly cas: ContentAddressedStore
  readonly logId: string
  readonly store: BytesStore
  /** Store key prefix of the log (`v2/<logId>`). */
  readonly prefix: string
  readonly privateLog: boolean
  readonly casMirrors: readonly string[]
  readonly content: ApplicationContent
  readonly isSelfReader: () => boolean
  readonly topic: (name: string) => JsonValue | null
  readonly sandbox: () => QuickJsSandbox
  readonly submit: (input: ApplicationSubmission) => Promise<ApplicationOperation>
}

export class SessionContent {
  readonly #o: SessionContentOptions
  readonly #mirrorAttempted = new Set<string>()

  constructor(options: SessionContentOptions) { this.#o = options }

  /** Producers keep intermediate nodes until the awaited signed input owns their declared roots. */
  async #publishing<T>(roots: readonly string[], work: (cas: ContentAddressedStore) => Promise<T>): Promise<T> {
    const publication = await this.#o.cas.beginPublication(roots)
    try {
      const value = await work(publication.cas)
      await publication.finish()
      return value
    } finally { await publication.abort() }
  }

  get hasMirrors(): boolean { return this.#o.casMirrors.length > 0 }

  async readCasPayload(hash: string, partition: CasPartition | 'any' = 'any'): Promise<{
    readonly hash: string
    readonly payload: Uint8Array
    readonly links: readonly string[]
  } | null> {
    const node = await this.#o.cas.get(hash, partition)
    if (node === null) return null
    return { hash, payload: node.bytes.slice(), links: [...node.links] }
  }

  /** Every known CAS node of the given partitions (skipping the audited standard modules when asked). */
  async exportKnown(partitions: readonly CasPartition[], options: { readonly skipStandard?: boolean } = {}): Promise<SessionCasNode[]> {
    const out: SessionCasNode[] = []
    const standard = options.skipStandard === true ? standardModuleHashes() : null
    await this.#o.cas.indexAll()
    for (const partition of partitions) {
      for (const hash of this.#o.cas.listKnownHashes(partition)) {
        if (standard?.has(hash)) continue // every replica and host seeds the audited standard modules itself
        const raw = await this.#o.cas.getRaw(hash, partition)
        if (raw !== null) out.push({ hash, bytes: raw, partition })
      }
    }
    return out
  }

  /** Nodes reachable from `roots` (standard modules excluded), each with the partition it is held in. */
  async exportReachable(roots: Iterable<string>): Promise<SessionCasNode[]> {
    const stdHashes = standardModuleHashes()
    const out: SessionCasNode[] = []
    for (const hash of await this.#o.cas.reachable(roots)) {
      if (stdHashes.has(hash)) continue
      const pubRaw = await this.#o.cas.getRaw(hash, 'public')
      if (pubRaw !== null) { out.push({ hash, bytes: pubRaw, partition: 'public' }); continue }
      const privRaw = await this.#o.cas.getRaw(hash, 'private')
      if (privRaw !== null) out.push({ hash, bytes: privRaw, partition: 'private' })
    }
    return out
  }

  /** CAS nodes by hash for an on-demand peer pull; walks explicit CasNode.links when subgraph=true. */
  async exportCasNodes(
    hashes: readonly string[],
    includePrivate: boolean,
    options: { readonly subgraph?: boolean; readonly maxNodes?: number; readonly maxBytes?: number } = {},
  ): Promise<SessionCasNode[]> {
    if (options.subgraph === true) {
      const sub = await this.#o.cas.collectSubgraph(hashes, {
        allowedPartition: includePrivate ? 'any' : 'public',
        ...(options.maxNodes === undefined ? {} : { maxNodes: options.maxNodes }),
        ...(options.maxBytes === undefined ? {} : { maxBytes: options.maxBytes }),
      })
      return [...sub]
    }
    const out: SessionCasNode[] = []
    for (const hash of hashes) {
      for (const partition of includePrivate ? ['public', 'private'] as const : ['public'] as const) {
        const raw = await this.#o.cas.getRaw(hash, partition)
        if (raw !== null) { out.push({ hash, bytes: raw, partition }); break }
      }
    }
    return out
  }

  /** Fetch missing public CAS subgraphs from configured untrusted HTTP CAS mirrors (each hash tried once). */
  async pullMissingFromMirrors(missing: readonly string[]): Promise<number> {
    if (this.#o.casMirrors.length === 0) return 0
    const cas = this.#o.cas
    let addedTotal = 0
    for (const hash of missing) {
      if (this.#mirrorAttempted.has(hash) || cas.hasSync(hash, 'public')) continue
      this.#mirrorAttempted.add(hash)
      for (const mirror of this.#o.casMirrors) {
        try {
          const nodes = await createCasMirrorClient(mirror).fetchSubgraph(hash, { maxNodes: 256, maxBytes: 8 * 1024 * 1024 })
          if (nodes.length === 0) continue
          addedTotal += await this.#publishing([hash], async scoped => {
            const added = await scoped.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
            check(scoped.hasSync(hash, 'public'), 'CAS_MIRROR_ROOT_MISSING')
            await retainDeclaredInputs(cas, this.#o.logId, [hash])
            return added
          })
          if (cas.hasSync(hash, 'public')) break
        } catch { /* try next mirror */ }
      }
    }
    return addedTotal
  }

  async publishRelease(options: {
    readonly entry: string
    readonly files: readonly { readonly path: string; readonly bytes?: Uint8Array; readonly hash?: string; readonly size?: number; readonly type: string }[]
    readonly includeTreeRoot?: boolean
    readonly expectedRevision?: number
  } & OpOptions): Promise<ApplicationOperation> {
    return this.#publishing(options.files.flatMap(file => file.hash !== undefined && isHash(file.hash) ? [file.hash] : []), async cas => {
      const descriptors: { readonly path: string; readonly hash: string; readonly size: number; readonly type: string }[] = []
      const treeEntries: Record<string, string> = {}
      for (const f of options.files) {
        let hash = f.hash
        let size = f.size
        if (f.bytes !== undefined) {
          const computedHash = computeBlobDagHash(f.bytes)
          if (hash !== undefined) check(hash === computedHash, 'PUBLICATION_FILE_HASH_MISMATCH')
          hash = computedHash
          size = f.bytes.length
          if (this.#o.isSelfReader()) await this.#o.content.put(f.bytes, { visibility: 'public' })
        }
        check(hash !== undefined && size !== undefined, 'PUBLICATION_FILE_INVALID')
        descriptors.push({ path: f.path, hash, size, type: f.type })
        treeEntries[f.path] = casRef(hash)
      }
      let treeRoot: string | undefined
      if (options.includeTreeRoot !== false && descriptors.length > 0) {
        const encodedTree = encodeTreeNode({ format: 'chronolog-tree/v1', entries: treeEntries })
        treeRoot = casRef(await cas.put(encodedTree.bytes, encodedTree.links, 'public'))
      }
      return this.#o.submit({
        visibility: 'public',
        awaitMaterialized: true,
        ...opFields(options),
        updates: [{
          topic: '$publications',
          input: {
            action: 'publish',
            entry: options.entry,
            files: descriptors as unknown as JsonValue,
            ...(treeRoot === undefined ? {} : { treeRoot }),
            ...(options.expectedRevision === undefined ? {} : { expectedRevision: options.expectedRevision }),
          },
        }],
      })
    })
  }

  async rollbackRelease(options: { readonly revision?: number; readonly opId?: string } & OpOptions): Promise<ApplicationOperation> {
    check(options.revision !== undefined || options.opId !== undefined, 'PUBLICATION_ROLLBACK_TARGET_REQUIRED')
    return this.#o.submit({
      visibility: 'public',
      awaitMaterialized: true,
      ...opFields(options),
      updates: [{
        topic: '$publications',
        input: {
          action: 'rollback',
          ...(options.revision === undefined ? {} : { revision: options.revision }),
          ...(options.opId === undefined ? {} : { opId: options.opId }),
        },
      }],
    })
  }

  async updateReducers(options: {
    readonly imports?: Readonly<Record<string, string | null>>
    readonly topics?: Readonly<Record<string, JsonValue>>
  } & OpOptions): Promise<ApplicationOperation> {
    return this.#publishing([...declaredRoots(options.topics ?? {}), ...Object.values(options.imports ?? {}).flatMap(value => value === null ? [] : declaredRoots(value))], async cas => {
      const pinnedImports: Record<string, JsonValue> = {}
      for (const [spec, val] of Object.entries(options.imports ?? {})) {
        pinnedImports[spec] = val === null || val.startsWith('cas:sha256-') ? val : `cas:sha256-${await cas.put(utf8(val), [], 'public')}`
      }
      return this.#o.submit({
        visibility: 'public',
        awaitMaterialized: true,
        ...opFields(options),
        updates: [{
          topic: '$reducers',
          input: {
            ...(Object.keys(pinnedImports).length > 0 ? { imports: pinnedImports } : {}),
            ...(options.topics !== undefined ? { topics: options.topics as JsonValue } : {}),
          },
        }],
      })
    })
  }

  async installPackage(
    pkg:
      | string
      | (PutPackageInput & { readonly partition?: CasPartition })
      | { readonly ref: string; readonly casNodes: readonly SessionCasNode[] },
    options: {
      readonly alias: string
      readonly topics?: Readonly<Record<string, { readonly export?: string; readonly config?: JsonValue }>>
      readonly partition?: CasPartition
      readonly attestations?: readonly JsonValue[]
    } & OpOptions,
  ): Promise<{ readonly pkgRef: string; readonly operation: ApplicationOperation }> {
    return this.#publishing(typeof pkg === 'string' ? declaredRoots(pkg) : 'ref' in pkg ? declaredRoots(pkg.ref) : [], async cas => {
      let pkgRef: string
      if (typeof pkg === 'string') {
        pkgRef = casRef(tryParseCasRef(pkg) ?? pkg)
      } else if ('casNodes' in pkg && 'ref' in pkg) {
        if (pkg.casNodes.length > 0) await cas.putManyVerified(pkg.casNodes)
        pkgRef = casRef(parseCasRef(pkg.ref))
      } else {
        const partition: CasPartition = (options.partition ?? pkg.partition) === 'private' && this.#o.privateLog ? 'private' : 'public'
        pkgRef = (await putPackageDag(cas, pkg, partition)).ref
      }
      const topicUpdates: Record<string, JsonValue> = {}
      for (const [topicName, binding] of Object.entries(options.topics ?? {})) {
        topicUpdates[topicName] = {
          module: options.alias,
          ...(binding.export === undefined ? {} : { export: binding.export }),
          ...(binding.config === undefined ? {} : { config: binding.config }),
        }
      }
      const payload: Record<string, JsonValue> = {
        imports: { [options.alias]: pkgRef },
        ...(Object.keys(topicUpdates).length > 0 ? { topics: topicUpdates } : {}),
        ...(options.attestations !== undefined ? { attestations: options.attestations } : {}),
      }
      const operation = await this.#o.submit({
        visibility: 'public',
        awaitMaterialized: true,
        ...opFields(options),
        updates: [{ topic: '$reducers', input: payload }],
      })
      return { pkgRef, operation }
    })
  }

  async #publishDerivation(publication: CasPublication, drvHash: string, outputHash: string, expected: Uint8Array | null): Promise<void> {
    const key = `${this.#o.prefix}/drv-memo/${drvHash}`, value = utf8(outputHash)
    for (let attempt = 0; attempt < 32; attempt++) {
      const revision = this.#o.cas.retention.supported ? await this.#o.cas.retention.revision() : undefined
      const current = await this.#o.store.get(key)
      const unchanged = expected === null ? current === null : current !== null && equalBytes(expected, current)
      if (!unchanged && (current === null || !equalBytes(current, value))) {
        // A sibling published a newer memo. Preserve that exact pointer while retaining this
        // explicitly returned artifact; temporary evaluation nodes remain collectible.
        await retainDeclaredInputs(this.#o.cas, this.#o.logId, [drvHash, outputHash])
        await publication.finish()
        return
      }
      if (await publication.finish({
        owners: [{ owner: `record/${key}`, roots: [drvHash, outputHash], mode: 'replace' }],
        writes: [{ key, value }],
      }, revision === undefined ? undefined : { revision })) return
    }
    throw new Error('SESSION_RETENTION_CONTENTION')
  }

  /**
   * Evaluate (or retrieve from the local memo or a trusted `$builders` derivation mirror) a
   * content-addressed `chronolog-drv/v1` derivation.
   */
  async evaluateDerivation(
    drvRefOrHash: string,
    options: {
      readonly partition?: CasPartition
      readonly skipMemo?: boolean
      readonly skipMirror?: boolean
      readonly mirrors?: readonly string[]
      readonly trustedBuilders?: readonly string[]
      readonly threshold?: number
      readonly wasiRunners?: Readonly<Record<string, WasiDerivationRunner>>
    } = {},
  ): Promise<DerivationEvalResult & { readonly attestedBy?: readonly string[] }> {
    const drvHash = tryParseCasRef(drvRefOrHash) ?? drvRefOrHash
    if (!isHash(drvHash)) throw new Error(`DRV_HASH_INVALID:${drvRefOrHash}`)
    const held = await holdOwnedRead(this.#o.cas, 'derivation-memo', async () => {
      const raw = await this.#o.store.get(`${this.#o.prefix}/drv-memo/${drvHash}`)
      const decoded = raw === null ? null : new TextDecoder().decode(raw)
      const output = decoded !== null && isHash(decoded) ? decoded : null
      return { value: { raw, output }, roots: output === null ? [drvHash] : [drvHash, output] }
    })
    let publication: CasPublication | undefined
    try {
      publication = await this.#o.cas.beginPublication([drvHash])
      const cas = publication.cas
      // The evaluator's memo write is published with its output roots after the entire build.
      const memo: DerivationMemoCache = {
        get: async hash => hash === drvHash ? held.value.output : null,
        set: async (hash, output) => { check(hash === drvHash && isHash(output), 'DERIVATION_MEMO_INVALID') },
      }
      const partition: CasPartition = options.partition ?? 'public'
      if (!options.skipMirror && partition === 'public') {
        const buildersTopic = this.#o.topic('$builders') as { readonly builders?: readonly string[]; readonly threshold?: number } | null
        const trustedBuilders = options.trustedBuilders ?? buildersTopic?.builders ?? []
        const threshold = options.threshold ?? buildersTopic?.threshold ?? 1
        const mirrorUrls = options.mirrors ?? this.#o.casMirrors
        if (trustedBuilders.length > 0 && mirrorUrls.length > 0 && /^[0-9a-f]{64}$/u.test(drvHash)) {
          for (const mirror of mirrorUrls) {
            let result: (DerivationEvalResult & { readonly attestedBy: readonly string[] }) | undefined
            try {
              const client = createCasMirrorClient(mirror)
              const { trusted } = await client.fetchDerivationAttestations(drvHash, { trustedBuilders, threshold })
              if (trusted === null) continue
              const nodes = await client.fetchSubgraph(trusted.outputHash, { maxNodes: 512, maxBytes: 16 * 1024 * 1024 })
              if (nodes.length === 0) continue
              await cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
              if (cas.hasSync(trusted.outputHash, 'public')) {
                result = {
                  drvHash,
                  drvRef: casRef(drvHash),
                  outputHash: trusted.outputHash,
                  outputRef: trusted.outputRef,
                  fromCache: true,
                  attestedBy: trusted.signers,
                }
              }
            } catch { /* fall through to next mirror or local execution */ }
            if (result !== undefined) {
              await this.#publishDerivation(publication, drvHash, result.outputHash, held.value.raw)
              return result
            }
          }
        }
      }
      const result = await evaluateDerivation({
        drvRefOrHash,
        cas,
        sandbox: this.#o.sandbox(),
        memo,
        ...(options.partition === undefined ? {} : { partition: options.partition }),
        ...(options.skipMemo === undefined ? {} : { skipMemo: options.skipMemo }),
        ...(options.wasiRunners === undefined ? {} : { wasiRunners: options.wasiRunners }),
      })
      await this.#publishDerivation(publication, drvHash, result.outputHash, held.value.raw)
      return result
    } finally {
      try { await publication?.abort() } finally { await held.release() }
    }
  }
}
