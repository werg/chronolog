/**
 * Content and CAS surface of an `ApplicationSession`: raw CAS reads and exports for peers,
 * pulling missing subgraphs from untrusted HTTP CAS mirrors, `$publications` releases,
 * `chronolog-pkg/v1` package installs and `chronolog-drv/v2` derivations. Blob storage itself is
 * `ApplicationContent` (content.ts); this module wires it to the log.
 */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  casRef,
  computeBlobDagHash,
  decodeDerivationNode,
  encodeTreeNode,
  parseCasRef,
  putPackageDag,
  tryParseCasRef,
  type BytesStore,
  type CasPartition,
  type ContentAddressedStore,
  type PutPackageInput,
} from '@chronolog/records'
import { DEFAULT_KEY_GROUP, privateReducersTopic, type JsonValue } from '@chronolog/protocol'
import { check } from '@chronolog/authority'
import {
  createBytesStoreDerivationMemo,
  evaluateDerivation,
  type DerivationSaltKeys,
  type DerivationEvalResult,
  type ReducerSandbox,
  type WasiDerivationRunner,
} from '@chronolog/materializer'
import { createCasMirrorClient } from './cas-mirror.js'
import type { ApplicationContent } from './content.js'
import type { DerivationTrust } from './derivation-trust.js'
import { opFields } from './key-groups.js'
import type { ApplicationOperation, ApplicationSubmission } from './operation.js'
import type { SessionCasNode } from './session-model.js'
import { standardModuleHashes } from './standard-modules.js'

type OpOptions = { readonly operationId?: string; readonly authorTimestampMs?: bigint }

/** Deterministic hash-based sampling in `[0, 1)` matching `sampleRate`. */
export function shouldSampleHash(hexHash: string, sampleRate: number): boolean {
  if (sampleRate >= 1) return true
  if (sampleRate <= 0) return false
  const prefix = Number.parseInt(hexHash.slice(0, 8), 16)
  return Number.isFinite(prefix) && (prefix / 0x1_0000_0000) < sampleRate
}

export interface SessionContentOptions {
  readonly cas: ContentAddressedStore
  readonly store: BytesStore
  /** Store key prefix of the log (`v2/<logId>`). */
  readonly prefix: string
  readonly privateLog: boolean
  readonly casMirrors: readonly string[]
  readonly content: ApplicationContent
  readonly isSelfReader: () => boolean
  readonly topic: (name: string) => JsonValue | null
  readonly sandbox: () => ReducerSandbox
  readonly submit: (input: ApplicationSubmission) => Promise<ApplicationOperation>
  /** Client derivation verification trust (`trust` / `sample` / `full`, faults, local distrust). */
  readonly derivations?: () => DerivationTrust
}

export class SessionContent {
  readonly #o: SessionContentOptions
  readonly #mirrorAttempted = new Set<string>()

  constructor(options: SessionContentOptions) { this.#o = options }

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
          addedTotal += await cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
          if (cas.hasSync(hash, 'public')) break
        } catch { /* try next mirror */ }
      }
    }
    return addedTotal
  }

  /**
   * Publish a release. Each file is named by the SHA-256 of its bytes (`hash`: what a host
   * stores and serves it under and every HTTP reader verifies), and the release as a whole by
   * `treeRoot`, the chronolog-tree/v1 of the same bytes' CAS blobs (how peers and CAS mirrors
   * address it). Files given as bytes are stored as public CAS blobs and the tree computed from
   * them; a release naming some file by hash only must pass the `treeRoot` its publisher signed
   * over the bytes (the publications reducer refuses a release without one).
   */
  async publishRelease(options: {
    readonly entry: string
    readonly files: readonly { readonly path: string; readonly bytes?: Uint8Array; readonly hash?: string; readonly size?: number; readonly type: string }[]
    /** The files' chronolog-tree/v1 (required unless every file is given as bytes; checked when it is). */
    readonly treeRoot?: string
    readonly expectedRevision?: number
    /** The `$publications` branch (default: the default branch). */
    readonly branch?: string
  } & OpOptions): Promise<ApplicationOperation> {
    const descriptors: { readonly path: string; readonly hash: string; readonly size: number; readonly type: string }[] = []
    const treeEntries: Record<string, string> = {}
    let complete = true
    for (const f of options.files) {
      let hash = f.hash
      let size = f.size
      if (f.bytes !== undefined) {
        const computedHash = bytesToHex(sha256Sync(f.bytes))
        if (hash !== undefined) check(hash === computedHash, 'PUBLICATION_FILE_HASH_MISMATCH')
        hash = computedHash
        size = f.bytes.length
        treeEntries[f.path] = casRef(computeBlobDagHash(f.bytes))
        if (this.#o.isSelfReader()) await this.#o.content.put(f.bytes, { visibility: 'public' })
      } else {
        complete = false
      }
      check(hash !== undefined && size !== undefined, 'PUBLICATION_FILE_INVALID')
      descriptors.push({ path: f.path, hash, size, type: f.type })
    }
    let treeRoot = options.treeRoot
    if (complete && descriptors.length > 0) {
      const encodedTree = encodeTreeNode({ format: 'chronolog-tree/v1', entries: treeEntries })
      const computed = casRef(await this.#o.cas.put(encodedTree.bytes, encodedTree.links, 'public'))
      check(treeRoot === undefined || treeRoot === computed, 'PUBLICATION_TREE_ROOT_MISMATCH')
      treeRoot = computed
    }
    check(typeof treeRoot === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(treeRoot), 'PUBLICATION_TREE_ROOT_REQUIRED')
    return this.#o.submit({
      visibility: 'public',
      awaitMaterialized: true,
      ...opFields(options),
      updates: [{
        topic: '$publications',
        input: {
          action: 'publish',
          ...(options.branch === undefined ? {} : { branch: options.branch }),
          entry: options.entry,
          files: descriptors as unknown as JsonValue,
          treeRoot,
          ...(options.expectedRevision === undefined ? {} : { expectedRevision: options.expectedRevision }),
        },
      }],
    })
  }

  async rollbackRelease(options: { readonly revision?: number; readonly opId?: string; readonly branch?: string } & OpOptions): Promise<ApplicationOperation> {
    check(options.revision !== undefined || options.opId !== undefined, 'PUBLICATION_ROLLBACK_TARGET_REQUIRED')
    return this.#o.submit({
      visibility: 'public',
      awaitMaterialized: true,
      ...opFields(options),
      updates: [{
        topic: '$publications',
        input: {
          action: 'rollback',
          ...(options.branch === undefined ? {} : { branch: options.branch }),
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
    const pinnedImports: Record<string, JsonValue> = {}
    for (const [spec, val] of Object.entries(options.imports ?? {})) {
      pinnedImports[spec] = val === null || val.startsWith('cas:sha256-') ? val : `cas:sha256-${await this.#o.cas.put(utf8(val), [], 'public')}`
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
  }

  /**
   * Update encrypted application reducers in `chronolog.reducers.<group>` (private logs).
   * Raw UTF-8 module sources passed in `imports` are hashed, stored in `'private'` CAS, and carried
   * inline as verified `modules` inside the encrypted operation so cold peers syncing only through
   * a blind mailbox can replay without any peer online.
   */
  async updatePrivateReducers(options: {
    readonly group?: string
    readonly imports?: Readonly<Record<string, string | null>>
    readonly topics?: Readonly<Record<string, JsonValue>>
    readonly casNodes?: readonly { readonly hash: string; readonly bytes: string; readonly links?: readonly string[] }[]
  } & OpOptions): Promise<ApplicationOperation> {
    const group = options.group ?? DEFAULT_KEY_GROUP
    const pinnedImports: Record<string, JsonValue> = {}
    const modules: Record<string, string> = {}
    for (const [spec, val] of Object.entries(options.imports ?? {})) {
      if (val === null || val.startsWith('cas:sha256-')) {
        pinnedImports[spec] = val
      } else {
        const hash = await this.#o.cas.put(utf8(val), [], 'private')
        const ref = `cas:sha256-${hash}`
        pinnedImports[spec] = ref
        modules[ref] = val
      }
    }
    return this.#o.submit({
      awaitMaterialized: true,
      ...opFields(options),
      updates: [{
        topic: privateReducersTopic(group),
        input: {
          ...(Object.keys(pinnedImports).length > 0 ? { imports: pinnedImports } : {}),
          ...(options.topics !== undefined ? { topics: options.topics as JsonValue } : {}),
          ...(Object.keys(modules).length > 0 ? { modules } : {}),
          ...(options.casNodes !== undefined && options.casNodes.length > 0 ? { casNodes: options.casNodes as unknown as JsonValue } : {}),
        },
      }],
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
    let pkgRef: string
    if (typeof pkg === 'string') {
      pkgRef = casRef(tryParseCasRef(pkg) ?? pkg)
    } else if ('casNodes' in pkg && 'ref' in pkg) {
      if (pkg.casNodes.length > 0) await this.#o.cas.putManyVerified(pkg.casNodes)
      pkgRef = casRef(parseCasRef(pkg.ref))
    } else {
      const partition: CasPartition = (options.partition ?? pkg.partition) === 'private' && this.#o.privateLog ? 'private' : 'public'
      pkgRef = (await putPackageDag(this.#o.cas, pkg, partition)).ref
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
  }

  /**
   * Evaluate (or retrieve from the local memo or a trusted `$builders` derivation mirror) a
   * content-addressed `chronolog-drv/v2` derivation.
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
      /** Epoch keys that open salted private inputs (e.g. `(group, epoch) => session.epochKey(epoch, group)`). */
      readonly saltKeys?: DerivationSaltKeys
    } = {},
  ): Promise<DerivationEvalResult & { readonly attestedBy?: readonly string[] }> {
    const cas = this.#o.cas
    const memo = createBytesStoreDerivationMemo(this.#o.store, `${this.#o.prefix}/drv-memo/`)
    const drvHash = tryParseCasRef(drvRefOrHash) ?? drvRefOrHash
    const partition: CasPartition = options.partition ?? 'public'
    const trust = this.#o.derivations?.()
    let forceRecompute = trust?.mode === 'full' || (trust?.mode === 'sample' && shouldSampleHash(drvHash, trust.sampleRate))
    if (!forceRecompute && trust !== undefined && /^[0-9a-f]{64}$/u.test(drvHash)) {
      const drvNode = await cas.get(drvHash, partition)
      if (drvNode !== null) {
        try {
          const drv = decodeDerivationNode(drvNode.bytes)
          if (Object.hasOwn(trust.faults(), drv.fn)) forceRecompute = true
        } catch { /* let evaluateDerivation handle decode */ }
      }
    }
    if (!options.skipMirror && !forceRecompute && partition === 'public') {
      const buildersTopic = this.#o.topic('$builders') as { readonly builders?: readonly string[]; readonly threshold?: number; readonly distrusted?: Readonly<Record<string, unknown>> } | null
      // Any builder sanctioned on-log OR locally distrusted never vouches for an output again.
      const sanctioned = buildersTopic?.distrusted ?? {}
      const trustedBuilders = (options.trustedBuilders ?? buildersTopic?.builders ?? []).filter(
        pk => !Object.hasOwn(sanctioned, pk) && trust?.isDistrusted(pk) !== true,
      )
      const threshold = options.threshold ?? buildersTopic?.threshold ?? 1
      const mirrorUrls = options.mirrors ?? this.#o.casMirrors
      if (trustedBuilders.length > 0 && mirrorUrls.length > 0 && /^[0-9a-f]{64}$/u.test(drvHash)) {
        for (const mirror of mirrorUrls) {
          try {
            const client = createCasMirrorClient(mirror)
            const { trusted } = await client.fetchDerivationAttestations(drvHash, { trustedBuilders, threshold })
            if (trusted === null) continue
            const nodes = await client.fetchSubgraph(trusted.outputHash, { maxNodes: 512, maxBytes: 16 * 1024 * 1024 })
            if (nodes.length === 0) continue
            await cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
            // Claim-trusted, not recomputed: never written to the recomputation memo.
            if (cas.hasSync(trusted.outputHash, 'public')) {
              return {
                drvHash,
                drvRef: casRef(drvHash),
                outputHash: trusted.outputHash,
                outputRef: trusted.outputRef,
                fromCache: true,
                attestedBy: trusted.signers,
              }
            }
          } catch { /* fall through to next mirror or local execution */ }
        }
      }
    }
    return evaluateDerivation({
      drvRefOrHash,
      cas,
      sandbox: this.#o.sandbox(),
      memo,
      ...(options.partition === undefined ? {} : { partition: options.partition }),
      ...(options.skipMemo === undefined ? {} : { skipMemo: options.skipMemo }),
      ...(options.wasiRunners === undefined ? {} : { wasiRunners: options.wasiRunners }),
      ...(options.saltKeys === undefined ? {} : { saltKeys: options.saltKeys }),
    })
  }
}
