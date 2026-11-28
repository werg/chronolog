import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import {
  hpkeOpenBase,
  hpkeSealBase,
  KEY_BOX_SUITE_X25519,
  KEY_BOX_SUITE_XWING,
  xwingOpenBase,
  xwingSealBase,
  type KeyBoxSuite,
} from '@chronolog/crypto'
import {
  computeCasHash,
  ContentAddressedStore,
  MemoryBytesStore,
  putPackageDag,
  type CasPartition,
  type PutPackageInput,
} from '@chronolog/records'
import {
  DEFAULT_GENESIS_LIMITS,
  DEFAULT_RUNTIME_MANIFEST,
  encodeLogGenesis,
  genesisLogId,
  type LogGenesis,
  type GenesisLimits,
  type JsonValue,
  type RuntimeManifest,
  type TopicBinding,
} from '@chronolog/protocol'
import { STANDARD_MODULE_SOURCES } from '@chronolog/materializer/std-modules'

/** One HPKE lockbox. Every box names its suite explicitly; a box never inherits an epoch's suite. */
export interface EpochKeyBox {
  readonly suite: KeyBoxSuite
  readonly encapsulatedKey: string
  readonly ciphertext: string
}

/** Policy of one key group (`$keys.groups[g]`); `distribution` is stored on the group itself. */
export interface KeysPolicy {
  readonly rotateOnRemove?: boolean
  readonly maxOpsPerEpoch?: number
  readonly minSuite?: KeyBoxSuite
  readonly paddingBucketBytes?: number
  readonly hideEnvelopeAuthor?: boolean
  readonly distribution?: 'flat' | 'tree'
}

export async function hpkeSealEpochKey(
  recipientWrapPublicKeyHex: string,
  epochKey: Uint8Array,
  logIdHex: string,
  epoch: number,
  suite: KeyBoxSuite = KEY_BOX_SUITE_X25519,
): Promise<EpochKeyBox> {
  const info = utf8(`chronolog/epoch-key/v2:${logIdHex}:${epoch}`)
  const aad = utf8(`epoch:${epoch}`)
  if (suite === KEY_BOX_SUITE_XWING) {
    const sealed = await xwingSealBase(hexToBytes(recipientWrapPublicKeyHex), epochKey, info, aad)
    return {
      suite: KEY_BOX_SUITE_XWING,
      encapsulatedKey: bytesToHex(sealed.encapsulatedKey),
      ciphertext: bytesToHex(sealed.ciphertext),
    }
  }
  const sealed = await hpkeSealBase(hexToBytes(recipientWrapPublicKeyHex), epochKey, info, aad)
  return {
    suite: KEY_BOX_SUITE_X25519,
    encapsulatedKey: bytesToHex(sealed.encapsulatedKey),
    ciphertext: bytesToHex(sealed.ciphertext),
  }
}

export async function hpkeOpenEpochKey(
  recipientWrapPrivateKey: CryptoKey,
  recipientWrapPublicKeyHex: string,
  box: EpochKeyBox,
  logIdHex: string,
  epoch: number,
  recipientPqSecretKey?: Uint8Array,
): Promise<Uint8Array> {
  const info = utf8(`chronolog/epoch-key/v2:${logIdHex}:${epoch}`)
  const aad = utf8(`epoch:${epoch}`)
  if (box.suite === KEY_BOX_SUITE_XWING) {
    if (recipientPqSecretKey === undefined) {
      throw new Error('PQ_WRAP_KEY_REQUIRED')
    }
    return xwingOpenBase(
      recipientPqSecretKey,
      hexToBytes(box.encapsulatedKey),
      hexToBytes(box.ciphertext),
      info,
      aad,
    )
  }
  if (box.suite !== KEY_BOX_SUITE_X25519) throw new Error('KEY_BOX_SUITE_INVALID')
  return hpkeOpenBase(
    recipientWrapPrivateKey,
    hexToBytes(recipientWrapPublicKeyHex),
    hexToBytes(box.encapsulatedKey),
    hexToBytes(box.ciphertext),
    info,
    aad,
  )
}

export interface LogMemberSeed {
  readonly publicKey: string
  readonly wrapKey?: string
  readonly pqWrapKey?: string
  readonly label?: string
  readonly subject?: string
  readonly scopes?: readonly string[]
  readonly expiresAtMs?: number
  readonly reader?: boolean
  readonly writer?: boolean
  readonly administrator?: boolean
  readonly publisher?: boolean
}

export interface LogTopicSeed {
  readonly module: string
  readonly export?: string
  readonly config?: JsonValue
  /** Opaque 64-hex key group whose encrypted ops alone may write this topic (private logs). */
  readonly group?: string
  readonly initialState?: JsonValue
}

function keysPolicyRecord(policy: KeysPolicy | undefined): JsonValue {
  return {
    rotateOnRemove: policy?.rotateOnRemove !== false,
    ...(policy?.maxOpsPerEpoch === undefined ? {} : { maxOpsPerEpoch: policy.maxOpsPerEpoch }),
    minSuite: policy?.minSuite ?? 'hpke-x25519-aes256gcm',
    paddingBucketBytes: policy?.paddingBucketBytes ?? 0,
    hideEnvelopeAuthor: policy?.hideEnvelopeAuthor === true,
  }
}

export interface GenesisCasNode {
  readonly hash: string
  readonly bytes: Uint8Array
  readonly partition: CasPartition
}

export interface PackedBundleInput {
  readonly imports: Readonly<Record<string, string>>
  readonly casNodes: readonly GenesisCasNode[]
}

export interface BuildersSeed {
  readonly builders: readonly string[]
  readonly auditors?: readonly string[]
  readonly threshold?: number
  readonly requireAudit?: boolean
  readonly requireMountApproval?: string | null
}

export interface CreateLogGenesisOptions {
  readonly creator: LogMemberSeed
  readonly members?: readonly LogMemberSeed[]
  readonly privateLog?: boolean
  /** When true, omits the `$reducers` reducer so topic bindings and import maps are permanently frozen. */
  readonly frozenReducers?: boolean
  /** ES Module sources (specifier -> UTF-8 JS source) pinned into public CAS and registered in `$reducers.imports`. */
  readonly imports?: Readonly<Record<string, string>>
  /** Private application ES Module sources pinned into `private` CAS (only visible to encrypted ops on `privateLog: true`). */
  readonly privateImports?: Readonly<Record<string, string>>
  /** Multi-file or WASM `chronolog-pkg/v1` packages pinned into CAS and registered in `$reducers.imports`. */
  readonly packages?: Readonly<Record<string, PutPackageInput & { readonly partition?: CasPartition }>>
  /** Pre-packed bundle from `packReducers()` (imports + verified CAS DAG nodes). */
  readonly bundle?: PackedBundleInput
  /** Enable verified cross-log sub-state mounts (`$mounts` bound to `chronolog/mounts:verifiedMounts`). */
  readonly enableMounts?: boolean
  /** Enable M-of-N attested builds/audits (`$builders` + `attestedReducers` on `$reducers`). */
  readonly builders?: BuildersSeed
  /** Application topics to register in `$reducers.topics` alongside standard `$*` control topics. */
  readonly topics?: Readonly<Record<string, LogTopicSeed>>
  /** Optional host public key for `chronolog/admission` Ed25519 admission attestations. */
  readonly hostPublicKey?: string
  /**
   * Optional full initial `$admission.admission` policy object (overrides `hostPublicKey` default):
   * `{ hostKey, mode, accounts, grant, agentGrant, invites, groupPolicy }`. Genesis is the only
   * whole-object write; afterwards each field has its own item-level `$admission` action.
   */
  readonly admission?: JsonValue | null
  /**
   * Whose snapshot bundles a replica adopts without replaying the ops they cover
   * (`$admission.snapshotTrust`, changed later by an administrator's `setSnapshotTrust`):
   * - `verify` (default): adopt provisionally, serve reads at once, verify by background replay;
   * - `administrators`: trust a bundle sealed by a member who was an administrator at its frontier;
   * - `none`: never adopt another device's bundle (replay before reads).
   */
  readonly snapshotTrust?: 'verify' | 'administrators' | 'none'
  /** Initial `$admission.schedule` history-admission schedule (defaults to open CRDT `{ kind: 'open' }`). */
  readonly admissionSchedule?: readonly { readonly effectiveAfterMs: bigint | number; readonly policy: JsonValue }[]
  /**
   * Optional initial `$admission.signals` policy: `{ rules: [{ topicPattern, effect: 'allow' | 'deny',
   * authors: ('*' | publicKey | capability | capability[])[], maxTtlMs?, allowRelay? }] }`, first match decides.
   */
  readonly signalPolicy?: JsonValue
  /** Optional initial `$admission.topicAccess` map (explicit public-write or scoped topic rules). */
  readonly topicAccess?: Readonly<Record<string, { readonly allowPublicWrite?: boolean; readonly requiredCapability?: string; readonly requiredScope?: string }>>
  /** Optional initial kernel-enforced monotonic `$seals` (reducer hash pins + frozen/append-only JSON paths). */
  readonly seals?: {
    readonly reducers?: readonly string[]
    readonly paths?: readonly {
      readonly topic: string
      readonly path: string
      readonly mode?: 'frozen' | 'append-only'
      readonly allowMutableReducer?: boolean
    }[]
  }
  /** Optional initial on-log `$keys.policy` (minSuite, paddingBucketBytes, hideEnvelopeAuthor, rotateOnRemove, maxOpsPerEpoch). */
  readonly keysPolicy?: KeysPolicy
  readonly runtime?: RuntimeManifest
  /** Genesis limits; omitted fields take `DEFAULT_GENESIS_LIMITS`. */
  readonly limits?: Partial<GenesisLimits>
  readonly salt?: Uint8Array
  readonly epoch0Key?: Uint8Array
}

export interface CreatedLogGenesis {
  readonly logId: string
  readonly genesis: LogGenesis
  readonly genesisBytes: Uint8Array
  /** CAS nodes (standard + app modules & chronolog-pkg/v1 DAGs) that accompany this genesis. */
  readonly casNodes: readonly GenesisCasNode[]
  /** Epoch 0 key if `privateLog` is true (undefined for public chains). */
  readonly epoch0Key?: Uint8Array
}

/**
 * Create a log genesis block with hash-pinned standard modules, custom ES modules,
 * multi-file/WASM `chronolog-pkg/v1` packages, optional `$mounts`, and optional `$builders`.
 */
export async function createLogGenesis(options: CreateLogGenesisOptions): Promise<CreatedLogGenesis> {
  const privateLog = options.privateLog ?? true
  const runtime = options.runtime ?? DEFAULT_RUNTIME_MANIFEST
  const casNodesMap = new Map<string, GenesisCasNode>()
  const imports: Record<string, string> = {}

  const addNode = (hash: string, bytes: Uint8Array, partition: CasPartition): void => {
    casNodesMap.set(`${partition}:${hash}`, { hash, bytes: bytes.slice(), partition })
  }

  const pinSource = (spec: string, source: string, partition: CasPartition): void => {
    const bytes = utf8(source)
    const hash = computeCasHash(bytes)
    addNode(hash, bytes, partition)
    imports[spec] = `cas:sha256-${hash}`
  }

  for (const [spec, src] of Object.entries(STANDARD_MODULE_SOURCES)) {
    pinSource(spec, src, 'public')
  }
  if (options.imports !== undefined) {
    for (const [spec, src] of Object.entries(options.imports)) {
      pinSource(spec, src, 'public')
    }
  }
  if (options.privateImports !== undefined) {
    const partition: CasPartition = privateLog ? 'private' : 'public'
    for (const [spec, src] of Object.entries(options.privateImports)) {
      pinSource(spec, src, partition)
    }
  }
  if (options.packages !== undefined) {
    const tempCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const [spec, pkgInput] of Object.entries(options.packages)) {
      const partition: CasPartition = pkgInput.partition === 'private' && privateLog ? 'private' : 'public'
      const placed = await putPackageDag(tempCas, pkgInput, partition)
      imports[spec] = placed.ref
      const sub = await tempCas.collectSubgraph([placed.hash], { allowedPartition: partition, maxNodes: 4096, maxBytes: 32 * 1024 * 1024 })
      for (const n of sub) addNode(n.hash, n.bytes, n.partition)
    }
  }
  if (options.bundle !== undefined) {
    for (const [spec, ref] of Object.entries(options.bundle.imports)) {
      imports[spec] = ref
    }
    for (const n of options.bundle.casNodes) {
      addNode(n.hash, n.bytes, n.partition)
    }
  }

  const topicBindings: Record<string, TopicBinding> = {
    $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
    $seals: { module: 'chronolog/seals', export: 'monotonicSeals' },
    $keys: { module: 'chronolog/groups', export: 'keyGroups' },
    $publications: { module: 'chronolog/publications', export: 'signedReleases' },
  }
  if (options.enableMounts === true || options.builders?.requireMountApproval != null) {
    topicBindings.$mounts = { module: 'chronolog/mounts', export: 'verifiedMounts' }
  }
  if (options.builders !== undefined) {
    topicBindings.$builders = { module: 'chronolog/builders', export: 'attestedBuilders' }
  }
  if (options.frozenReducers !== true) {
    topicBindings.$reducers = options.builders !== undefined
      ? { module: 'chronolog/builders', export: 'attestedReducers' }
      : { module: 'chronolog/admission', export: 'adminOnlyReducers' }
  }

  const allMembers = [options.creator, ...(options.members ?? [])]
  const memberByKey = new Map<string, LogMemberSeed>()
  for (const m of allMembers) {
    memberByKey.set(m.publicKey, {
      publicKey: m.publicKey,
      ...(m.wrapKey ? { wrapKey: m.wrapKey } : {}),
      ...(m.pqWrapKey ? { pqWrapKey: m.pqWrapKey } : {}),
      ...(m.label ? { label: m.label } : {}),
      ...(m.subject ? { subject: m.subject } : {}),
      ...(m.scopes && m.scopes.length > 0 ? { scopes: [...m.scopes] } : {}),
      ...(m.expiresAtMs !== undefined ? { expiresAtMs: m.expiresAtMs } : {}),
      reader: m.reader ?? true,
      writer: m.writer ?? true,
      administrator: m.administrator ?? (m.publicKey === options.creator.publicKey),
      publisher: m.publisher ?? (m.publicKey === options.creator.publicKey),
    })
  }
  // `$admission.members` is keyed by public key (std/admission: O(1) per member check and update).
  const members: Record<string, JsonValue> = {}
  for (const key of [...memberByKey.keys()].sort()) members[key] = memberByKey.get(key) as unknown as JsonValue

  const schedule = (options.admissionSchedule ?? [{ effectiveAfterMs: -1, policy: { kind: 'open' } }]).map(entry => ({
    effectiveAfterMs: Number(entry.effectiveAfterMs),
    policy: entry.policy,
  }))

  const admissionPolicy: JsonValue = options.admission !== undefined
    ? options.admission
    : (options.hostPublicKey ? { hostKey: options.hostPublicKey } : null)

  const sealReducers: Record<string, true> = {}
  const sealPaths: Record<string, Record<string, 'frozen' | 'append-only'>> = {}
  for (const r of options.seals?.reducers ?? []) {
    if (typeof r === 'string' && r.length > 0) sealReducers[r] = true
  }
  for (const p of options.seals?.paths ?? []) {
    if (typeof p.topic !== 'string' || p.topic.length === 0) continue
    if (typeof p.path !== 'string' || p.path.length === 0) continue
    // Genesis is public: on a private log a path seal of an application topic would publish the
    // private path. Those seals go into the group-scoped `chronolog.seals.<group>` topic instead
    // (`session.seal()` after creation).
    if (privateLog && !p.topic.startsWith('$')) throw new Error('GENESIS_PRIVATE_PATH_SEAL')
    const mode: 'frozen' | 'append-only' = p.mode === 'append-only' ? 'append-only' : 'frozen'
    const existing = sealPaths[p.topic] ?? (sealPaths[p.topic] = {})
    existing[p.path] = mode
    if (p.allowMutableReducer !== true) sealReducers[p.topic] = true
  }

  const initialTopics: Record<string, JsonValue> = {
    $admission: {
      members,
      admission: admissionPolicy,
      schedule,
      ...(options.snapshotTrust === undefined ? {} : { snapshotTrust: options.snapshotTrust }),
      ...(options.signalPolicy === undefined ? {} : { signals: options.signalPolicy }),
      ...(options.topicAccess === undefined ? {} : { topicAccess: options.topicAccess as unknown as JsonValue }),
    },
    $seals: {
      reducers: sealReducers,
      paths: sealPaths,
    },
    $keys: {
      groups: {
        default: {
          distribution: options.keysPolicy?.distribution ?? 'flat',
          policy: keysPolicyRecord(options.keysPolicy),
          currentEpoch: -1,
          epochs: {},
        },
      },
    },
    $publications: { revision: 0, current: null, history: [] },
  }
  if (options.enableMounts === true || options.builders?.requireMountApproval != null) {
    initialTopics.$mounts = { mounts: {} }
  }
  if (options.builders !== undefined) {
    initialTopics.$builders = {
      builders: [...new Set(options.builders.builders)].sort(),
      auditors: [...new Set(options.builders.auditors ?? [])].sort(),
      threshold: options.builders.threshold ?? 1,
      requireAudit: options.builders.requireAudit ?? false,
      requireMountApproval: options.builders.requireMountApproval ?? null,
    }
  }

  if (options.topics !== undefined) {
    for (const [topicName, seed] of Object.entries(options.topics)) {
      topicBindings[topicName] = {
        module: seed.module,
        ...(seed.export === undefined ? {} : { export: seed.export }),
        ...(seed.config === undefined ? {} : { config: seed.config }),
        ...(seed.group === undefined ? {} : { group: seed.group }),
      }
      if (seed.initialState !== undefined) {
        initialTopics[topicName] = seed.initialState
      }
    }
  }

  initialTopics.$reducers = {
    runtime: runtime as unknown as JsonValue,
    imports,
    topics: topicBindings as unknown as JsonValue,
  }

  const salt = options.salt ?? crypto.getRandomValues(new Uint8Array(16))
  const genesis: LogGenesis = {
    version: 1,
    privateLog,
    initialTopics,
    limits: { ...DEFAULT_GENESIS_LIMITS, ...options.limits },
    salt,
  }
  const genesisBytes = encodeLogGenesis(genesis)
  const logId = bytesToHex(genesisLogId(genesisBytes))
  const epoch0Key = privateLog ? (options.epoch0Key ?? crypto.getRandomValues(new Uint8Array(32))) : undefined
  const casNodes = [...casNodesMap.values()]

  return {
    logId,
    genesis,
    genesisBytes,
    casNodes,
    ...(epoch0Key === undefined ? {} : { epoch0Key }),
  }
}

/**
 * Create a dogfooded Chronolog Package Registry genesis (public by default, or private org registry).
 * Uses `chronolog/registry` (SQLite + FTS5 full-text search + signed build/audit attestations).
 */
export function createRegistryGenesis(options: {
  readonly creator: LogMemberSeed
  readonly members?: readonly LogMemberSeed[]
  readonly privateLog?: boolean
  readonly salt?: Uint8Array
  readonly epoch0Key?: Uint8Array
}): Promise<CreatedLogGenesis> {
  return createLogGenesis({
    creator: options.creator,
    ...(options.members === undefined ? {} : { members: options.members }),
    privateLog: options.privateLog ?? false,
    ...(options.salt === undefined ? {} : { salt: options.salt }),
    ...(options.epoch0Key === undefined ? {} : { epoch0Key: options.epoch0Key }),
    topics: {
      packages: { module: 'chronolog/registry', export: 'packageRegistry' },
    },
  })
}
