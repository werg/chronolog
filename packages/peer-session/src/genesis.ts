import type { ConsensusContract, SettlementScope } from '@chronolog/authority/settlement'
import { normalizeAuthorityPolicy, type AuthorityPolicy } from '@chronolog/protocol'
import { normalizeOutboxPolicy, type OutboxPolicy } from '@chronolog/protocol'
import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import {
  hpkeOpenBase,
  hpkeSealBase,
  KEY_BOX_SUITE_MLKEM,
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
  canonicalJson,
  DEFAULT_GENESIS_LIMITS,
  DEFAULT_RUNTIME_MANIFEST,
  encodeLogGenesis,
  FUEL_POLICY_VERSION,
  genesisLogId,
  isSigningPublicKeyHex,
  isValidSemver,
  type LogGenesis,
  type GenesisLimits,
  type JsonValue,
  type RuntimeManifest,
  type FuelPolicy,
  type TopicBinding,
  type TopicUpgradePolicy,
  type ExecutionState,
} from '@chronolog/protocol'
import type { LogTargetPolicy } from './branches.js'
import { STANDARD_MODULE_IMPORTS as STANDARD_IMPORT_REFS, STANDARD_MODULE_SOURCES } from '@chronolog/materializer/std-modules'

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
  /** Automatically switch rotations from flat lockboxes to TreeKEM once member count reaches this threshold. */
  readonly autoTreeThreshold?: number
  /**
   * Who reads the group's history. `'visible'` (default): every rotation links back
   * (`chronolog-key-chain/v1`), so a member admitted with one current-epoch lockbox reads every
   * older epoch. `'from-join'`: admitting a member rotates into a fresh epoch without a chain link,
   * so the member never reaches an epoch older than its join.
   */
  readonly history?: 'visible' | 'from-join'
}

export async function hpkeSealEpochKey(
  recipientWrapPublicKeyHex: string,
  epochKey: Uint8Array,
  logIdHex: string,
  epoch: number,
  suite: KeyBoxSuite = KEY_BOX_SUITE_MLKEM,
): Promise<EpochKeyBox> {
  const info = utf8(`chronolog/epoch-key/v2:${logIdHex}:${epoch}`)
  const aad = utf8(`epoch:${epoch}`)
  if (suite !== KEY_BOX_SUITE_MLKEM) throw new Error('KEY_BOX_SUITE_INVALID')
  const sealed = await hpkeSealBase(hexToBytes(recipientWrapPublicKeyHex), epochKey, info, aad)
  return {
    suite: KEY_BOX_SUITE_MLKEM,
    encapsulatedKey: bytesToHex(sealed.encapsulatedKey),
    ciphertext: bytesToHex(sealed.ciphertext),
  }
}

export async function hpkeOpenEpochKey(
  recipientWrapPrivateKey: Uint8Array,
  recipientWrapPublicKeyHex: string,
  box: EpochKeyBox,
  logIdHex: string,
  epoch: number,
): Promise<Uint8Array> {
  const info = utf8(`chronolog/epoch-key/v2:${logIdHex}:${epoch}`)
  const aad = utf8(`epoch:${epoch}`)
  if (box.suite !== KEY_BOX_SUITE_MLKEM) throw new Error('KEY_BOX_SUITE_INVALID')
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
  /** This binding's fuel policy (`$reducers.topics[t].fuel`); overrides the `fuel` preset. */
  readonly fuel?: FuelPolicy
  readonly derivation?: string
  readonly closedImports?: boolean
  readonly verifications?: Readonly<Record<string, { readonly drvRef: string; readonly outputRef: string }>>
  readonly initialState?: JsonValue
}

/**
 * Fuel defaults for a new log (`CreateLogGenesisOptions.fuel`):
 * - `'metered'` (the default): every binding inherits genesis `limits.maxFuel`;
 * - `'trusted'`: the standard control bindings (`$admission`, `$keys`, `$reducers`, `$seals`,
 *   `$publications`, `$mounts`, `$builders`) run unmetered in QuickJS-NG (warm images), every
 *   module and package this genesis pins (`imports`, `privateImports`, `packages`, `bundle`) is put
 *   on `$reducers.unmetered`, and application topics bound to them run unmetered; any other code
 *   (added later, or referenced by a direct hash) stays metered. Unmetered code keeps the
 *   deterministic memory and stack limits; a local watchdog stops a replica that hangs in it.
 * The object form sets each part explicitly.
 */
export type GenesisFuelDefaults =
  | 'metered'
  | 'trusted'
  | {
      /** Policy of the standard control bindings. Default `'inherit'`. */
      readonly control?: FuelPolicy
      /** Policy of application topics whose module this genesis pins. Default `'inherit'`. */
      readonly application?: FuelPolicy
      /** Put every module and package this genesis pins on `$reducers.unmetered`. Default false. */
      readonly allowOwnCode?: boolean
      /** Further module or package hashes (`cas:sha256-<hex>`) to put on `$reducers.unmetered`. */
      readonly unmetered?: readonly string[]
    }

function keysPolicyRecord(policy: KeysPolicy | undefined): JsonValue {
  if (policy?.minSuite !== undefined && policy.minSuite !== KEY_BOX_SUITE_MLKEM) throw new Error('KEY_BOX_SUITE_INVALID')
  return {
    rotateOnRemove: policy?.rotateOnRemove !== false,
    ...(policy?.maxOpsPerEpoch === undefined ? {} : { maxOpsPerEpoch: policy.maxOpsPerEpoch }),
    ...(policy?.autoTreeThreshold === undefined ? {} : { autoTreeThreshold: policy.autoTreeThreshold }),
    ...(policy?.history === 'from-join' ? { history: 'from-join' } : {}),
    minSuite: policy?.minSuite ?? 'hpke-mlkem768-aes256gcm',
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
  readonly verifiers?: readonly string[]
  readonly threshold?: number
  readonly requireAudit?: boolean
  readonly requireMountApproval?: string | null
  readonly requireVerifiable?: { readonly reducers?: boolean; readonly publications?: boolean; readonly verifications?: boolean }
  /** Per-topic (or `'*'`) authority-only reducer upgrade policies enforced even against administrators. */
  readonly topicPolicies?: Readonly<Record<string, TopicUpgradePolicy>>
}

export type ConsensusSeed = ConsensusContract | {
  readonly scope?: SettlementScope
  readonly members: readonly string[]
  readonly threshold: number
  readonly driver?: JsonValue
}

export interface CreateLogGenesisOptions {
  /** Permanently restrict execution to authored on-log inputs; required for prefix-stable settled reads. */
  readonly executionEnvironment?: 'on-log'
  /** Optional input-settlement contract(s) (whole log, public control, or disjoint partitions); absent means open local-first. */
  readonly consensus?: ConsensusSeed | readonly ConsensusSeed[]

  /** Pinned selection/order/context program; defaults to chronological, or authorityChronological with `authority`. */
  readonly interpretation?: {
    readonly module: string
    readonly export?: string
    readonly mode?: 'derive' | 'order-key' | 'append-only'
    readonly primary?: 'authorTimestampMs'
    readonly config?: JsonValue
    readonly fuel?: FuelPolicy
  }
  readonly creator: LogMemberSeed
  readonly members?: readonly LogMemberSeed[]
  readonly privateLog?: boolean
  /** Explicit public execution-state seed; its CAS nodes must be provided with the origin. */
  readonly executionState?: ExecutionState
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
  /** Cooperative branch notices and state-defined cross-log/import permissions. */
  readonly enableBranches?: boolean
  readonly logTargets?: LogTargetPolicy
  /** Enable M-of-N attested builds/audits (`$builders` + `attestedReducers` on `$reducers`). */
  readonly builders?: BuildersSeed
  /** Application topics to register in `$reducers.topics` alongside standard `$*` control topics. */
  readonly topics?: Readonly<Record<string, LogTopicSeed>>
  /** Optional host public key for `chronolog/admission` ML-DSA-65 admission attestations. */
  readonly hostPublicKey?: string
  /**
   * Optional full initial `$admission.admission` policy object (overrides `hostPublicKey` default):
   * `{ hostKey, mode, accounts, grant, agentGrant, invites, groupPolicy }`. Genesis is the only
   * whole-object write; afterwards each field has its own item-level `$admission` action.
   */
  readonly admission?: JsonValue | null
  /** Optional advisory minimum Chronolog client SemVer (`$admission.minClientVersion`, changed later via `setMinClientVersion`). */
  readonly minClientVersion?: string
  /** Initial `$admission.schedule` history-admission schedule (defaults to open CRDT `{ kind: 'open' }`). */
  readonly admissionSchedule?: readonly { readonly effectiveAfterMs: bigint | number; readonly policy: JsonValue }[]
  /**
   * Optional initial `$admission.signals` policy: `{ rules: [{ topicPattern, effect: 'allow' | 'deny',
   * authors: ('*' | publicKey | capability | capability[])[], maxTtlMs?, allowRelay? }] }`, first match decides.
   */
  readonly signalPolicy?: JsonValue
  /** Optional initial `$admission.topicAccess` map (explicit public-write or scoped topic rules). */
  readonly topicAccess?: Readonly<Record<string, { readonly allowPublicWrite?: boolean; readonly requiredCapability?: string; readonly requiredScope?: string }>>
  /**
   * Host passes (`$admission.admission.passes`, changed later by an administrator's `setPasses`):
   * stateless per-op writer passes signed by the host attestation key (`hostPublicKey` /
   * `admission.hostKey`) as `chronolog/host-attestation/v2` records with `grant: 'pass'`
   * (`signHostPass`). `capabilities` is a subset of `['writer']`; `maxAgeMs` defaults to 24 h.
   * Public logs only (`GENESIS_PRIVATE_PASSES`): the kernel rejects attestations on private logs.
   */
  readonly passes?: { readonly maxAgeMs?: number; readonly minIssuedAtMs?: number; readonly capabilities: readonly 'writer'[] }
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
  /** Install a sealed authority program and its pinned chronological interpretation/admission composition. */
  readonly authority?: AuthorityPolicy
  /** Install a sealed sender program with grant-based admission; `self` requires an authority policy. */
  readonly outbox?: OutboxPolicy
  /** Optional initial on-log `$keys.policy` (minSuite, paddingBucketBytes, hideEnvelopeAuthor, rotateOnRemove, maxOpsPerEpoch). */
  readonly keysPolicy?: KeysPolicy
  readonly runtime?: RuntimeManifest
  /** Fuel defaults (`GenesisFuelDefaults`); `'metered'` when omitted. */
  readonly fuel?: GenesisFuelDefaults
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
  const authority = options.authority === undefined ? undefined : normalizeAuthorityPolicy(options.authority)
  const outbox = options.outbox === undefined ? undefined : normalizeOutboxPolicy(options.outbox)
  if (outbox?.authority === 'self' && authority === undefined) throw new Error('GENESIS_OUTBOX_AUTHORITY_REQUIRED')
  if ((authority !== undefined || outbox !== undefined) && options.topics?.$admission !== undefined) {
    throw new Error('GENESIS_AUTHORITY_ADMISSION_COMPOSITION_REQUIRED: authority/outbox options install a pinned admission composition; use its standard policy options or provide an explicit composition without these helpers')
  }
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
  const standardSpecs = new Set(Object.keys(imports))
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

  let consensus: ConsensusContract | undefined
  let consensusScopes: Record<string, ConsensusContract> | undefined
  if (options.consensus !== undefined) {
    const { normalizeConsensusContract, settlementScopeKey, settlementScopesOverlap } = await import('@chronolog/authority/settlement')
    const seeds: readonly ConsensusSeed[] = Array.isArray(options.consensus) ? options.consensus : [options.consensus]
    if (seeds.length === 0) throw new Error('CONSENSUS_QUORUM_CONFIG_INVALID')
    const resolved: ConsensusContract[] = []
    for (const seed of seeds) {
      let contract: ConsensusContract
      if ('format' in seed) {
        contract = normalizeConsensusContract(seed)
      } else {
        if (!Array.isArray(seed.members) || seed.members.length < 1 || seed.members.length > 256 || new Set(seed.members).size !== seed.members.length ||
            !Number.isSafeInteger(seed.threshold) || seed.threshold < 1 || seed.threshold > seed.members.length) {
          throw new Error('CONSENSUS_QUORUM_CONFIG_INVALID')
        }
        const { QUORUM_SETTLEMENT_SOURCE } = await import('./settlement-program.js')
        pinSource('chronolog/settlement', QUORUM_SETTLEMENT_SOURCE, 'public')
        const membersList = seed.members as readonly string[]
        contract = normalizeConsensusContract({
          format: 'chronolog-consensus-contract/v1',
          epoch: 0,
          scope: seed.scope ?? 'log',
          verifier: { module: imports['chronolog/settlement'], export: 'default' },
          config: { members: [...membersList], threshold: seed.threshold, ...(seed.driver === undefined ? {} : { driver: seed.driver }) },
        })
      }
      if (contract.epoch !== 0) throw new Error('CONSENSUS_INITIAL_EPOCH_INVALID')
      if (privateLog && typeof contract.scope === 'object' && contract.scope.kind === 'topics') {
        throw new Error('CONSENSUS_PRIVATE_TOPIC_SCOPE_FORBIDDEN')
      }
      for (const prev of resolved) {
        if (settlementScopesOverlap(prev.scope, contract.scope)) throw new Error('CONSENSUS_SCOPE_OVERLAP')
      }
      resolved.push(contract)
    }
    if (resolved.length === 1 && !Array.isArray(options.consensus) && (resolved[0]!.scope === 'log' || resolved[0]!.scope === 'public')) {
      consensus = resolved[0]!
    } else {
      consensusScopes = {}
      for (const c of resolved) consensusScopes[settlementScopeKey(c.scope)] = c
      if (resolved.length === 1 && (resolved[0]!.scope === 'log' || resolved[0]!.scope === 'public')) {
        consensus = resolved[0]!
      }
    }
  }

  const topicBindings: Record<string, TopicBinding> = {
    $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
    $seals: { module: 'chronolog/seals', export: 'monotonicSeals' },
    $keys: { module: 'chronolog/groups', export: 'keyGroups' },
    $publications: { module: 'chronolog/publications', export: 'signedReleases' },
  }
  if (privateLog) topicBindings.$retention = { module: 'chronolog/retention' }
  if (options.enableBranches === true) topicBindings.$branches = { module: 'chronolog/branches', export: 'registeredBranches' }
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
    if (!isSigningPublicKeyHex(m.publicKey)) throw new Error('GENESIS_MEMBER_SIGNING_KEY_INVALID')
    if (m.wrapKey !== undefined && (typeof m.wrapKey !== 'string' || !/^[0-9a-f]{2368}$/u.test(m.wrapKey))) {
      throw new Error('GENESIS_MEMBER_WRAP_KEY_INVALID')
    }
    memberByKey.set(m.publicKey, {
      publicKey: m.publicKey,
      ...(m.wrapKey ? { wrapKey: m.wrapKey } : {}),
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

  const basePolicy: JsonValue = options.admission !== undefined
    ? options.admission
    : (options.hostPublicKey ? { hostKey: options.hostPublicKey } : null)
  if (options.passes !== undefined && privateLog) throw new Error('GENESIS_PRIVATE_PASSES')
  const admissionPolicy: JsonValue = options.passes === undefined ? basePolicy : {
    ...(basePolicy !== null && typeof basePolicy === 'object' && !Array.isArray(basePolicy) ? basePolicy : {}),
    passes: {
      ...(options.passes.maxAgeMs === undefined ? {} : { maxAgeMs: options.passes.maxAgeMs }),
      ...(options.passes.minIssuedAtMs === undefined ? {} : { minIssuedAtMs: options.passes.minIssuedAtMs }),
      capabilities: [...options.passes.capabilities],
    },
  }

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

  if (options.minClientVersion !== undefined && !isValidSemver(options.minClientVersion)) {
    throw new Error('GENESIS_INVALID_CLIENT_VERSION')
  }
  const initialTopics: Record<string, JsonValue> = {
    $admission: {
      members,
      admission: admissionPolicy,
      ...(consensus === undefined ? {} : { consensus: consensus as unknown as JsonValue }),
      ...(consensusScopes === undefined ? {} : { consensusScopes: consensusScopes as unknown as JsonValue }),
      schedule,
      ...(options.logTargets !== undefined ? { logTargets: options.logTargets as unknown as JsonValue } : options.enableBranches === true ? { logTargets: { sources: [], registryTopic: '$branches' } } : {}),
      ...(options.minClientVersion === undefined ? {} : { minClientVersion: options.minClientVersion }),
      ...(options.signalPolicy === undefined ? {} : { signals: options.signalPolicy }),
      ...(options.topicAccess === undefined ? {} : { topicAccess: options.topicAccess as unknown as JsonValue }),
    },
    ...(options.enableBranches === true ? { $branches: { branches: {} } } : {}),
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
    $publications: { format: 'chronolog-publications/v2', defaultBranch: 'main', branches: {}, routes: {} },
  }
  if (privateLog) initialTopics.$retention = {}
  if (options.enableMounts === true || options.builders?.requireMountApproval != null) {
    initialTopics.$mounts = { mounts: {} }
  }
  if (options.builders !== undefined) {
    initialTopics.$builders = {
      builders: [...new Set(options.builders.builders)].sort(),
      auditors: [...new Set(options.builders.auditors ?? [])].sort(),
      ...(options.builders.verifiers === undefined ? {} : { verifiers: [...new Set(options.builders.verifiers)].sort() }),
      threshold: options.builders.threshold ?? 1,
      requireAudit: options.builders.requireAudit ?? false,
      requireMountApproval: options.builders.requireMountApproval ?? null,
      ...(options.builders.requireVerifiable === undefined ? {} : { requireVerifiable: options.builders.requireVerifiable as unknown as JsonValue }),
      ...(options.builders.topicPolicies === undefined || Object.keys(options.builders.topicPolicies).length === 0
        ? {}
        : { topicPolicies: options.builders.topicPolicies as unknown as JsonValue }),
    }
  }

  if (options.topics !== undefined) {
    for (const [topicName, seed] of Object.entries(options.topics)) {
      topicBindings[topicName] = {
        module: seed.module,
        ...(seed.export === undefined ? {} : { export: seed.export }),
        ...(seed.config === undefined ? {} : { config: seed.config }),
        ...(seed.group === undefined ? {} : { group: seed.group }),
        ...(seed.derivation === undefined ? {} : { derivation: seed.derivation }),
        ...(seed.closedImports === undefined ? {} : { closedImports: seed.closedImports }),
        ...(seed.verifications === undefined ? {} : { verifications: seed.verifications }),
      }
      if (seed.initialState !== undefined) {
        initialTopics[topicName] = seed.initialState
      }
    }
  }

  // These programs have closed, builtin-only dependency graphs. Their seals bind executable
  // code, policy and runtime without freezing unrelated application imports.
  if (authority !== undefined) {
    if (topicBindings.$authority !== undefined || initialTopics.$authority !== undefined) throw new Error('GENESIS_AUTHORITY_RESERVED')
    topicBindings.$authority = {
      module: STANDARD_IMPORT_REFS['chronolog/authority']!, export: 'authority', closedImports: true,
      config: { policy: authority } as unknown as JsonValue,
    }
    initialTopics.$authority = {}
    sealReducers.$authority = true
  }
  if (outbox !== undefined) {
    if (topicBindings.$outbox !== undefined || initialTopics.$outbox !== undefined) throw new Error('GENESIS_OUTBOX_RESERVED')
    topicBindings.$outbox = {
      module: STANDARD_IMPORT_REFS['chronolog/outbox']!, export: 'sender', closedImports: true,
      config: { policy: outbox } as unknown as JsonValue,
    }
    initialTopics.$outbox = {}
    sealReducers.$outbox = true
  }
  if (authority !== undefined || outbox !== undefined) {
    topicBindings.$admission = {
      module: STANDARD_IMPORT_REFS[outbox === undefined ? 'chronolog/authority' : 'chronolog/outbox']!,
      export: 'admission', closedImports: true,
      config: {
        ...(authority === undefined ? {} : { authority }),
        ...(outbox === undefined ? {} : { outbox }),
      } as unknown as JsonValue,
    }
    sealReducers.$admission = true
  }

  const fuel = fuelDefaultsOf(options.fuel ?? fuelDefaultFromEnv())
  // Code this genesis pins: every import that is not a standard module of the same hash.
  const ownRefs = new Set(Object.entries(imports).filter(([spec, ref]) => !standardSpecs.has(spec) || STANDARD_IMPORT_REFS[spec] !== ref).map(([, ref]) => ref))
  const unmetered = new Set(fuel.unmetered)
  // Compile resource policy into the signed definition. Runtime permission never depends on
  // the host release's current or historical standard-library registry.
  if (fuel.allowOwnCode) {
    for (const ref of Object.values(imports)) unmetered.add(ref)
    if (consensus !== undefined) unmetered.add(consensus.verifier.module)
  }
  for (const [topicName, binding] of Object.entries(topicBindings)) {
    const explicit = topicName.startsWith('$') ? undefined : options.topics?.[topicName]?.fuel
    const ref = imports[binding.module] ?? binding.module
    const policy = explicit ?? (topicName.startsWith('$') ? fuel.control : ownRefs.has(ref) ? fuel.application : 'inherit')
    if (policy !== 'inherit') {
      topicBindings[topicName] = { ...binding, fuel: policy }
      if (policy.mode === 'unmetered' && (fuel.allowOwnCode || Object.values(STANDARD_IMPORT_REFS).includes(ref))) unmetered.add(ref)
    }
  }
  const requestedInterpretation = options.interpretation ?? (authority === undefined
    ? { module: 'chronolog/interpretation', export: 'chronological' }
    : { module: 'chronolog/interpretation', export: 'authorityChronological', config: { authority } as unknown as JsonValue })
  const interpretationFuel = options.interpretation?.fuel ?? fuel.application
  const interpretation = {
    module: imports[requestedInterpretation.module] ?? requestedInterpretation.module,
    export: requestedInterpretation.export ?? 'chronological',
    ...(options.interpretation?.mode === undefined ? {} : { mode: options.interpretation.mode }),
    ...(options.interpretation?.primary === undefined ? {} : { primary: options.interpretation.primary }),
    ...(requestedInterpretation.config === undefined ? {} : { config: requestedInterpretation.config }),
    ...(interpretationFuel === 'inherit' ? {} : { fuel: interpretationFuel }),
  }
  if (interpretationFuel !== 'inherit' && interpretationFuel.mode === 'unmetered' &&
      (fuel.allowOwnCode || Object.values(STANDARD_IMPORT_REFS).includes(interpretation.module))) unmetered.add(interpretation.module)
  const verifierFuel = consensus === undefined ? 'inherit' : fuel.control
  const fuelPolicyUsed = verifierFuel !== 'inherit' || interpretationFuel !== 'inherit' || unmetered.size > 0 || Object.values(topicBindings).some(b => b.fuel !== undefined)
  initialTopics.$reducers = {
    runtime: runtime as unknown as JsonValue,
    imports,
    topics: topicBindings as unknown as JsonValue,
    ...(fuelPolicyUsed ? { fuelPolicy: FUEL_POLICY_VERSION } : {}),
    ...(verifierFuel === 'inherit' ? {} : { verifierFuel }),
    ...(unmetered.size > 0 ? { unmetered: [...unmetered].sort() } : {}),
  }

  if (authority !== undefined && (interpretation.module !== STANDARD_IMPORT_REFS['chronolog/interpretation'] ||
      interpretation.export !== 'authorityChronological' ||
      canonicalJson(interpretation.config ?? null) !== canonicalJson({ authority } as unknown as JsonValue))) {
    throw new Error('GENESIS_AUTHORITY_INTERPRETATION: authority requires the pinned authorityChronological interpretation and matching policy')
  }
  const salt = options.salt ?? crypto.getRandomValues(new Uint8Array(16))
  const genesis: LogGenesis = {
    version: 1,
    privateLog,
    interpretation,
    ...(options.executionEnvironment === undefined ? {} : { executionEnvironment: options.executionEnvironment }),
    initialTopics,
    limits: { ...DEFAULT_GENESIS_LIMITS, ...options.limits },
    salt,
    ...(options.executionState === undefined ? {} : { executionState: options.executionState }),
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

function fuelDefaultsOf(fuel: GenesisFuelDefaults | undefined): { readonly control: FuelPolicy; readonly application: FuelPolicy; readonly allowOwnCode: boolean; readonly unmetered: readonly string[] } {
  if (fuel === undefined || fuel === 'metered') return { control: 'inherit', application: 'inherit', allowOwnCode: false, unmetered: [] }
  if (fuel === 'trusted') return { control: { mode: 'unmetered' }, application: { mode: 'unmetered' }, allowOwnCode: true, unmetered: [] }
  return { control: fuel.control ?? 'inherit', application: fuel.application ?? 'inherit', allowOwnCode: fuel.allowOwnCode === true, unmetered: fuel.unmetered ?? [] }
}

/**
 * Test knob: `CHRONOLOG_GENESIS_FUEL=trusted` makes `'trusted'` the default of every genesis that
 * sets no `fuel`.
 */
function fuelDefaultFromEnv(): GenesisFuelDefaults | undefined {
  const raw = (globalThis as { readonly process?: { readonly env?: Record<string, string | undefined> } }).process?.env?.CHRONOLOG_GENESIS_FUEL
  return raw === 'trusted' || raw === 'metered' ? raw : undefined
}
