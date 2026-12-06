/**
 * Key-group glue of an `ApplicationSession` on top of `KeyStore` (key-store.ts): reading `$keys`
 * and private group registries, opening lockboxes and TreeKEM epochs addressed to this device,
 * building rotations, granting boxes, envelope encryption, reconnect rewrapping, selective
 * sealing (`sealFor` / `unseal`) and the `session.groups` API.
 *
 * Keys are used only when their commitment matches the on-log `keyCommitment`; a losing
 * concurrent rotation's key is never selected (its rotation is rejected on the log, so its key never
 * enters the chain; envelopes sealed under it are rewrapped by their author).
 *
 * Backward key chain: every rotation this replica builds carries `prev`, the previous epoch's key
 * sealed under the new one (`wrapEpochChainLink`), unless the group's `history: 'from-join'` policy
 * forbids it for an admission. Readers open only the current epoch's lockbox (or tree leaf) and walk
 * the chain locally to every older epoch, so neither old lockboxes nor history are needed to read. Kernels are read through the session's views
 * (`kernel()`, `controlView()`), never owned here.
 */
import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  buildTreeEpochUpdate,
  decryptEpochPayload,
  deriveEpochMailboxKeyPair,
  deriveEpochRecipientKeyPair,
  encryptEpochPayload,
  epochKeyCommitment,
  isEpochChainLink,
  openEpochChainLink,
  wrapEpochChainLink,
  KEY_BOX_SUITE_MLKEM,
  KEY_TREE_SUITE_MLKEM,
  openTreeEpochFromCas,
  readKeyTreeFromCas,
  signMLDSA65Sync,
  writeKeyTreeToCas,
  type EpochChainContext,
  type EpochChainLink,
  type KeyBoxSuite,
  type KeyTreeEpochPayload,
  type KeyTreeSuite,
} from '@chronolog/crypto'
import { casRef, decodeCasNode, hydrateCasRead, tryParseCasRef, type BytesStore, type CasPublication, type ContentAddressedStore } from '@chronolog/records'
import { bytesToBase64 } from './reducer-sync.js'
import { ANONYMOUS_AUTHOR, canonicalJson, encodeEncryptedEnvelope, encryptedEnvelopeDigest, envelopeAad, envelopeMailboxSigningBytes, isControlTopic, MAX_PRIVATE_REDUCER_CAS_NODES, MAX_PRIVATE_REDUCER_INLINE_BYTES, normalizeJsonValue, normalizeReceivePermit, normalizeReceiveBridge, type ReceiveBridge, type ReceiveEpoch, type ReceivePermit, selfIdentifiedGroupOf, privateGroupTopic, type EncryptedOperationEnvelope, type JsonValue, type TopicUpdate, controlFamilyTopic } from '@chronolog/protocol'
import { check } from '@chronolog/authority'
import { executionEpochCount, executionEpochKey, PUBLIC_PARTITION, signKeyExposure, type KeyExposure, type TopicKernel } from '@chronolog/materializer'
import type { AdmissionEvidence } from '@chronolog/authority'
import type { ApplicationDevice } from './device.js'
import { hpkeOpenEpochKey, hpkeSealEpochKey, type EpochKeyBox, type KeysPolicy } from './genesis.js'
import { DEFAULT_KEY_GROUP, KEYS_REGISTRY, KeyStore, keyGroupSlot, TREE_SEED_GROUP } from './key-store.js'
import { keyedMapEntries, keyedMapGet, keyedMapKeys } from '@chronolog/protocol'
import { unsealRecipientBox } from './sealed-boxes.js'
import { CAS_GRANT_MIN_HOLDERS, INLINE_LOCKBOX_BYTES, readLockboxFromSet, resolveGrantedBox, writeLockboxGrant, writeLockboxSet } from './lockbox-set.js'
import type { FactStore } from './fact-store.js'
import { resolveTopicName } from './topic-names.js'
import {
  MEMBER_POLICY_BINDING,
  isAgentMember,
  isOwnerMember,
  matchesPolicy,
  memberAccount,
  memberPolicyOf,
  validMemberPolicy,
  memberPolicyTopic,
  ownerAccountsOf,
  policyHolders,
  type MemberPolicy,
  type PolicyMember,
} from './group-policy.js'
import type { ApplicationOperation, ApplicationSubmission } from './operation.js'
import type {ObservationPacket} from './observations.js'
import type {
  AdmissionRoster,
  GroupMemberKeys,
  GroupSealedBox,
  KeyGroupEpoch,
  KeyGroupState,
  KeysTopicState,
  LocalPendingOp,
  MemberRecord,
  SealedRecipientBox,
} from './session-model.js'

/** AEAD associated data of a `chronolog-group-box/v1` payload: bound to the log, registry, group, epoch and encoding. */
function groupBoxAad(logId: string, registry: string, group: string, epoch: number, keyCommitment: string, encoding: 'json' | 'bytes'): Uint8Array {
  return utf8(canonicalJson(['chronolog-group-box/v1', logId, registry, group, epoch, keyCommitment, encoding]))
}

const HASH = /^[0-9a-f]{64}$/u
const mailboxKeys=new Map<string,string>()
const recipientKeys=new Map<string,string>()
function epochRecipientKey(key:Uint8Array,scopeLogId:string,group:string,epoch:number):string {
  const id=JSON.stringify([epochKeyCommitment(key),scopeLogId,group,epoch]),known=recipientKeys.get(id)
  if(known!==undefined)return known
  const pair=deriveEpochRecipientKeyPair(key,{scopeLogId,group,epoch})
  try {
    const value=bytesToHex(pair.publicKey)
    if(recipientKeys.size>=1024)recipientKeys.clear()
    recipientKeys.set(id,value)
    return value
  } finally {pair.secretKey.fill(0)}
}
function mailboxVerifyKey(key:Uint8Array):string {
  const commitment=epochKeyCommitment(key),known=mailboxKeys.get(commitment)
  if(known!==undefined)return known
  const pair=deriveEpochMailboxKeyPair(key),value=bytesToHex(pair.publicKey)
  pair.seed.fill(0)
  if(mailboxKeys.size>=1024)mailboxKeys.clear()
  mailboxKeys.set(commitment,value)
  return value
}

/** Retained row keys never become candidates for authoring or decrypting child envelopes. */
function sealedKeySlot(logId: string, registry: string, group: string): string {
  return `$sealed:${logId}:${keyGroupSlot(group, registry)}`
}

/** Holders (box recipients and tree leaves) of a key group's latest epoch. */
export function latestEpochHolders(state: KeyGroupState | undefined): string[] {
  const entry = state !== undefined && state.currentEpoch >= 0 ? state.epochs[String(state.currentEpoch)] : undefined
  if (entry === undefined) return []
  return [...new Set([...keyedMapKeys(entry.boxes), ...(entry.activeMembers ?? [])])].sort()
}

function isTreeEpochEntry(entry: KeyGroupEpoch | undefined): boolean {
  return entry !== undefined && (
    typeof entry.treeRef === 'string' ||
    entry.suite === KEY_TREE_SUITE_MLKEM
  )
}

/** Effective policy (and distribution) of one envelope key group. */
export type EffectiveKeysPolicy = Required<Pick<KeysPolicy, 'rotateOnRemove' | 'minSuite' | 'paddingBucketBytes' | 'hideEnvelopeAuthor' | 'distribution'>> & {
  readonly maxOpsPerEpoch?: number
  readonly autoTreeThreshold?: number
  readonly history?: 'from-join'
}

/** Who reads a key group's history: every member (`visible`, the chain from the current epoch) or only from its join. */
export type GroupHistory = 'visible' | 'from-join'

type OpOptions = { readonly operationId?: string; readonly authorTimestampMs?: bigint }

/** CAS inputs remain held until the enclosing signed operation owns their graph durably. */
export interface PreparedKeyUpdates {
  readonly updates: TopicUpdate[]
  readonly publications: readonly CasPublication[]
}

export interface InvitationCapsule {
  readonly format: 'chronolog-invitation-capsule/v1'
  readonly logId: string
  readonly permit: ReceivePermit
  readonly boxes: readonly EpochKeyBox[]
}
export interface PrepareInvitationInput {
  readonly id: string
  readonly source: string
  readonly generation: string
  readonly publicKey: string
  readonly wrapKey: string
  readonly groups?: readonly string[]
}
export interface ReceiveBridgeView {
  readonly bridge:ReceiveBridge
  readonly live:boolean
  readonly capability:string
  readonly epochs:readonly (ReceiveEpoch & {readonly box:EpochKeyBox|null;readonly chainCommitment:string})[]
}
export type ReceiveBridgeChain=readonly (Omit<ReceiveEpoch,'group'|'mailboxVerifyKey'> & {readonly mailboxHash:string;readonly prev?:EpochChainLink})[]
function receiveBridgeChainCommitment(chain:ReceiveBridgeChain):string {
  check(Array.isArray(chain) && chain.length>0 && chain.length<=1024,'RECEIVE_BRIDGE_CHAIN_INVALID')
  let digest=bytesToHex(sha256Sync(utf8('chronolog/receive-bridge-chain/v1')))
  const headers:ReceiveBridgeChain=chain
  for(const header of headers) {
    check(header && Object.keys(header).sort().join(',')===(header.prev===undefined?'epoch,keyCommitment,mailboxHash,scopeLogId':'epoch,keyCommitment,mailboxHash,prev,scopeLogId') &&
      Number.isSafeInteger(header.epoch) && header.epoch>=0 && [header.scopeLogId,header.keyCommitment,header.mailboxHash].every(v=>typeof v==='string' && HASH.test(v)) &&
      (header.prev===undefined || isEpochChainLink(header.prev)),'RECEIVE_BRIDGE_CHAIN_INVALID')
    digest=bytesToHex(sha256Sync(utf8(digest+':'+canonicalJson(header as unknown as JsonValue))))
  }
  return digest
}
export interface DeviceBridgeKeys {
  readonly format:'chronolog-device-bridge-capsule/v1'
  readonly logId:string
  readonly bridge:ReceiveBridge
  readonly permit:ReceivePermit
  readonly boxes:readonly EpochKeyBox[]
  readonly exposures:readonly AdmissionEvidence[]
}
export interface ReceiveBridgeCapsule {
  readonly format:'chronolog-receive-bridge/v1'
  /** Prepared public evidence; hydrate missing CAS statelessly before opening. */
  readonly packet:ObservationPacket
  readonly chains:Readonly<Record<string,ReceiveBridgeChain>>
}
/** Authority is prepared evidence: hydrate missing public CAS using verifyStep /
 * readNodes before acceptance when its sequence exceeds one bounded packet. */
export interface DeviceBridgeCapsule extends DeviceBridgeKeys {readonly authority:ObservationPacket}

interface PreparedKeyUpdate {
  readonly update: TopicUpdate
  readonly publication?: CasPublication
}

export interface KeyGroupTraceEvent {
  readonly action: 'install-key' | 'rotate-epoch' | 'rewrap-pending'
  readonly group: string
  readonly epoch: number
  readonly opId?: string
}

export interface KeyGroupsOptions {
  readonly logId: string
  readonly privateLog: boolean
  /** Immutable original recipient keyboxes retained by a branch, keyed by source log id. */
  readonly sealedKeyScopes?: Readonly<Record<string, KeysTopicState>>
  readonly blindHostMode: boolean
  readonly device: ApplicationDevice
  readonly store: BytesStore
  /** Store key prefix of the log (`v2/<logId>`). */
  readonly prefix: string
  readonly cas: ContentAddressedStore
  readonly facts: FactStore
  /** The session's main kernel (private registries, topic bindings, `$keys` queries). */
  readonly kernel: () => TopicKernel
  /** Keep a captured kernel alive through asynchronous queries and execution hydration. */
  readonly retainKernel: (kernel: TopicKernel) => () => void
  /** Kernel whose `$*` state drives control decisions (`$keys` reads). */
  readonly controlView: () => TopicKernel
  readonly roster: () => AdmissionRoster
  readonly member: (publicKey: string) => MemberRecord | null
  readonly isAdministrator: (publicKey: string) => boolean
  readonly isWriter: (publicKey: string) => boolean
  readonly submit: (input: ApplicationSubmission) => Promise<ApplicationOperation>
  /** Wait for queued materialization (reads below then see the latest state). */
  readonly flush: () => Promise<void>
  readonly onTrace?: (event: KeyGroupTraceEvent) => void
}

export class KeyGroups {
  readonly #o: KeyGroupsOptions
  readonly #self: string
  /** Every key-group epoch key and TreeKEM seed this replica holds (commitment-keyed). */
  readonly #keys: KeyStore
  /** Topic hash last scanned for lockboxes, per key-bearing topic (unchanged topics are not rescanned). */
  readonly #scannedKeyTopics = new Map<string, string>()
  readonly #missingTreeCasHashes = new Set<string>()
  #groupBindingsMemo: { readonly reducersHash: string; readonly bindings: ReadonlyMap<string, string> } | null = null
  #privateRegistriesMemo: { readonly reducersHash: string; readonly topics: readonly string[] } | null = null
  #sealedKeyScopesScanned = false

  constructor(options: KeyGroupsOptions) {
    this.#o = options
    this.#self = options.device.identity.publicKey
    this.#keys = new KeyStore(options.store, options.prefix)
  }

  // ---- key store ----

  /** Load one persisted key entry (`rest` below `v2/<logId>/`); true when it was a key entry. */
  hydrate(rest: string, value: Uint8Array): boolean {
    return rest.startsWith(KeyStore.STORE_SEGMENT) && this.#keys.hydrate(rest, value)
  }

  isKeyEntry(rest: string): boolean { return rest.startsWith(KeyStore.STORE_SEGMENT) }

  /** Held keys to try for an envelope of `(group, epoch)`, the on-log commitment first. */
  candidates(group: string, epoch: number): Uint8Array[] {
    return this.#keys.candidates(keyGroupSlot(group), epoch, this.#onLogCommitment(group, epoch))
  }

  /** Epochs of the default group this replica holds keys for. */
  get heldDefaultEpochs(): number { return this.#keys.epochs(DEFAULT_KEY_GROUP).length }

  /** TreeKEM nodes lockbox opening is blocked on (pulled with `cas-want` and from `casMirrors`). */
  missingTreeHashes(): readonly string[] { return [...this.#missingTreeCasHashes] }

  get missingTreeCount(): number { return this.#missingTreeCasHashes.size }

  #emitTrace(event: KeyGroupTraceEvent): void {
    const fn = this.#o.onTrace
    if (fn === undefined) return
    try { fn(event) } catch { /* diagnostic observer must never interfere with key management */ }
  }

  /** Install a key for `(group, epoch)` (default group unless given; `registry` for private groups). */
  async installEpochKey(epoch: number, key: Uint8Array, group: string = DEFAULT_KEY_GROUP, registry: string = KEYS_REGISTRY): Promise<void> {
    check(Number.isSafeInteger(epoch) && epoch >= 0 && key instanceof Uint8Array && key.length === 32, 'EPOCH_KEY_INVALID')
    check(typeof group === 'string' && group.length > 0, 'GROUP_ID_INVALID')
    const entry=this.keyGroupState(group,registry)?.epochs?.[String(epoch)]
    if (entry?.mailboxVerifyKey && epochKeyCommitment(key)===entry.keyCommitment) check(mailboxVerifyKey(key)===entry.mailboxVerifyKey,'EPOCH_MAILBOX_KEY_MISMATCH')
    if (entry?.recipientKey && epochKeyCommitment(key)===entry.keyCommitment) check(epochRecipientKey(key,entry.scopeLogId,group,epoch)===entry.recipientKey,'EPOCH_RECIPIENT_KEY_MISMATCH')
    await this.#keys.install(keyGroupSlot(group, registry), epoch, key)
    this.#emitTrace({ action: 'install-key', group, epoch })
  }

  /** Zero every held key; `purgeStore` also deletes the persisted copies. */
  async wipe(purgeStore: boolean): Promise<void> {
    this.#keys.wipe()
    this.#scannedKeyTopics.clear()
    this.#sealedKeyScopesScanned = false
    if (purgeStore) await this.#keys.purgePersisted()
  }

  /** Every held key by key-store slot and epoch (on-log commitment preferred), for the recovery vault. */
  heldGroupKeys(parseSlot: (slot: string) => { readonly registry: string; readonly group: string } | null): Record<string, Record<string, string>> {
    const groups: Record<string, Record<string, string>> = {}
    for (const slot of this.#keys.groups()) {
      const parsed = parseSlot(slot)
      if (parsed === null) continue
      const byEpoch: Record<string, string> = {}
      for (const ep of this.#keys.epochs(slot)) {
        const key = this.groupKey(parsed.group, ep, undefined, parsed.registry) ?? this.#keys.get(slot, ep)
        if (key !== undefined) byEpoch[String(ep)] = bytesToHex(key)
      }
      groups[slot] = byEpoch
    }
    return groups
  }

  // ---- registry reads ----

  keysStateFrom(kernel: TopicKernel): KeysTopicState {
    const raw = kernel.topicReadonly('$keys') as KeysTopicState | null
    if (raw === null || typeof raw !== 'object' || raw.groups === null || typeof raw.groups !== 'object') return { groups: {} }
    return raw
  }

  /** The public envelope-group registry `$keys` (`groups`, recovery vault). */
  keysState(): KeysTopicState {
    return this.keysStateFrom(this.#o.controlView())
  }

  keysPolicy(group: string = DEFAULT_KEY_GROUP, kernel?: TopicKernel): EffectiveKeysPolicy {
    const state = this.keysStateFrom(kernel ?? this.#o.controlView()).groups[group]
    const raw = state?.policy
    check(raw?.minSuite === undefined || raw.minSuite === KEY_BOX_SUITE_MLKEM, 'KEY_BOX_SUITE_INVALID')
    return {
      rotateOnRemove: raw?.rotateOnRemove !== false,
      minSuite: KEY_BOX_SUITE_MLKEM,
      paddingBucketBytes:
        typeof raw?.paddingBucketBytes === 'number' && Number.isSafeInteger(raw.paddingBucketBytes) && raw.paddingBucketBytes >= 0
          ? raw.paddingBucketBytes
          : 0,
      hideEnvelopeAuthor: raw?.hideEnvelopeAuthor === true,
      distribution: state?.distribution === 'tree' ? 'tree' : 'flat',
      ...(typeof raw?.maxOpsPerEpoch === 'number' && Number.isSafeInteger(raw.maxOpsPerEpoch) && raw.maxOpsPerEpoch >= 1
        ? { maxOpsPerEpoch: raw.maxOpsPerEpoch }
        : {}),
      ...(typeof raw?.autoTreeThreshold === 'number' && Number.isSafeInteger(raw.autoTreeThreshold) && raw.autoTreeThreshold >= 2
        ? { autoTreeThreshold: raw.autoTreeThreshold }
        : {}),
      ...(raw?.history === 'from-join' ? { history: 'from-join' as const } : {}),
    }
  }

  /** A key group's on-log state: `$keys.groups[group]`, or `<registry>.groups[group]` for private groups. */
  keyGroupState(group: string, registry: string = KEYS_REGISTRY, kernel?: TopicKernel): KeyGroupState | undefined {
    if (registry === KEYS_REGISTRY) return this.keysStateFrom(kernel ?? this.#o.controlView()).groups[group]
    const raw = (kernel ?? this.#o.kernel()).topicReadonly(registry) as { readonly groups?: Record<string, KeyGroupState> } | null
    const g = raw !== null && typeof raw === 'object' ? raw.groups?.[group] : undefined
    return g !== null && typeof g === 'object' ? g : undefined
  }

  currentGroupEpoch(group: string, registry: string = KEYS_REGISTRY, kernel?: TopicKernel): number {
    const ep = this.keyGroupState(group, registry, kernel)?.currentEpoch
    if (typeof ep === 'number' && ep >= 0) return ep
    const held = this.#keys.epochs(keyGroupSlot(group, registry))
    return held.length > 0 ? held[held.length - 1]! : -1
  }

  /** Current epoch of envelope key group `group` (read from the main kernel). */
  currentEpoch(group: string = DEFAULT_KEY_GROUP): number {
    return this.currentGroupEpoch(group, KEYS_REGISTRY, this.#o.kernel())
  }

  writableEpoch(group: string = DEFAULT_KEY_GROUP): number {
    const epoch = this.currentEpoch(group)
    check((this.keyGroupState(group)?.minimumWriteEpoch ?? -1) <= epoch, 'KEY_ROTATION_REQUIRED')
    return epoch
  }

  /** On-log `keyCommitment` of `(group, epoch)` (undefined until that epoch materializes). */
  #onLogCommitment(group: string, epoch: number, kernel?: TopicKernel, registry: string = KEYS_REGISTRY): string | undefined {
    const entry = this.keyGroupState(group, registry, kernel)?.epochs?.[String(epoch)]
    return typeof entry?.keyCommitment === 'string' ? entry.keyCommitment : undefined
  }

  /**
   * The held key for `(group, epoch)` whose commitment matches the registry (before the epoch is on
   * the log, the first installed candidate). A losing concurrent rotation's key is never selected.
   */
  groupKey(group: string, epoch: number, kernel?: TopicKernel, registry: string = KEYS_REGISTRY): Uint8Array | undefined {
    const entry=this.keyGroupState(group,registry,kernel)?.epochs?.[String(epoch)]
    const key=this.#keys.get(keyGroupSlot(group, registry), epoch, this.#onLogCommitment(group, epoch, kernel, registry))
    if(key!==undefined && entry?.mailboxVerifyKey && mailboxVerifyKey(key)!==entry.mailboxVerifyKey)return undefined
    if(key!==undefined && entry?.recipientKey && epochRecipientKey(key,entry.scopeLogId,group,epoch)!==entry.recipientKey)return undefined
    return key
  }

  /**
   * Read an existing content object's original default-group key. Ancestor
   * keys remain in their immutable recipient scopes, never in child envelopes.
   */
  contentKey(sourceLogId: string, epoch: number): Uint8Array | undefined {
    if (!HASH.test(sourceLogId) || !Number.isSafeInteger(epoch) || epoch < 0) return undefined
    if (sourceLogId === this.#o.logId) return this.groupKey(DEFAULT_KEY_GROUP, epoch)
    const entry = this.#o.sealedKeyScopes?.[sourceLogId]?.groups?.[DEFAULT_KEY_GROUP]?.epochs?.[String(epoch)]
    if (!entry || !HASH.test(entry.keyCommitment) || !HASH.test(entry.scopeLogId)) return undefined
    return this.#keys.get(sealedKeySlot(sourceLogId, KEYS_REGISTRY, DEFAULT_KEY_GROUP), epoch, entry.keyCommitment)
  }

  /**
   * Preserve this reader's existing access across a fork, even when epoch zero
   * was installed locally before any on-log key grant. Only this device gets a
   * new box; every other original recipient and any tree record stays intact.
   * The returned public boxes contain no plaintext epoch keys or recovery vault.
   */
  async retainedReadScope(): Promise<KeysTopicState> {
    const groups: Record<string, KeyGroupState> = {}
    const device = this.#o.device
    const self = { wrapKey: device.wrapKey.publicKey }
    for (const [group, state] of Object.entries(this.keysState().groups)) {
      const epochs: Record<string, KeyGroupEpoch> = structuredClone(state.epochs)
      let currentEpoch = state.currentEpoch
      for (const epoch of this.#keys.epochs(keyGroupSlot(group, KEYS_REGISTRY))) {
        const key = this.groupKey(group, epoch)
        if (key === undefined) continue
        const entry = epochs[String(epoch)]
        const scopeLogId = entry?.scopeLogId ?? this.#o.logId
        check(HASH.test(scopeLogId), 'GROUP_EPOCH_SCOPE_INVALID')
        const scope = this.#groupScope(group, KEYS_REGISTRY, scopeLogId)
        let box = keyedMapGet(entry?.boxes, this.#self) ?? null
        if (box !== null) {
          try {
            const opened = await this.openBox(box, scope, epoch)
            const matches = epochKeyCommitment(opened) === epochKeyCommitment(key)
            opened.fill(0)
            if (!matches) box = null
          } catch { box = null }
        }
        box ??= await this.sealBoxForMember(self, key, scope, epoch, undefined, this.keysPolicy(group).minSuite)
        check(box !== null, 'BRANCH_RETAINED_KEY_BOX_UNAVAILABLE')
        epochs[String(epoch)] = {
          epoch, scopeLogId, keyCommitment: epochKeyCommitment(key), suite: box.suite,
          ...entry,
          boxes: { ...Object.fromEntries(keyedMapEntries(entry?.boxes)), [this.#self]: box },
        }
        currentEpoch = Math.max(currentEpoch, epoch)
      }
      groups[group] = { ...state, currentEpoch, epochs }
    }
    return { groups }
  }

  /** Default-group epoch keys this replica holds (on-log commitment matches). */
  exportEpochKeys(): ReadonlyMap<number, Uint8Array> {
    const out = new Map<number, Uint8Array>()
    for (const ep of this.#keys.epochs(DEFAULT_KEY_GROUP)) {
      const key = this.groupKey(DEFAULT_KEY_GROUP, ep)
      if (key !== undefined) out.set(ep, key.slice())
    }
    return out
  }

  /** Key group a topic is bound to (`$reducers.topics[t].group`; `default` when unbound). */
  topicGroup(topic: string, kernel: TopicKernel = this.#o.kernel()): string {
    return this.groupBindings(kernel).get(topic) ?? selfIdentifiedGroupOf(topic) ?? DEFAULT_KEY_GROUP
  }

  /** Topic -> non-default key group bindings (memoized per `$reducers` hash). */
  groupBindings(kernel: TopicKernel = this.#o.kernel()): ReadonlyMap<string, string> {
    const reducersHash = kernel.topicHash('$reducers') ?? ''
    if (this.#groupBindingsMemo?.reducersHash === reducersHash) return this.#groupBindingsMemo.bindings
    const reducers = kernel.topicReadonly('$reducers') as { readonly topics?: Record<string, { readonly group?: unknown }> } | null
    const bindings = new Map<string, string>()
    for (const [name, b] of Object.entries(reducers?.topics ?? {})) {
      if (typeof b?.group === 'string') bindings.set(name, b.group)
    }
    this.#groupBindingsMemo = { reducersHash, bindings }
    return bindings
  }

  /**
   * True when the log has any non-default envelope key group (in `$keys.groups`), any legacy
   * `$reducers` group binding, or any non-default private-group reducer/topic in `kernel`.
   * Full-kernel materialized snapshots are sealed under the `default` epoch key only, so
   * exporting them while non-default groups exist would leak subgroup state to default-only members.
   */
  hasNonDefaultGroups(kernel: TopicKernel = this.#o.kernel()): boolean {
    for (const id of Object.keys(this.keysState().groups)) {
      if (id !== DEFAULT_KEY_GROUP) return true
    }
    for (const id of Object.keys(this.keysStateFrom(kernel).groups)) {
      if (id !== DEFAULT_KEY_GROUP) return true
    }
    if (this.groupBindings(kernel).size > 0) return true
    for (const topic of Object.keys(kernel.allReducerTopics())) {
      const g = selfIdentifiedGroupOf(topic)
      if (g !== null && g !== DEFAULT_KEY_GROUP) return true
    }
    return false
  }

  /** Private key-group registry topics (bound to `chronolog/groups:privateGroups`), memoized per `$reducers` hash. */
  #privateRegistries(kernel: TopicKernel): readonly string[] {
    const reducersHash = kernel.topicHash('$reducers') ?? ''
    if (this.#privateRegistriesMemo?.reducersHash === reducersHash) return this.#privateRegistriesMemo.topics
    const reducers = kernel.topicReadonly('$reducers') as { readonly topics?: Record<string, { readonly module?: string; readonly export?: string }> } | null
    const topics: string[] = []
    for (const [topicName, binding] of Object.entries(reducers?.topics ?? {})) {
      if (isControlTopic(topicName)) continue
      if (binding?.module === 'chronolog/groups' && binding.export === 'privateGroups') topics.push(topicName)
    }
    this.#privateRegistriesMemo = { reducersHash, topics }
    return topics
  }

  /**
   * HPKE / TreeKEM scope of a key group: the log id for the default group, otherwise bound to the
   * group (and its registry), so a box for one group never opens as another group's key.
   */
  #groupScope(group: string, registry: string = KEYS_REGISTRY, logId: string = this.#o.logId): string {
    if (registry === KEYS_REGISTRY) return group === DEFAULT_KEY_GROUP ? logId : `${logId}:group:${group}`
    return `${logId}:group:${registry}:${group}`
  }

  /** `minSuite` a group's lockboxes must meet (private groups follow the default envelope group). */
  #groupMinSuite(group: string, registry: string): KeyBoxSuite {
    return this.keysPolicy(registry === KEYS_REGISTRY ? group : DEFAULT_KEY_GROUP).minSuite
  }

  // ---- sealing & envelopes ----

  async sealBoxForMember(
    member: { readonly wrapKey?: string },
    key: Uint8Array,
    scope: string,
    epoch: number,
    requestedSuite?: KeyBoxSuite,
    minSuite: KeyBoxSuite = this.keysPolicy().minSuite,
  ): Promise<EpochKeyBox | null> {
    check((requestedSuite === undefined || requestedSuite === KEY_BOX_SUITE_MLKEM) && minSuite === KEY_BOX_SUITE_MLKEM, 'KEY_BOX_SUITE_INVALID')
    check(typeof member.wrapKey === 'string' && /^[0-9a-f]{2368}$/u.test(member.wrapKey), 'MLKEM_WRAP_KEY_REQUIRED')
    return hpkeSealEpochKey(member.wrapKey, key, scope, epoch)
  }

  /** Open an HPKE box addressed to this device. */
  openBox(box: EpochKeyBox, scope: string, epoch: number): Promise<Uint8Array> {
    const device = this.#o.device
    return hpkeOpenEpochKey(device.wrapKey.privateKey, device.wrapKey.publicKey, box, scope, epoch)
  }

  async encryptOperationEnvelope(options: {
    readonly epochKey: Uint8Array
    readonly epoch: number
    readonly opBytes: Uint8Array
    readonly logIdBytes: Uint8Array
    readonly opIdBytes: Uint8Array
    readonly authorBytes: Uint8Array
    readonly group: string
  }): Promise<EncryptedOperationEnvelope> {
    const policy = this.keysPolicy(options.group)
    const envAuthor = policy.hideEnvelopeAuthor ? ANONYMOUS_AUTHOR : options.authorBytes
    const aad = envelopeAad(options.logIdBytes, options.opIdBytes, envAuthor, options.group)
    const enc = await encryptEpochPayload(
      options.epochKey,
      BigInt(options.epoch),
      options.opBytes,
      aad,
      undefined,
      { paddingBucketBytes: policy.paddingBucketBytes },
    )
    const baseEnv: EncryptedOperationEnvelope = {
      version: 1,
      logId: options.logIdBytes,
      opId: options.opIdBytes,
      author: envAuthor,
      epoch: options.epoch,
      nonce: enc.nonce,
      ciphertext: enc.ciphertext,
      ...(options.group === DEFAULT_KEY_GROUP ? {} : { group: options.group }),
    }
    // A destination host cannot authenticate a foreign operation's author role
    // from this epoch. The tag proves the forwarding participant holds the
    // destination group's key; ordered replay decides original permissions.
    if (!policy.hideEnvelopeAuthor && bytesToHex(options.logIdBytes) === this.#o.logId) return baseEnv
    const mailboxKp = deriveEpochMailboxKeyPair(options.epochKey)
    const mailboxTag = signMLDSA65Sync(mailboxKp.seed, envelopeMailboxSigningBytes(baseEnv))
    return { ...baseEnv, mailboxTag }
  }

  /**
   * Reconnect rewrapping: if this device authored offline encrypted ops under an older epoch of
   * their key group and the group has since rotated to a newer epoch that we hold (and we are still
   * a writer), re-encrypt the EXACT original SignedOperation bytes under the newest epoch so peers
   * can decrypt them without changing opId, authorTimestampMs, or signature.
   */
  /** Pending records last found current, by the `$keys`/`$reducers` state they were checked against. */
  readonly #rewrapCurrent = new WeakMap<object, { readonly state: string; readonly envelope: string }>()

  /**
   * True when `pending`'s current envelope is sealed under the on-log key of its epoch (that epoch
   * has materialized with this commitment). Only such an envelope settles on delivery: one sealed
   * under a key that lost a concurrent rotation stays pending, to be rewrapped.
   */
  sealedUnderOnLogKey(pending: Readonly<LocalPendingOp>): boolean {
    const kernel = this.#o.kernel()
    const group = this.#o.facts.envelopeGroup(pending.currentEnvelopeDigest) ?? this.topicGroup(pending.core.updates[0]?.topic ?? '', kernel)
    return this.#onLogCommitment(group, pending.currentEpoch, kernel) === pending.currentCommitment
  }

  async rewrapPendingLocalOps(kernel: TopicKernel): Promise<boolean> {
    if (!this.#o.privateLog || this.#o.blindHostMode) return false
    if (!this.#o.isWriter(this.#self)) return false
    let rewrapped = false
    // Delivered own ops (`noteDelivered`) found behind the newest epoch settle instead of rewrapping.
    const settled: string[] = []
    const newest = new Map<string, { readonly epoch: number; readonly key: Uint8Array; readonly commitment: string } | null>()
    // A pending op found current against this `$keys` / `$reducers` state (with its key held) stays
    // current until either changes: it is not examined again on every pass.
    const stateSig = `${kernel.topicHash(KEYS_REGISTRY) ?? ''}|${kernel.topicHash('$reducers') ?? ''}`
    for (const [opId, pending] of [...this.#o.facts.pendingLocalOps()]) {
      // Records are rewrapped in place, so the check also names the record's own current envelope.
      const checked = this.#rewrapCurrent.get(pending)
      if (checked !== undefined && checked.state === stateSig && checked.envelope === pending.currentEnvelopeDigest) continue
      const checkSig = { state: stateSig, envelope: pending.currentEnvelopeDigest }
      // Topic group bindings are immutable, so the op's group never changes after authoring: the
      // current envelope's header names it (no need to decode the op).
      const group = this.#o.facts.envelopeGroup(pending.currentEnvelopeDigest) ?? this.topicGroup(pending.core.updates[0]?.topic ?? '', kernel)
      let head = newest.get(group)
      if (head === undefined) {
        const epoch = this.currentGroupEpoch(group, KEYS_REGISTRY, kernel)
        const key = epoch < 0 ? undefined : this.groupKey(group, epoch, kernel)
        head = key === undefined ? null : { epoch, key, commitment: epochKeyCommitment(key) }
        newest.set(group, head)
      }
      if (head === null) continue
      const { epoch: newestEpoch, key: newestKey, commitment: newestCommitment } = head
      if (pending.currentEpoch > newestEpoch) { this.#rewrapCurrent.set(pending, checkSig); continue }
      // Same epoch is only rewrapped when it was sealed under a key that lost a concurrent rotation.
      if (pending.currentEpoch === newestEpoch && (
        pending.currentCommitment === newestCommitment ||
        this.#onLogCommitment(group, pending.currentEpoch, kernel) === pending.currentCommitment
      )) { this.#rewrapCurrent.set(pending, checkSig); continue }
      // A host or peer stored it: it cannot be recalled, so a new envelope would hide nothing. One
      // sealed under a key that lost a concurrent rotation is rewrapped (readers cannot open it).
      // Likewise, never rewrap a valid op across an unlinked (`history: 'from-join'`) chain break,
      // or pre-join data would be retroactively exposed to post-join newcomers.
      const validOnLog = this.#onLogCommitment(group, pending.currentEpoch, kernel) === pending.currentCommitment
      if (validOnLog) {
        if (this.#o.facts.isDelivered(pending.currentEnvelopeDigest)) {
          settled.push(opId)
          continue
        }
        const gState = this.keyGroupState(group, KEYS_REGISTRY, kernel)
        if (gState !== undefined) {
          let crossesUnlinked = false
          for (let ep = pending.currentEpoch + 1; ep <= newestEpoch; ep++) {
            const entry = gState.epochs[String(ep)]
            if (entry !== undefined && entry.prev === undefined) { crossesUnlinked = true; break }
          }
          if (crossesUnlinked) {
            settled.push(opId)
            continue
          }
        }
      }
      const env = await this.encryptOperationEnvelope({
        epochKey: newestKey,
        epoch: newestEpoch,
        opBytes: pending.raw,
        logIdBytes: hexToBytes(this.#o.logId),
        opIdBytes: hexToBytes(opId),
        authorBytes: hexToBytes(this.#self),
        group,
      })
      const envelopeBytes = encodeEncryptedEnvelope(env)
      await this.#o.facts.rewrapPending(opId, {
        envelope: env,
        envelopeBytes,
        envelopeDigest: bytesToHex(encryptedEnvelopeDigest(envelopeBytes)),
        epoch: newestEpoch,
        commitment: newestCommitment,
      })
      this.#emitTrace({ action: 'rewrap-pending', group, epoch: newestEpoch, opId })
      rewrapped = true
    }
    if (settled.length > 0) await this.#o.facts.dropSettled(settled)
    return rewrapped
  }

  // ---- lockbox opening ----

  async #storeTreeNodeSeeds(seeds: ReadonlyMap<string, Uint8Array>): Promise<void> {
    for (const [pubKeyHash, seed] of seeds) await this.#keys.install(TREE_SEED_GROUP, 0, seed, pubKeyHash)
  }

  /** Open one HPKE lockbox for `(slot, epoch)` and install it if it matches `commitment`. */
  async #openLockbox(slot: string, scope: string, epoch: number, commitment: string, box: EpochKeyBox, verifyKey?:string): Promise<boolean> {
    // A replaced lockbox (wrap-key rotation) is a new attempt; a failed one is never retried.
    const attempt = `${scope}:${commitment}:${box.suite}:${box.encapsulatedKey.slice(0, 64)}`
    if (this.#keys.isFailed(slot, epoch, attempt)) return false
    try {
      const plainKey = await this.openBox(box, scope, epoch)
      if (epochKeyCommitment(plainKey) !== commitment || (verifyKey!==undefined && mailboxVerifyKey(plainKey)!==verifyKey)) { plainKey.fill(0); this.#keys.markFailed(slot, epoch, attempt); return false }
      await this.#keys.install(slot, epoch, plainKey, commitment)
      return true
    } catch {
      this.#keys.markFailed(slot, epoch, attempt) // wrong wrap key or corrupted lockbox
      return false
    }
  }

  /**
   * Open every epoch of one key group addressed to this device (TreeKEM `treeRef` or flat box)
   * whose on-log commitment it does not hold yet. Missing tree nodes are recorded for
   * `missingTreeHashes()`.
   */
  async #openGroupEpochs(group: string, registry: string, state: KeyGroupState, retainedScope?: string): Promise<boolean> {
    const slot = retainedScope === undefined ? keyGroupSlot(group, registry) : sealedKeySlot(retainedScope, registry, group)
    const device = this.#o.device
    let unlockedAny = false
    for (const entry of Object.values(state.epochs ?? {})) {
      const commitment = entry.keyCommitment
      if (typeof commitment !== 'string' || !HASH.test(entry.scopeLogId ?? '') || this.#keys.has(slot, entry.epoch, commitment)) continue
      const scope = this.#groupScope(group, registry, entry.scopeLogId)
      if (typeof entry.treeRef === 'string') {
        const hash = tryParseCasRef(entry.treeRef)
        if (hash !== null && !this.#keys.isFailed(slot, entry.epoch, `${commitment}:${entry.treeRef}`)) {
          try {
            const opened = await openTreeEpochFromCas({
              rootHash: hash,
              getCas: async h => (await this.#o.cas.get(h, 'public'))?.bytes ?? null,
              scope,
              keyCommitment: commitment,
              wrapPrivateKey: device.wrapKey.privateKey,
              wrapPublicKeyHex: device.wrapKey.publicKey,
              cachedNodeSeeds: this.#keys.view(TREE_SEED_GROUP, 0),
            })
            if (opened.ok && epochKeyCommitment(opened.epochKey) === commitment && (!entry.mailboxVerifyKey || mailboxVerifyKey(opened.epochKey)===entry.mailboxVerifyKey)) {
              await this.#keys.install(slot, entry.epoch, opened.epochKey, commitment)
              await this.#storeTreeNodeSeeds(opened.derivedSeeds)
              unlockedAny = true
              continue
            }
            if (opened.ok) opened.epochKey.fill(0)
            if (!opened.ok && opened.missingHashes.length > 0) {
              for (const missing of opened.missingHashes) this.#missingTreeCasHashes.add(missing)
            } else {
              this.#keys.markFailed(slot, entry.epoch, `${commitment}:${entry.treeRef}`)
            }
          } catch {
            // Corrupt tree node or not in the active tree; a flat box below may still open.
            this.#keys.markFailed(slot, entry.epoch, `${commitment}:${entry.treeRef}`)
          }
        }
      }
      const box = await this.#epochBox(entry, this.#self)
      if (box === undefined) continue
      if (await this.#openLockbox(slot, scope, entry.epoch, commitment, box, entry.mailboxVerifyKey)) unlockedAny = true
    }
    if (await this.#walkChain(slot, group, registry, state)) unlockedAny = true
    return unlockedAny
  }

  /** The AEAD context of epoch `next`'s chain link (both sides' scope logs and on-log commitments). */
  #chainContext(group: string, registry: string, next: KeyGroupEpoch, prev: KeyGroupEpoch): EpochChainContext {
    return {
      registry,
      group,
      next: { scopeLogId: next.scopeLogId, epoch: next.epoch, keyCommitment: next.keyCommitment },
      prev: { scopeLogId: prev.scopeLogId, epoch: prev.epoch, keyCommitment: prev.keyCommitment },
    }
  }

  /**
   * Derive older epoch keys from held newer ones by walking the group's backward chain (newest
   * first, so one pass descends as far as the links reach). Only keys matching the on-log
   * commitment are installed; a link that fails to open is never retried.
   */
  async #walkChain(slot: string, group: string, registry: string, state: KeyGroupState): Promise<boolean> {
    let derived = false
    const entries = Object.values(state.epochs ?? {})
      .filter(e => e !== null && typeof e === 'object' && Number.isSafeInteger(e.epoch) && e.prev !== undefined)
      .sort((a, b) => b.epoch - a.epoch)
    for (const entry of entries) {
      const prev = state.epochs[String(entry.epoch - 1)]
      if (prev === undefined || !HASH.test(prev.keyCommitment) || !HASH.test(prev.scopeLogId) || !HASH.test(entry.scopeLogId)) continue
      if (this.#keys.has(slot, prev.epoch, prev.keyCommitment)) continue
      const key = this.#keys.get(slot, entry.epoch, entry.keyCommitment)
      if (key === undefined) continue
      const attempt = `chain:${entry.keyCommitment}:${entry.prev!.nonce}`
      if (this.#keys.isFailed(slot, prev.epoch, attempt)) continue
      const opened = await openEpochChainLink(key, entry.prev!, this.#chainContext(group, registry, entry, prev))
      if (opened === null || (prev.mailboxVerifyKey!==undefined && mailboxVerifyKey(opened)!==prev.mailboxVerifyKey)) { opened?.fill(0); this.#keys.markFailed(slot, prev.epoch, attempt); continue }
      await this.#keys.install(slot, prev.epoch, opened, prev.keyCommitment)
      opened.fill(0)
      derived = true
    }
    return derived
  }

  /**
   * The chain link field (`prev`) of a rotation of `group` to `epoch` under `key`: the previous
   * epoch's on-log key sealed under the new one. Empty when there is no previous epoch, `link` is
   * false, or this replica does not hold the previous epoch's on-log key (the rotation is then a
   * chain break, and the previous epoch keeps its lockboxes).
   */
  async #chainLinkField(group: string, registry: string, epoch: number, key: Uint8Array, link: boolean): Promise<Record<string, JsonValue>> {
    if (!link || epoch <= 0) return {}
    const prev = this.keyGroupState(group, registry)?.epochs?.[String(epoch - 1)]
    if (prev === undefined || !HASH.test(prev.keyCommitment) || !HASH.test(prev.scopeLogId)) return {}
    const prevKey = this.groupKey(group, epoch - 1, undefined, registry)
    if (prevKey === undefined) return {}
    const next = { epoch, scopeLogId: this.#o.logId, keyCommitment: epochKeyCommitment(key), boxes: {} } as KeyGroupEpoch
    const linkValue: EpochChainLink = await wrapEpochChainLink(key, prevKey, this.#chainContext(group, registry, next, prev))
    return { prev: { nonce: linkValue.nonce, ciphertext: linkValue.ciphertext } }
  }

  /**
   * Whether a rotation of `group` to recipients `recipients` may link back: always under
   * `history: 'visible'`; under `'from-join'` only when every recipient already holds the latest
   * epoch (a newcomer must never reach older epochs).
   */
  #mayLink(state: KeyGroupState | undefined, history: GroupHistory, recipients: Iterable<string>): boolean {
    if (history !== 'from-join') return true
    const holders = new Set(latestEpochHolders(state))
    for (const pk of recipients) if (!holders.has(pk)) return false
    return true
  }

  /**
   * Open this device's lockboxes in every key group: the envelope groups of `$keys` (read from a
   * blind control kernel) and the private groups of every `privateGroups` registry topic (read
   * from a full replica kernel). A registry is rescanned only when its hash changed (or a TreeKEM
   * node is still missing); a key is installed only when it matches the on-log `keyCommitment`,
   * and a lockbox that failed to open is never retried.
   */
  async unsealAvailable(kernel: TopicKernel): Promise<boolean> {
    if (this.#o.blindHostMode) return false
    let unlockedAny = false
    const retryMissingTrees = this.#missingTreeCasHashes.size > 0
    const keysHash = kernel.topicHash('$keys') ?? ''
    if (this.#o.privateLog && kernel.blindHostMode && (this.#scannedKeyTopics.get(KEYS_REGISTRY) !== keysHash || this.#missingTreeCasHashes.size > 0)) {
      this.#scannedKeyTopics.set(KEYS_REGISTRY, keysHash)
      this.#missingTreeCasHashes.clear()
      for (const [group, state] of Object.entries(this.keysStateFrom(kernel).groups)) {
        if (await this.#openGroupEpochs(group, KEYS_REGISTRY, state)) unlockedAny = true
      }
    }
    // A branch's ancestor boxes retain only their original recipients. These
    // scoped keys are deliberately outside `$keys` admission/grant/rotation.
    if ((kernel.blindHostMode || !this.#o.privateLog) && (!this.#sealedKeyScopesScanned || retryMissingTrees)) {
      this.#sealedKeyScopesScanned = true
      for (const [logId, keys] of Object.entries(this.#o.sealedKeyScopes ?? {})) {
        if (!HASH.test(logId) || keys === null || typeof keys !== 'object') continue
        for (const [group, state] of Object.entries(keys.groups ?? {})) {
          if (state !== null && typeof state === 'object' && await this.#openGroupEpochs(group, KEYS_REGISTRY, state, logId)) unlockedAny = true
        }
      }
    }
    // Private registries live in the encrypted partition (never in a blind control kernel).
    for (const registry of kernel.blindHostMode || !this.#o.privateLog ? [] : this.#privateRegistries(kernel)) {
      const hash = kernel.topicHash(registry) ?? ''
      if (this.#scannedKeyTopics.get(registry) === hash) continue
      this.#scannedKeyTopics.set(registry, hash)
      const raw = kernel.topicReadonly(registry) as { readonly groups?: Record<string, KeyGroupState> } | null
      for (const [group, state] of Object.entries(raw?.groups ?? {})) {
        if (state !== null && typeof state === 'object' && await this.#openGroupEpochs(group, registry, state)) unlockedAny = true
      }
    }
    return unlockedAny
  }

  /**
   * `grantGroupBoxes` fields for a `$keys` grant. In a large group (latest epoch held by at least
   * CAS_GRANT_MIN_HOLDERS members) the boxes go to a public-CAS grant node (`epochBoxesRef`), so
   * the public `$keys` state keeps a small `{ ref }` per granted epoch instead of a ~2.4 KB box
   * and stays far below the topic-state limit; smaller groups grant inline.
   */
  async #grantUpdate(member: string, epochBoxes: Record<string, EpochKeyBox>, group: string = DEFAULT_KEY_GROUP): Promise<PreparedKeyUpdate> {
    const header = (fields: Record<string, JsonValue>): TopicUpdate => ({
      topic: '$keys', input: { action: 'grantGroupBoxes', ...(group === DEFAULT_KEY_GROUP ? {} : { group }), member, ...fields },
    })
    if (latestEpochHolders(this.keysState().groups[group]).length < CAS_GRANT_MIN_HOLDERS &&
        JSON.stringify(epochBoxes).length <= INLINE_LOCKBOX_BYTES) return { update: header({ epochBoxes: epochBoxes as unknown as JsonValue }) }
    const publication = await this.#o.cas.beginPublication()
    try {
      const epochBoxesRef = await writeLockboxGrant(member, epochBoxes, (bytes, links) => publication.cas.put(bytes, links, 'public'))
      return { update: header({ epochBoxesRef }), publication }
    } catch (error) {
      await publication.abort().catch(() => {})
      throw error
    }
  }

  /** A `$keys` epoch's box for `publicKey`: inline, behind a grant `{ ref }`, or in the epoch's lockbox set. */
  async #epochBox(entry: KeyGroupEpoch, publicKey: string): Promise<EpochKeyBox | undefined> {
    const value = keyedMapGet(entry.boxes, publicKey) as unknown
    if (value === undefined) return this.#setBox(entry, publicKey)
    const found = await resolveGrantedBox(value, entry.epoch, async h => (await this.#o.cas.get(h, 'public'))?.bytes ?? null)
    if ('missing' in found) { this.#missingTreeCasHashes.add(found.missing); return undefined }
    return found.box ?? undefined
  }

  /**
   * `publicKey`'s box in an epoch's CAS lockbox set (`boxesRef`), when it holds the epoch. A
   * missing node is recorded for `missingTreeHashes()` (pulled like TreeKEM nodes).
   */
  async #setBox(entry: KeyGroupEpoch, publicKey: string): Promise<EpochKeyBox | undefined> {
    if (typeof entry.boxesRef !== 'string' || !(entry.activeMembers ?? []).includes(publicKey)) return undefined
    const found = await readLockboxFromSet(entry.boxesRef, publicKey, async h => (await this.#o.cas.get(h, 'public'))?.bytes ?? null)
    if ('missing' in found) { this.#missingTreeCasHashes.add(found.missing); return undefined }
    return found.box ?? undefined
  }

  // ---- grants & rotation ----

  #trackExposures = false

  /** Persist potential exposure before publishing any box/tree that can release this key. */
  async #recordExposures(group: string, key: Uint8Array, members: Iterable<GroupMemberKeys>, force = false, linkedParent?:KeyGroupEpoch): Promise<void> {
    const admission = this.#o.kernel().topicReadonly('$admission') as {admission?:{observationSources?:unknown};members?:Record<string,{observation?:unknown}>} | null
    if (!force && !this.#trackExposures && admission?.admission?.observationSources === undefined &&
        !Object.values(admission?.members ?? {}).some(member => member.observation !== undefined) &&
        !this.#o.facts.evidenceList().some(evidence => evidence.kind === 'key-exposure')) return
    const recipients=[...members]
    if(recipients.length===0)return
    const state=this.keyGroupState(group),keys=[key],owned:Uint8Array[]=[]
    const root=Object.values(state?.epochs??{}).find(e=>e.keyCommitment===epochKeyCommitment(key))
    let current=linkedParent ?? root
    let currentKey=linkedParent ? this.groupKey(group,linkedParent.epoch) : key
    if(linkedParent) {check(currentKey!==undefined,'KEY_EXPOSURE_HISTORY_UNAVAILABLE');keys.push(currentKey)}
    try {
      while(current?.prev) {
        const previous=state?.epochs[String(current.epoch-1)]
        check(previous!==undefined && currentKey!==undefined,'KEY_EXPOSURE_HISTORY_UNAVAILABLE')
        const opened=await openEpochChainLink(currentKey,current.prev,this.#chainContext(group,KEYS_REGISTRY,current,previous))
        check(opened!==null,'KEY_EXPOSURE_CHAIN_INVALID')
        owned.push(opened)
        check(!previous.mailboxVerifyKey || mailboxVerifyKey(opened)===previous.mailboxVerifyKey,'KEY_EXPOSURE_CHAIN_INVALID')
        keys.push(opened);current=previous;currentKey=opened
      }
      const seen=new Set<string>()
      for(const exposedKey of keys) {
        const commitment=epochKeyCommitment(exposedKey)
        if(seen.has(commitment))continue
        seen.add(commitment)
        for(const member of recipients) {
          const recipient={publicKey:member.publicKey,...(member.wrapKey?{wrapKey:member.wrapKey}:{})}
          await this.#o.facts.addEvidence(signKeyExposure(this.#o.logId,group,exposedKey,recipient) as unknown as AdmissionEvidence)
        }
      }
    } finally {for(const opened of owned)opened.fill(0)}
    this.#o.facts.emit()
  }

  /** Retain exposure of every known envelope-group key holder before maintained admission. */
  async recordKnownExposures(): Promise<void> {
    this.#trackExposures = true
    await this.#o.flush()
    for (const [group,state] of Object.entries(this.keysState().groups)) {
      for (const entry of Object.values(state.epochs)) {
        const key=this.groupKey(group,entry.epoch)
        if (key === undefined) continue
        const recipients=[...new Set([...keyedMapKeys(entry.boxes),...(entry.activeMembers??[])])]
        // Historical boxes outlive roster membership. A removed recipient still represents
        // potential disclosure even when its wrapping key is no longer available. Evidence
        // can name that signing identity alone; new grants still require memberKeys().
        await this.#recordExposures(group,key,recipients.map(publicKey=>{
          const wrapKey=this.#o.member(publicKey)?.wrapKey ??
            (publicKey===this.#self ? this.#o.device.wrapKey.publicKey : undefined)
          return {publicKey,...(wrapKey ? {wrapKey} : {})}
        }),true)
      }
    }
  }

  /** Publish no secret until its exact receive permission and potential exposure are durable. */
  async prepareInvitation(input: PrepareInvitationInput): Promise<InvitationCapsule> {
    await this.#o.flush()
    check(this.#o.privateLog && this.#o.isAdministrator(this.#self),'INVITATION_ADMIN_REQUIRED')
    const groups=[...new Set(input.groups ?? [DEFAULT_KEY_GROUP])].sort()
    if(groups.includes(DEFAULT_KEY_GROUP) && (this.keyGroupState(DEFAULT_KEY_GROUP)?.currentEpoch ?? -1)<0) {
      const initialized=await this.rotateEpoch()
      check((await initialized.operation.materialized()).outcome==='accepted','INVITATION_GROUP_UNSUPPORTED')
    }
    const epochs=groups.map(group=>{
      const state=this.keyGroupState(group),entry=state?.epochs[String(state.currentEpoch)]
      check(state!==undefined && entry!==undefined && this.keysPolicy(group).history!=='from-join','INVITATION_GROUP_UNSUPPORTED')
      return {group,epoch:entry.epoch,scopeLogId:entry.scopeLogId,keyCommitment:entry.keyCommitment,mailboxVerifyKey:entry.mailboxVerifyKey ?? ''}
    })
    const permit=normalizeReceivePermit({id:input.id,source:input.source,generation:input.generation,publicKey:input.publicKey,wrapKey:input.wrapKey,epochs})
    const existing=await this.#o.kernel().query('$admission',{kind:'receivePermit',id:permit.id}) as {permit:ReceivePermit;live:boolean}|null
    if(existing!==null)check(existing.live && canonicalJson(existing.permit as unknown as JsonValue)===canonicalJson(permit as unknown as JsonValue),'INVITATION_ID_CONFLICT')
    else {
      const op=await this.#o.submit({operationId:'receive-permit-'+permit.id,visibility:'public',awaitMaterialized:true,updates:[{topic:'$admission',input:{action:'createReceivePermit',permit:permit as unknown as JsonValue}}]})
      check((await op.materialized()).outcome==='accepted','INVITATION_PERMISSION_REJECTED')
    }
    const retainedKey=this.#o.prefix+'/invitation/'+permit.id
    const retained=await this.#o.store.get(retainedKey)
    if(retained!==null)return JSON.parse(new TextDecoder().decode(retained)) as InvitationCapsule
    const boxes:EpochKeyBox[]=[]
    for(const entry of permit.epochs) {
      const key=this.groupKey(entry.group,entry.epoch)
      check(key!==undefined,'INVITATION_KEY_UNAVAILABLE')
      await this.#recordExposures(entry.group,key,[{publicKey:permit.publicKey,wrapKey:permit.wrapKey}],true)
      const box=await this.sealBoxForMember({wrapKey:permit.wrapKey},key,this.#groupScope(entry.group,KEYS_REGISTRY,entry.scopeLogId),entry.epoch)
      check(box!==null,'INVITATION_KEY_UNAVAILABLE');boxes.push(box)
    }
    const capsule:InvitationCapsule={format:'chronolog-invitation-capsule/v1',logId:this.#o.logId,permit,boxes}
    await this.#o.store.put(retainedKey,utf8(canonicalJson(capsule as unknown as JsonValue)))
    return capsule
  }

  /** The receive permit is independent of membership. Decrypted keys never authorize an op. */
  async openInvitation(capsule: InvitationCapsule): Promise<ReceivePermit> {
    await this.#o.flush()
    check(capsule?.format==='chronolog-invitation-capsule/v1' && capsule.logId===this.#o.logId &&
      Object.keys(capsule).sort().join(',')==='boxes,format,logId,permit','INVITATION_INVALID')
    const permit=normalizeReceivePermit(capsule.permit)
    check(permit.publicKey===this.#self && permit.wrapKey===this.#o.device.wrapKey.publicKey,'INVITATION_RECIPIENT_MISMATCH')
    check(Array.isArray(capsule.boxes) && capsule.boxes.length===permit.epochs.length,'INVITATION_INVALID')
    const boxes:readonly EpochKeyBox[]=capsule.boxes
    for(const box of boxes)check(box && Object.keys(box).sort().join(',')==='ciphertext,encapsulatedKey,suite' && box.suite===KEY_BOX_SUITE_MLKEM &&
      typeof box.encapsulatedKey==='string' && /^[0-9a-f]{2176}$/.test(box.encapsulatedKey) && typeof box.ciphertext==='string' && /^[0-9a-f]{96}$/.test(box.ciphertext),'INVITATION_INVALID')
    const row=await this.#o.kernel().query('$admission',{kind:'receivePermit',id:permit.id}) as {permit:ReceivePermit;live:boolean}|null
    check(row?.live===true && canonicalJson(row.permit as unknown as JsonValue)===canonicalJson(permit as unknown as JsonValue),'INVITATION_PERMISSION_UNAVAILABLE')
    return this.#openReceivedKeys(permit,boxes)
  }

  async #openReceivedKeys(permit:ReceivePermit,boxes:readonly EpochKeyBox[]):Promise<ReceivePermit> {
    check(permit.publicKey===this.#self && permit.wrapKey===this.#o.device.wrapKey.publicKey,'INVITATION_RECIPIENT_MISMATCH')
    check(boxes.length===permit.epochs.length,'INVITATION_INVALID')
    for(const box of boxes)check(box && Object.keys(box).sort().join(',')==='ciphertext,encapsulatedKey,suite' && box.suite===KEY_BOX_SUITE_MLKEM &&
      typeof box.encapsulatedKey==='string' && /^[0-9a-f]{2176}$/.test(box.encapsulatedKey) && typeof box.ciphertext==='string' && /^[0-9a-f]{96}$/.test(box.ciphertext),'INVITATION_INVALID')
    const opened:{group:string;epoch:number;key:Uint8Array}[]=[]
    try {
      for(const [i,e] of permit.epochs.entries()) {
        const group=this.keyGroupState(e.group),entry=group?.epochs[String(e.epoch)]
        check(group?.currentEpoch===e.epoch && entry?.scopeLogId===e.scopeLogId && entry.keyCommitment===e.keyCommitment && entry.mailboxVerifyKey===e.mailboxVerifyKey,'INVITATION_EPOCH_CHANGED')
        const key=await hpkeOpenEpochKey(this.#o.device.wrapKey.privateKey,this.#o.device.wrapKey.publicKey,boxes[i]!,this.#groupScope(e.group,KEYS_REGISTRY,e.scopeLogId),e.epoch)
        opened.push({group:e.group,epoch:e.epoch,key})
        check(epochKeyCommitment(key)===e.keyCommitment && mailboxVerifyKey(key)===e.mailboxVerifyKey,'INVITATION_KEY_MISMATCH')
      }
      for(const {group,epoch,key} of opened)await this.installEpochKey(epoch,key,group)
      return permit
    } finally {for(const {key} of opened)key.fill(0)}
  }

  #initialReleaseEpoch: Promise<void> | null = null
  async ensureReleaseEpoch(group: string): Promise<void> {
    if ((this.keyGroupState(group)?.currentEpoch ?? -1) >= 0) return
    check(group === DEFAULT_KEY_GROUP, 'GROUP_NOT_FOUND')
    if (!this.#initialReleaseEpoch) {
      this.#initialReleaseEpoch = (async () => {
        const original = this.groupKey(group, 0)
        const {operation} = await this.rotateEpoch({group, ...(original ? {newEpochKey:original} : {})})
        const result = await operation.materialized()
        check(result.outcome === 'accepted' || (this.keyGroupState(group)?.currentEpoch ?? -1) >= 0, 'RELEASE_EPOCH_UNAVAILABLE')
      })().finally(() => { this.#initialReleaseEpoch = null })
    }
    await this.#initialReleaseEpoch
  }

  /** Release ciphertext keeps its original key across membership changes. Only retained
   * releases get a compact key wrap in the next group epoch. */
  async releaseKey(group: string, epoch: number, id: string): Promise<Uint8Array | null> {
    check(HASH.test(id), 'CONTENT_RELEASE_KEY_INVALID')
    const state = this.keyGroupState(group)
    const source = state?.epochs[String(epoch)]?.scopeLogId ?? this.#o.logId
    const context = utf8(canonicalJson(['chronolog/release-key/v1', source, group, epoch, id]))
    const original = this.groupKey(group, epoch)
    if (original) {
      const material = await crypto.subtle.importKey('raw', new Uint8Array(original), 'HKDF', false, ['deriveBits'])
      return new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF', hash:'SHA-256', salt:new Uint8Array(32), info:new Uint8Array(context)}, material, 256))
    }
    const wrap = state?.releaseKeys?.[epoch+'/'+id]
    const current = state && this.groupKey(group, state.currentEpoch)
    if (!state || !wrap || !current) return null
    return decryptEpochPayload(current, {epoch:BigInt(state.currentEpoch), nonce:hexToBytes(wrap.nonce), ciphertext:hexToBytes(wrap.ciphertext)}, context)
  }

  async #releaseWraps(group: string, epoch: number, key: Uint8Array): Promise<Record<string, JsonValue>> {
    const rows = await this.#o.kernel().query('$publications', {kind:'retainedReleaseKeys',group})
    const wraps:Record<string, JsonValue> = {}
    if (!Array.isArray(rows)) return wraps
    for (const {id,epoch:origin} of rows as unknown as {id:string;epoch:number}[]) {
      const slot = origin+'/'+id
      if (Object.hasOwn(wraps,slot)) continue
      const secret = await this.releaseKey(group,origin,id)
      check(secret, 'RETAINED_RELEASE_KEY_MISSING')
      try {
        const scope = this.keyGroupState(group)?.epochs[String(origin)]?.scopeLogId ?? this.#o.logId
        const context = utf8(canonicalJson(['chronolog/release-key/v1', scope, group, origin, id]))
        const wrapped = await encryptEpochPayload(key, BigInt(epoch), secret, context)
        wraps[slot] = {nonce:bytesToHex(wrapped.nonce), ciphertext:bytesToHex(wrapped.ciphertext)}
      } finally { secret.fill(0) }
    }
    return Object.keys(wraps).length ? {releaseKeys:wraps} : {}
  }

  /** Establish decryption-only recipients; no group principal enters membership. */
  async prepareReceiveBridge(raw:ReceiveBridge):Promise<void> {
    await this.#o.flush()
    check(this.#o.privateLog && this.#o.isAdministrator(this.#self),'RECEIVE_BRIDGE_ADMIN_REQUIRED')
    const bridge=normalizeReceiveBridge(raw)
    for (const group of bridge.groups) this.writableEpoch(group)
    if(bridge.groups.includes(DEFAULT_KEY_GROUP) && (this.keyGroupState(DEFAULT_KEY_GROUP)?.currentEpoch ?? -1)<0) {
      check((await (await this.rotateEpoch()).operation.materialized()).outcome==='accepted','RECEIVE_BRIDGE_GROUP_UNAVAILABLE')
    }
    const old=await this.#o.kernel().query('$keys',{kind:'receiveBridge',id:bridge.id}) as ReceiveBridgeView|null
    if(old)check(old.live && canonicalJson(old.bridge as unknown as JsonValue)===canonicalJson(bridge as unknown as JsonValue),'RECEIVE_BRIDGE_ID_CONFLICT')
    else {
      const op=await this.#o.submit({operationId:'receive-bridge-'+bridge.id,visibility:'public',awaitMaterialized:true,updates:[{topic:'$keys',input:{action:'createReceiveBridge',bridge:bridge as unknown as JsonValue}}]})
      check((await op.materialized()).outcome==='accepted','RECEIVE_BRIDGE_PERMISSION_REJECTED')
    }
    const established=await this.#o.kernel().query('$keys',{kind:'receiveBridge',id:bridge.id}) as ReceiveBridgeView|null
    check(established?.live===true,'RECEIVE_BRIDGE_PERMISSION_UNAVAILABLE')
    for(const group of bridge.groups) {
      const state=this.keyGroupState(group),entry=state?.epochs[String(state.currentEpoch)]
      check(entry!==undefined && this.keysPolicy(group).history!=='from-join','RECEIVE_BRIDGE_GROUP_UNAVAILABLE')
      if(await this.#epochBox(entry,bridge.sourceRecipient.mailboxVerifyKey))continue
      const key=this.groupKey(group,entry.epoch)
      check(key!==undefined,'RECEIVE_BRIDGE_KEY_UNAVAILABLE')
      const recipient={publicKey:bridge.sourceRecipient.mailboxVerifyKey,wrapKey:bridge.sourceRecipient.recipientKey}
      await this.#recordExposures(group,key,[recipient],true)
      const box=await this.sealBoxForMember(recipient,key,this.#groupScope(group,KEYS_REGISTRY,entry.scopeLogId),entry.epoch)
      check(box!==null,'RECEIVE_BRIDGE_KEY_UNAVAILABLE')
      const op=await this.#o.submit({operationId:'receive-bridge-box-'+bridge.id+'-'+group+'-'+entry.epoch,visibility:'public',awaitMaterialized:true,
        updates:[{topic:'$keys',input:{action:'grantGroupBoxes',group,member:recipient.publicKey,epochBoxes:{[String(entry.epoch)]:box}} as unknown as JsonValue}]})
      check((await op.materialized()).outcome==='accepted','RECEIVE_BRIDGE_BOX_REJECTED')
    }
  }

  /** Called only after independently checking the target replay and native device grant. */
  receiveBridgeChains(view:ReceiveBridgeView):Readonly<Record<string,ReceiveBridgeChain>> {
    const result:Record<string,ReceiveBridgeChain>={}
    for(const e of view.epochs) {
      const state=this.keyGroupState(e.group),chain:ReceiveBridgeChain[number][]=[]
      let entry=state?.epochs[String(e.epoch)]
      check(entry?.keyCommitment===e.keyCommitment && entry.scopeLogId===e.scopeLogId,'RECEIVE_BRIDGE_EPOCH_CHANGED')
      while(entry) {
        check(chain.length<1024 && typeof entry.mailboxVerifyKey==='string','RECEIVE_BRIDGE_CHAIN_INVALID')
        chain.push({epoch:entry.epoch,scopeLogId:entry.scopeLogId,keyCommitment:entry.keyCommitment,mailboxHash:bytesToHex(sha256Sync(utf8(entry.mailboxVerifyKey))),...(entry.prev?{prev:entry.prev}:{})})
        if(!entry.prev)break
        entry=state?.epochs[String(entry.epoch-1)]
        check(entry!==undefined,'RECEIVE_BRIDGE_CHAIN_INVALID')
      }
      check(receiveBridgeChainCommitment(chain)===e.chainCommitment,'RECEIVE_BRIDGE_EPOCH_CHANGED')
      result[e.group]=chain
    }
    return result
  }

  #recoveryInbox: {enrollment:string;publicKey:string;secretKey:Uint8Array} | null = null
  unlockRecoveryInbox(enrollment:string, publicKey:string, secret:Uint8Array):void {
    check(HASH.test(enrollment) && secret.length===64,'RECEIVE_BRIDGE_INVALID')
    this.lockRecoveryInbox()
    this.#recoveryInbox = {enrollment,publicKey,secretKey:secret.slice()}
  }
  lockRecoveryInbox():void {
    this.#recoveryInbox?.secretKey.fill(0)
    this.#recoveryInbox = null
  }
  async rewrapReceiveBridge(target:string,view:ReceiveBridgeView,chains:Readonly<Record<string,ReceiveBridgeChain>>,device:{publicKey:string;wrapKey:string;generation:string}):Promise<DeviceBridgeKeys> {
    await this.#o.flush()
    const bridge=normalizeReceiveBridge(view.bridge),sourceRecipient=bridge.sourceRecipient
    check(bridge.source===this.#o.logId && view.live && HASH.test(target),'RECEIVE_BRIDGE_UNAVAILABLE')
    if ('enrollment' in sourceRecipient) {
      const current = await this.#o.kernel().query('$admission',{kind:'recoveryRecipient'})
      check(canonicalJson(current) === canonicalJson(sourceRecipient), 'RECEIVE_BRIDGE_RECOVERY_CHANGED')
    } else {
      const current=this.keyGroupState(sourceRecipient.group), entry=current?.epochs[String(current.currentEpoch)]
      check(current?.currentEpoch===sourceRecipient.epoch && entry?.scopeLogId===sourceRecipient.scopeLogId && entry.keyCommitment===sourceRecipient.keyCommitment &&
        entry.mailboxVerifyKey===sourceRecipient.mailboxVerifyKey && entry.recipientKey===sourceRecipient.recipientKey,'RECEIVE_BRIDGE_SOURCE_EPOCH_CHANGED')
    }
    const epochs=view.epochs.map(({box:_,chainCommitment:__,...e})=>e)
    check(epochs.length===bridge.groups.length && epochs.every((e,i)=>e.group===bridge.groups[i]),'RECEIVE_BRIDGE_INVALID')
    check(chains && typeof chains==='object' && !Array.isArray(chains) && Object.keys(chains).length===epochs.length &&
      Object.values(chains).every(chain=>Array.isArray(chain) && chain.length>0 && chain.length<=1024) && Object.values(chains).reduce((n,chain)=>n+chain.length,0)<=4096,'RECEIVE_BRIDGE_CHAIN_LIMIT')
    check(view.epochs.every(e=>chains[e.group] && receiveBridgeChainCommitment(chains[e.group]!)===e.chainCommitment),'RECEIVE_BRIDGE_CHAIN_INVALID')
    const id=bytesToHex(sha256Sync(utf8(canonicalJson([target,bridge as unknown as JsonValue,device.generation,device.publicKey,device.wrapKey,epochs,view.epochs.map(e=>e.chainCommitment)]))))
    const permit=normalizeReceivePermit({id,source:this.#o.logId,generation:device.generation,publicKey:device.publicKey,wrapKey:device.wrapKey,epochs})
    const cacheKey=this.#o.prefix+'/receive-bridge-outgoing/'+id,retained=await this.#o.store.get(cacheKey)
    if(retained!==null)return JSON.parse(new TextDecoder().decode(retained)) as DeviceBridgeKeys
    let secretKey:Uint8Array
    if ('enrollment' in sourceRecipient) {
      const inbox = this.#recoveryInbox
      check(inbox?.enrollment===sourceRecipient.enrollment && inbox.publicKey===sourceRecipient.recipientKey, 'RECEIVE_BRIDGE_RECOVERY_LOCKED')
      secretKey=inbox.secretKey.slice()
    } else {
      const key=this.groupKey(sourceRecipient.group,sourceRecipient.epoch)
      check(key!==undefined,'RECEIVE_BRIDGE_SOURCE_KEY_UNAVAILABLE')
      const pair=deriveEpochRecipientKeyPair(key,sourceRecipient)
      check(bytesToHex(pair.publicKey)===sourceRecipient.recipientKey,'RECEIVE_BRIDGE_SOURCE_KEY_MISMATCH')
      secretKey=pair.secretKey
    }
    const boxes:EpochKeyBox[]=[],exposures:AdmissionEvidence[]=[]
    try {
      for(const e of view.epochs) {
        check(e.box!==null,'RECEIVE_BRIDGE_BOX_MISSING')
        const scope=this.#groupScope(e.group,KEYS_REGISTRY,e.scopeLogId)
        const key=await hpkeOpenEpochKey(secretKey,sourceRecipient.recipientKey,e.box,scope,e.epoch)
        const opened:Uint8Array[]=[]
        try {
          check(epochKeyCommitment(key)===e.keyCommitment && mailboxVerifyKey(key)===e.mailboxVerifyKey,'RECEIVE_BRIDGE_KEY_MISMATCH')
          const chain=chains[e.group]!
          check(chain[0]!.epoch===e.epoch && chain[0]!.scopeLogId===e.scopeLogId && chain[0]!.keyCommitment===e.keyCommitment,'RECEIVE_BRIDGE_CHAIN_INVALID')
          let ancestorKey=key
          for(const [i,header] of chain.entries()) {
            check(epochKeyCommitment(ancestorKey)===header.keyCommitment && bytesToHex(sha256Sync(utf8(mailboxVerifyKey(ancestorKey))))===header.mailboxHash,'RECEIVE_BRIDGE_CHAIN_INVALID')
            const exposure=signKeyExposure(target,e.group,ancestorKey,{publicKey:device.publicKey,wrapKey:device.wrapKey}) as unknown as AdmissionEvidence
            exposures.push(exposure)
            // Every reachable historical key is durably named before publishing any ciphertext.
            await this.#o.store.put(cacheKey+'/exposure/'+e.group+'/'+header.epoch,utf8(canonicalJson(exposure as unknown as JsonValue)))
            const previous=chain[i+1]
            if(previous) {
              check(header.prev!==undefined && previous.epoch===header.epoch-1,'RECEIVE_BRIDGE_CHAIN_INVALID')
              const prior=await openEpochChainLink(ancestorKey,header.prev,{registry:KEYS_REGISTRY,group:e.group,next:header,prev:previous})
              check(prior!==null,'RECEIVE_BRIDGE_CHAIN_INVALID');opened.push(prior);ancestorKey=prior
            } else check(header.prev===undefined,'RECEIVE_BRIDGE_CHAIN_INVALID')
          }
          const box=await hpkeSealEpochKey(device.wrapKey,key,scope,e.epoch,KEY_BOX_SUITE_MLKEM)
          boxes.push(box)
        } finally {key.fill(0);for(const prior of opened)prior.fill(0)}
      }
    } finally {secretKey.fill(0)}
    const result:DeviceBridgeKeys={format:'chronolog-device-bridge-capsule/v1',logId:target,bridge,permit,boxes,exposures}
    await this.#o.store.put(cacheKey,utf8(JSON.stringify(result)))
    return result
  }

  async openReceiveBridge(capsule:DeviceBridgeKeys,exposures:readonly KeyExposure[]):Promise<ReceivePermit> {
    await this.#o.flush()
    check(capsule?.format==='chronolog-device-bridge-capsule/v1' && capsule.logId===this.#o.logId,'RECEIVE_BRIDGE_INVALID')
    const bridge=normalizeReceiveBridge(capsule.bridge),permit=normalizeReceivePermit(capsule.permit)
    check(permit.source===bridge.source && permit.epochs.length===bridge.groups.length && permit.epochs.every((e,i)=>e.group===bridge.groups[i]),'RECEIVE_BRIDGE_INVALID')
    const row=await this.#o.kernel().query('$keys',{kind:'receiveBridge',id:bridge.id}) as ReceiveBridgeView|null
    check(row?.live===true && canonicalJson(row.bridge as unknown as JsonValue)===canonicalJson(bridge as unknown as JsonValue),'RECEIVE_BRIDGE_PERMISSION_UNAVAILABLE')
    check(await this.#o.kernel().query('$admission',{kind:'authorityDevice',source:permit.source,generation:permit.generation,publicKey:permit.publicKey,wrapKey:permit.wrapKey})===true,'RECEIVE_BRIDGE_DEVICE_UNAUTHORIZED')
    for(const e of permit.epochs) {
      const state=this.keyGroupState(e.group)
      let entry=state?.epochs[String(e.epoch)],count=0
      check(state?.currentEpoch===e.epoch && entry?.keyCommitment===e.keyCommitment && entry.scopeLogId===e.scopeLogId,'RECEIVE_BRIDGE_EPOCH_CHANGED')
      while(entry) {
        check(++count<=1024,'RECEIVE_BRIDGE_CHAIN_LIMIT')
        const current=entry
        check(exposures.some(x=>x.payload.group===e.group && x.payload.keyCommitment===current.keyCommitment && x.payload.mailboxVerifyKey===current.mailboxVerifyKey &&
          x.payload.recipient.publicKey===permit.publicKey && x.payload.recipient.wrapKey===permit.wrapKey),'RECEIVE_BRIDGE_EXPOSURE_MISSING')
        if(!entry.prev)break
        entry=state?.epochs[String(entry.epoch-1)]
        check(entry!==undefined,'RECEIVE_BRIDGE_CHAIN_INVALID')
      }
    }
    return this.#openReceivedKeys(permit,capsule.boxes)
  }

  /** After independently authorized self-admission, retain ordinary recipient lockboxes. */
  async retainInvitationBoxes(capsule:InvitationCapsule):Promise<ApplicationOperation> {
    const previous=this.#o.member(this.#self)
    if(previous && !previous.observation) {
      check(this.#o.isAdministrator(this.#self),'AUTHORITY_HANDOVER_ADMIN_REQUIRED')
      const current=await this.#o.kernel().query('$admission',{kind:'authorityPolicy',source:capsule.permit.source}) as Record<string,JsonValue>|null
      check(current!==null,'AUTHORITY_HANDOVER_POLICY_MISSING')
      const policy=Object.fromEntries(Object.entries(current).filter(([key])=>key!=='reader'))
      // This target-authorized retirement must survive rollback of the later source condition.
      const retired=await this.#o.submit({operationId:'receive-handover-'+capsule.permit.id,visibility:'public',awaitMaterialized:true,
        updates:[{topic:'$admission',input:{action:'setObservationSource',source:capsule.permit.source,policy,replaceDevices:[this.#self]}}]})
      check((await retired.materialized()).outcome==='accepted','AUTHORITY_HANDOVER_REJECTED')
    }
    const admission=await this.#o.submit({operationId:'receive-admission-'+capsule.permit.id,visibility:'public',awaitMaterialized:true,updates:[{topic:'$admission',input:{action:'admitObserved',source:capsule.permit.source,generation:capsule.permit.generation,
      member:{publicKey:this.#self,wrapKey:this.#o.device.wrapKey.publicKey}}}]})
    check((await admission.materialized()).outcome==='accepted','INVITATION_ADMISSION_REJECTED')
    const updates:TopicUpdate[]=[]
    for(const [i,e] of capsule.permit.epochs.entries()) {
      const entry=this.keyGroupState(e.group)?.epochs[String(e.epoch)]
      if(entry && (keyedMapGet(entry.boxes,this.#self)!==undefined || entry.activeMembers?.includes(this.#self)))continue
      updates.push({topic:'$keys',input:{action:'grantGroupBoxes',group:e.group,member:this.#self,epochBoxes:{[String(e.epoch)]:capsule.boxes[i]!}} as unknown as JsonValue})
    }
    return updates.length ? this.#o.submit({operationId:'receive-boxes-'+capsule.permit.id,visibility:'public',awaitMaterialized:true,updates}) : admission
  }


  /**
   * The one box a member needs: the group's current epoch sealed to `member` (`{}` when it already
   * holds that epoch or this replica lacks its key). The chain reaches every older epoch from it.
   */
  async sealCurrentEpoch(group: string, registry: string, member: GroupMemberKeys): Promise<Record<string, EpochKeyBox>> {
    const state = this.keyGroupState(group, registry)
    if (state === undefined || state.currentEpoch < 0) return {}
    if (registry === KEYS_REGISTRY) this.writableEpoch(group)
    const ep = state.currentEpoch
    const entry = state.epochs[String(ep)]
    if (entry === undefined) return {}
    if (keyedMapGet(entry.boxes, member.publicKey) !== undefined || entry.activeMembers?.includes(member.publicKey) === true) return {}
    const key = this.groupKey(group, ep, undefined, registry)
    if (key === undefined) return {}
    check(HASH.test(entry.scopeLogId), 'GROUP_EPOCH_SCOPE_INVALID')
    if (registry === KEYS_REGISTRY) await this.#recordExposures(group,key,[member])
    const box = await this.sealBoxForMember(member, key, this.#groupScope(group, registry, entry.scopeLogId), ep, undefined, this.#groupMinSuite(group, registry))
    return box === null ? {} : { [String(ep)]: box }
  }

  /** Member records (with wrap keys) for the given public keys; self falls back to this device. */
  memberKeys(publicKeys: Iterable<string>): GroupMemberKeys[] {
    const device = this.#o.device
    const out: GroupMemberKeys[] = []
    for (const pk of publicKeys) {
      const m = this.#o.member(pk)
      const rec: GroupMemberKeys | null = m !== null && m.wrapKey !== undefined
        ? { publicKey: pk, ...(m.wrapKey ? { wrapKey: m.wrapKey } : {}) }
        : pk === this.#self
          ? { publicKey: pk, wrapKey: device.wrapKey.publicKey }
          : null
      check(rec !== null, 'GROUP_MEMBER_WRAP_KEY_MISSING')
      out.push(rec)
    }
    return out
  }

  /**
   * The one key-group rotation builder, respecting the group's distribution (`flat` | `tree`) and
   * `minSuite`. Recipients: every reader for the default group; for other envelope groups `members`
   * when given, otherwise the holders of the latest epoch. Builds `createGroup` for a new envelope
   * group, otherwise `rotateGroupEpoch`, and installs the new key before the op is submitted.
   */
  async buildRotationUpdate(group: string, options: {
    readonly excludeMembers?: readonly string[]
    readonly extraMembers?: readonly GroupMemberKeys[]
    readonly members?: readonly GroupMemberKeys[]
    readonly newEpochKey?: Uint8Array
    readonly epoch?: number
    readonly suite?: KeyBoxSuite | KeyTreeSuite
    readonly mode?: 'flat' | 'tree'
    readonly create?: { readonly distribution?: 'flat' | 'tree'; readonly policy?: KeysPolicy }
    /** Publish the backward chain link (default: unless `history: 'from-join'` forbids it for these recipients). */
    readonly link?: boolean
  } = {}): Promise<{
    readonly epoch: number
    readonly treeRef?: string
    readonly copathBoxes?: number
    readonly publication?: CasPublication
    readonly update: TopicUpdate
  }> {
    check(options.suite === undefined || options.suite === KEY_BOX_SUITE_MLKEM || options.suite === KEY_TREE_SUITE_MLKEM, 'KEY_BOX_SUITE_INVALID')
    const state = this.keysState().groups[group]
    const policy = options.create !== undefined
      ? { ...this.keysPolicy(), ...(options.create.policy ?? {}), distribution: options.create.distribution ?? 'flat' }
      : this.keysPolicy(group)
    const nextEpoch = options.epoch ?? (state?.currentEpoch ?? -1) + 1
    const scope = this.#groupScope(group)
    const exclude = new Set(options.excludeMembers ?? [])
    const recipients = new Map<string, GroupMemberKeys>()
    const bridgeRecipients=await this.#o.kernel().query('$keys',{kind:'receiveBridgeRecipients',group}) as unknown as readonly GroupMemberKeys[]
    const bridgeLabels=new Set(bridgeRecipients.map(m=>m.publicKey))
    const holders=new Set(latestEpochHolders(state))
    const base: readonly GroupMemberKeys[] = options.members ?? (group === DEFAULT_KEY_GROUP
      ? this.#o.roster().members.filter(m => m.reader)
      : this.#o.roster().members.filter(m=>m.reader && holders.has(m.publicKey)))
    for (const m of [...base, ...(options.extraMembers ?? []),...bridgeRecipients]) {
      if (exclude.has(m.publicKey)) continue
      check(typeof m.wrapKey === 'string' && /^[0-9a-f]{2368}$/u.test(m.wrapKey), 'MLKEM_WRAP_KEY_REQUIRED')
      recipients.set(m.publicKey, {
        publicKey: m.publicKey,
        ...(m.wrapKey ? { wrapKey: m.wrapKey } : {}),
      })
    }
    const autoTree = policy.autoTreeThreshold !== undefined && recipients.size >= policy.autoTreeThreshold
    const mode: 'flat' | 'tree' = options.mode ?? (
      options.suite?.startsWith('hpke-tree-')
        ? 'tree'
        : (options.suite !== undefined ? 'flat' : (policy.distribution === 'tree' || autoTree ? 'tree' : 'flat'))
    )
    const header = (fields: Record<string, JsonValue>): TopicUpdate => ({
      topic: '$keys',
      input: options.create !== undefined
        ? {
            action: 'createGroup',
            group,
            ...(options.create.distribution === undefined ? {} : { distribution: options.create.distribution }),
            ...(options.create.policy === undefined ? {} : { policy: options.create.policy as unknown as JsonValue }),
            scopeLogId: this.#o.logId,
            ...fields,
          }
        : { action: 'rotateGroupEpoch', ...(group === DEFAULT_KEY_GROUP ? {} : { group }), scopeLogId: this.#o.logId, ...fields },
    })
    const link = options.create === undefined && (options.link ?? this.#mayLink(state, policy.history ?? 'visible', recipients.keys()))

    if (mode === 'tree' && options.newEpochKey === undefined && [...recipients.keys()].some(pk=>!bridgeLabels.has(pk))) {
      let previousTree: KeyTreeEpochPayload | null = null
      const prevEntry = state !== undefined && state.currentEpoch >= 0 ? state.epochs[String(state.currentEpoch)] : undefined
      if (prevEntry?.treeRef) {
        const prevHash = tryParseCasRef(prevEntry.treeRef)
        if (prevHash !== null) {
          const readRes = await readKeyTreeFromCas(prevHash, async h => (await this.#o.cas.get(h, 'public'))?.bytes ?? null)
          if (readRes.ok) previousTree = readRes.payload
        }
      }
      const requestedSuite = KEY_TREE_SUITE_MLKEM
      const built = await buildTreeEpochUpdate({
        scope,
        epoch: nextEpoch,
        updaterPublicKey: this.#self,
        activeMembers: [...recipients.values()].filter(m=>!bridgeLabels.has(m.publicKey)),
        previousTree,
        ...(requestedSuite === undefined ? {} : { suite: requestedSuite }),
      })
      const chain=await this.#chainLinkField(group,KEYS_REGISTRY,nextEpoch,built.epochKey,link)
      await this.#recordExposures(group,built.epochKey,recipients.values(),false,chain.prev===undefined?undefined:state?.epochs[String(nextEpoch-1)])
      const bridgeBoxes:Record<string,EpochKeyBox>={}
      for(const m of bridgeRecipients)if(recipients.has(m.publicKey)) {
        const box=await this.sealBoxForMember(m,built.epochKey,scope,nextEpoch)
        check(box!==null,'RECEIVE_BRIDGE_KEY_UNAVAILABLE');bridgeBoxes[m.publicKey]=box
      }
      const publication = await this.#o.cas.beginPublication()
      try {
        const treeHash = await writeKeyTreeToCas(built.payload, (bytes, links) => publication.cas.put(bytes, links, 'public'))
        const treeRef = casRef(treeHash)
        await this.installEpochKey(nextEpoch, built.epochKey, group)
        await this.#storeTreeNodeSeeds(built.derivedSeeds)
        return {
          epoch: nextEpoch,
          publication,
          treeRef,
          copathBoxes: built.payload.copathBoxes.length,
          update: header({
            epoch: nextEpoch,
            suite: built.payload.suite,
            keyCommitment: epochKeyCommitment(built.epochKey),
            mailboxVerifyKey: mailboxVerifyKey(built.epochKey),
            recipientKey: epochRecipientKey(built.epochKey,this.#o.logId,group,nextEpoch),
            treeRef,
            ...(Object.keys(bridgeBoxes).length ? {boxes:bridgeBoxes as unknown as JsonValue} : {}),
            ...await this.#releaseWraps(group,nextEpoch,built.epochKey),
            ...chain,
          }),
        }
      } catch (error) {
        // The builder has not published a signed reference yet.
        await publication.abort().catch(() => {})
        throw error
      }
    }

    const key = options.newEpochKey ?? crypto.getRandomValues(new Uint8Array(32))
    await this.installEpochKey(nextEpoch, key, group)
    const flatRequestedSuite: KeyBoxSuite | undefined =
      options.suite === KEY_BOX_SUITE_MLKEM ? options.suite : undefined
    const chain=await this.#chainLinkField(group,KEYS_REGISTRY,nextEpoch,key,link)
    await this.#recordExposures(group,key,recipients.values(),false,chain.prev===undefined?undefined:state?.epochs[String(nextEpoch-1)])
    const boxes: Record<string, EpochKeyBox> = {}
    for (const m of recipients.values()) {
      const box = await this.sealBoxForMember(m, key, scope, nextEpoch, flatRequestedSuite, policy.minSuite)
      if (box !== null) {
        boxes[m.publicKey] = box
      }
    }
    const epochSuite = KEY_BOX_SUITE_MLKEM
    // A large recipient set moves to a public-CAS lockbox set the op names (`boxesRef`), so the
    // rotation op stays far below MAX_CONTROL_OP_BYTES for any group size.
    const inline = JSON.stringify(boxes).length <= INLINE_LOCKBOX_BYTES
    const publication = inline ? undefined : await this.#o.cas.beginPublication()
    try {
      const boxesField: Record<string, JsonValue> = publication === undefined
        ? { boxes: boxes as unknown as JsonValue }
        : { boxesRef: await writeLockboxSet(nextEpoch, boxes, (bytes, links) => publication.cas.put(bytes, links, 'public')) }
      return {
        epoch: nextEpoch,
        ...(publication === undefined ? {} : { publication }),
        update: header({
          epoch: nextEpoch,
          suite: epochSuite,
          keyCommitment: epochKeyCommitment(key),
          mailboxVerifyKey: mailboxVerifyKey(key),
          recipientKey: epochRecipientKey(key,this.#o.logId,group,nextEpoch),
          ...boxesField,
          ...await this.#releaseWraps(group,nextEpoch,key),
          ...chain,
        }),
      }
    } catch (error) {
      await publication?.abort().catch(() => {})
      throw error
    }
  }

  /**
   * `$admission.setMember` companions for a new reader. `visible` history: one lockbox for the
   * current epoch (the chain opens every older one), or, for an administrator of a tree group, a
   * linked tree rotation that adds the reader's leaf. `from-join`: an administrator rotates into a
   * fresh unlinked epoch that includes the reader (a non-administrator admitter leaves the reader to
   * the next administrator rotation). An empty group gets its epoch 0 first.
   */
  async admissionKeyUpdates(target: GroupMemberKeys, history?: GroupHistory): Promise<PreparedKeyUpdates> {
    const updates: TopicUpdate[] = [], publications: CasPublication[] = []
    const append = (built: PreparedKeyUpdate): void => {
      updates.push(built.update)
      if (built.publication !== undefined) publications.push(built.publication)
    }
    try {
      const group = this.keysState().groups[DEFAULT_KEY_GROUP]
      const policy = this.keysPolicy()
      const effective: GroupHistory = history ?? policy.history ?? 'visible'
      const isAdmin = this.#o.isAdministrator(this.#self)
      if (group === undefined || group.currentEpoch < 0) {
        const existingEpoch0 = this.#keys.get(DEFAULT_KEY_GROUP, 0)
        if (effective === 'from-join' && existingEpoch0 !== undefined && isAdmin) {
          append(await this.buildRotationUpdate(DEFAULT_KEY_GROUP, { epoch: 0, newEpochKey: existingEpoch0 }))
          append(await this.buildRotationUpdate(DEFAULT_KEY_GROUP, { epoch: 1, extraMembers: [target], link: false }))
          return { updates, publications }
        }
        append(await this.buildRotationUpdate(DEFAULT_KEY_GROUP, {
          extraMembers: [target],
          ...(existingEpoch0 === undefined ? {} : { newEpochKey: existingEpoch0 }),
        }))
        return { updates, publications }
      }
      const latestIsTree = isTreeEpochEntry(group.epochs[String(group.currentEpoch)])
      const readerCount = this.#o.roster().members.filter(m => m.reader && m.publicKey !== target.publicKey).length + 1
      const wantsTree = policy.distribution === 'tree' || latestIsTree || (policy.autoTreeThreshold !== undefined && readerCount >= policy.autoTreeThreshold)
      if (effective === 'from-join') {
        if (isAdmin) append(await this.buildRotationUpdate(DEFAULT_KEY_GROUP, { extraMembers: [target], link: false, ...(wantsTree ? { mode: 'tree' as const } : {}) }))
        return { updates, publications }
      }
      // A linked tree rotation adds the reader's leaf; a 'from-join' group cannot link to a newcomer
      // (an explicit 'visible' admission there gets the current epoch's box instead).
      if (isAdmin && wantsTree && policy.history !== 'from-join') {
        const built = await this.buildRotationUpdate(DEFAULT_KEY_GROUP, { mode: 'tree', extraMembers: [target] })
        if (built.treeRef !== undefined) {
          append(built)
          return { updates, publications }
        }
        await built.publication?.abort()
      }
      const epochBoxes = await this.sealCurrentEpoch(DEFAULT_KEY_GROUP, KEYS_REGISTRY, target)
      if (Object.keys(epochBoxes).length > 0) append(await this.#grantUpdate(target.publicKey, epochBoxes))
      return { updates, publications }
    } catch (error) {
      // None of these companion updates has a signed operation yet.
      await Promise.all(publications.map(publication => publication.abort().catch(() => {})))
      throw error
    }
  }

  /** Rotations a member removal must carry first (every group whose latest epoch the member holds). */
  async removalRotations(publicKey: string, rotateEpoch: boolean | undefined): Promise<PreparedKeyUpdates> {
    const updates: TopicUpdate[] = [], publications: CasPublication[] = []
    if (!this.#o.privateLog) return { updates, publications }
    try {
      for (const group of Object.keys(this.keysState().groups).sort()) {
        const state = this.keysState().groups[group]
        const holds = latestEpochHolders(state).includes(publicKey)
        const shouldRotate = group === DEFAULT_KEY_GROUP
          ? (rotateEpoch ?? this.keysPolicy(group).rotateOnRemove)
          : holds && this.keysPolicy(group).rotateOnRemove && rotateEpoch !== false
        if (!shouldRotate || (group === DEFAULT_KEY_GROUP && state !== undefined && state.currentEpoch < 0 && !holds)) continue
        // Rotating teaches the author the new key: a replica outside the group never rotates it.
        if (group !== DEFAULT_KEY_GROUP && this.groupKey(group, state?.currentEpoch ?? -1) === undefined) {
          updates.push({ topic: KEYS_REGISTRY, input: { action: 'suspendGroupEpoch', group, epoch: state!.currentEpoch, member: publicKey } })
          continue
        }
        const built = await this.buildRotationUpdate(group, { excludeMembers: [publicKey] })
        updates.push(built.update)
        if (built.publication !== undefined) publications.push(built.publication)
      }
      return { updates, publications }
    } catch (error) {
      await Promise.all(publications.map(publication => publication.abort().catch(() => {})))
      throw error
    }
  }

  /**
   * Heal any admitted reader missing the current epoch's lockbox (concurrent admission + rotation,
   * multisig approvals, late wrap keys): one box each, the chain reaches older epochs. As an
   * administrator for every reader, otherwise only for members this identity admitted
   * (`admittedBy`). Under `history: 'from-join'` only members already holding an epoch since the
   * last chain break are healed (anyone else waits for an administrator's unlinked rotation).
   */
  async backfillMissingEpochBoxes(options: OpOptions = {}): Promise<number> {
    if (!this.#o.privateLog || this.#o.blindHostMode) return 0
    await this.#o.flush()
    const group = this.keysState().groups[DEFAULT_KEY_GROUP]
    if (group === undefined || group.currentEpoch < 0) return 0
    const current = group.epochs[String(group.currentEpoch)]
    if (current === undefined) return 0
    const fromJoin = this.keysPolicy().history === 'from-join'
    let lastBreak = group.currentEpoch
    while (lastBreak > 0 && group.epochs[String(lastBreak)]?.prev !== undefined) lastBreak--
    const heldSinceBreak = (pk: string): boolean => {
      for (let ep = lastBreak; ep <= group.currentEpoch; ep++) {
        const e = group.epochs[String(ep)]
        if (e !== undefined && (keyedMapGet(e.boxes, pk) !== undefined || e.activeMembers?.includes(pk) === true)) return true
      }
      return false
    }
    const roster = this.#o.roster()
    const isAdmin = roster.administrators?.includes(this.#self) === true
    const baseOp = opFields(options)
    let sealedMembers = 0
    for (const member of roster.members) {
      if (!member.reader) continue
      if (!isAdmin && member.admittedBy !== this.#self) continue
      if (keyedMapGet(current.boxes, member.publicKey) !== undefined || current.activeMembers?.includes(member.publicKey) === true) continue
      if (fromJoin && (!isAdmin || !heldSinceBreak(member.publicKey))) continue
      const epochBoxes = await this.sealCurrentEpoch(DEFAULT_KEY_GROUP, KEYS_REGISTRY, member)
      if (Object.keys(epochBoxes).length === 0) continue
      const perMemberOp: OpOptions = baseOp.operationId === undefined
        ? baseOp
        : { ...baseOp, operationId: `${baseOp.operationId}:${member.publicKey.slice(0, 16)}` }
      await this.#submitPreparedKeyUpdate(await this.#grantUpdate(member.publicKey, epochBoxes), perMemberOp)
      sealedMembers++
    }
    return sealedMembers
  }

  async rotateEpoch(options: {
    readonly group?: string
    readonly excludeMembers?: readonly string[]
    readonly members?: readonly GroupMemberKeys[]
    readonly newEpochKey?: Uint8Array
    readonly epoch?: number
    readonly suite?: KeyBoxSuite | KeyTreeSuite
    readonly mode?: 'flat' | 'tree'
  } & OpOptions = {}): Promise<{ readonly epoch: number; readonly treeRef?: string; readonly copathBoxes?: number; readonly operation: ApplicationOperation }> {
    check(this.#o.privateLog, 'EPOCH_ROTATION_PRIVATE_LOG_ONLY')
    await this.#o.flush()
    const group = options.group ?? DEFAULT_KEY_GROUP
    check(group === DEFAULT_KEY_GROUP || this.keysState().groups[group] !== undefined, 'GROUP_NOT_FOUND')
    const built = await this.buildRotationUpdate(group, options)
    const operation = await this.#submitPreparedKeyUpdate(built, options)
    this.#emitTrace({ action: 'rotate-epoch', group, epoch: built.epoch })
    return {
      epoch: built.epoch,
      ...(built.treeRef === undefined ? {} : { treeRef: built.treeRef, copathBoxes: built.copathBoxes ?? 0 }),
      operation,
    }
  }

  async keysNeedsRotation(): Promise<{
    readonly needsRotation: boolean
    readonly staleMembers: readonly string[]
    readonly staleGroups: readonly string[]
    readonly epochOpsCount: number
    readonly maxOpsPerEpoch: number | null
    readonly groups: Readonly<Record<string, { readonly needsRotation: boolean; readonly epochOpsCount: number; readonly maxOpsPerEpoch: number | null }>>
  }> {
    await this.#o.flush()
    const kernel = this.#o.kernel()
    const releaseKernel = this.#o.retainKernel(kernel)
    let releaseState: (() => void) | undefined
    try {
      // Capture before the first await: evidence reconciliation can replace this kernel, and
      // ordinary replay can advance it in place. Query policy and epoch counts from one revision.
      const held = await kernel.pinState(() => ({
        topics: kernel.topics,
        execution: kernel.executionState,
        groups: Object.keys(this.keysStateFrom(kernel).groups).sort().map(group => ({
          group,
          maxOpsPerEpoch: this.keysPolicy(group, kernel).maxOpsPerEpoch ?? null,
          current: this.currentGroupEpoch(group, KEYS_REGISTRY, kernel),
        })),
      }))
      releaseState = held.release
      // Rotation debt guards new encrypted writes. Missing verification dependencies
      // must propagate instead of being mistaken for an empty debt set.
      const res = await kernel.query('$keys', { kind: 'needsRotation' }, held.value.topics, held.value.execution) as {
        readonly staleMembers?: unknown
        readonly staleGroups?: unknown
      } | null
      const staleMembers = Array.isArray(res?.staleMembers) ? res.staleMembers.filter((s): s is string => typeof s === 'string') : []
      const staleGroups = Array.isArray(res?.staleGroups) ? res.staleGroups.filter((s): s is string => typeof s === 'string') : []
      const groups: Record<string, { readonly needsRotation: boolean; readonly epochOpsCount: number; readonly maxOpsPerEpoch: number | null }> = {}
      for (const { group, maxOpsPerEpoch, current } of held.value.groups) {
        const epochOpsCount = current >= 0
          ? await hydrateCasRead(this.#o.cas, () => executionEpochCount(this.#o.cas, held.value.execution,
            this.#o.privateLog ? group : PUBLIC_PARTITION, executionEpochKey(this.#o.logId, group, current)))
          : 0
        groups[group] = {
          needsRotation: staleGroups.includes(group) || (maxOpsPerEpoch !== null && epochOpsCount >= maxOpsPerEpoch),
          epochOpsCount,
          maxOpsPerEpoch,
        }
      }
      const def = groups[DEFAULT_KEY_GROUP] ?? { needsRotation: false, epochOpsCount: 0, maxOpsPerEpoch: null }
      return {
        needsRotation: staleMembers.length > 0 || Object.values(groups).some(g => g.needsRotation),
        staleMembers,
        staleGroups,
        epochOpsCount: def.epochOpsCount,
        maxOpsPerEpoch: def.maxOpsPerEpoch,
        groups,
      }
    } finally { releaseState?.(); releaseKernel() }
  }

  // ---- selective sealing ----

  async sealFor(
    recipients: readonly (string | { readonly publicKey: string; readonly wrapKey?: string })[],
    payload: JsonValue | Uint8Array,
  ): Promise<SealedRecipientBox> {
    check(recipients.length > 0, 'SEAL_RECIPIENTS_REQUIRED')
    const logId = this.#o.logId
    const encoding: 'json' | 'bytes' = payload instanceof Uint8Array ? 'bytes' : 'json'
    const plainBytes = payload instanceof Uint8Array ? payload : utf8(canonicalJson(normalizeJsonValue(payload)))
    const dek = crypto.getRandomValues(new Uint8Array(32))
    const enc = await encryptEpochPayload(dek, 0n, plainBytes, utf8(`chronolog-sealed/v1:${logId}:${encoding}`))
    const boxes: Record<string, EpochKeyBox> = {}
    for (const r of recipients) {
      const target = typeof r === 'string' ? this.#o.member(r) : r
      check(target !== null && target.wrapKey !== undefined, 'SEAL_RECIPIENT_WRAP_KEY_MISSING')
      const box = await this.sealBoxForMember(target, dek, `${logId}:sealed`, 0)
      check(box !== null, 'SEAL_RECIPIENT_WRAP_KEY_MISSING')
      boxes[target.publicKey] = box
    }
    dek.fill(0)
    return { format: 'chronolog-sealed/v1', logId, encoding, nonce: bytesToHex(enc.nonce), ciphertext: bytesToHex(enc.ciphertext), boxes }
  }

  async unseal<T = JsonValue>(box: SealedRecipientBox | GroupSealedBox | string): Promise<T> {
    const parsed: unknown = typeof box === 'string'
      ? (() => { try { return JSON.parse(box) as unknown } catch { return null } })()
      : box
    check(parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed), 'SEALED_BOX_INVALID')
    const logId = (parsed as { readonly logId?: unknown }).logId
    check(typeof logId === 'string' && HASH.test(logId), 'SEALED_BOX_SCOPE_INVALID')
    const encoding = (parsed as { readonly encoding?: unknown }).encoding
    check(encoding === 'json' || encoding === 'bytes', 'SEALED_BOX_INVALID')
    const fmt = (parsed as { readonly format?: unknown }).format
    if (fmt === 'chronolog-group-box/v1') {
      const gb = parsed as GroupSealedBox
      check(typeof gb.registry === 'string' && typeof gb.group === 'string' && Number.isSafeInteger(gb.epoch) && gb.epoch >= 0 && HASH.test(gb.keyCommitment), 'SEALED_BOX_INVALID')
      const key = this.#keys.get(sealedKeySlot(logId, gb.registry, gb.group), gb.epoch, gb.keyCommitment)
        ?? this.#keys.get(keyGroupSlot(gb.group, gb.registry), gb.epoch, gb.keyCommitment)
      check(key !== undefined, 'GROUP_KEY_MISSING')
      const plainBytes = await decryptEpochPayload(key, {
        epoch: BigInt(gb.epoch),
        nonce: hexToBytes(gb.nonce),
        ciphertext: hexToBytes(gb.ciphertext),
      }, groupBoxAad(logId, gb.registry, gb.group, gb.epoch, gb.keyCommitment, gb.encoding))
      if (gb.encoding === 'bytes') return plainBytes as unknown as T
      return JSON.parse(new TextDecoder().decode(plainBytes)) as T
    }
    check(fmt === 'chronolog-sealed/v1', 'SEALED_BOX_INVALID')
    return unsealRecipientBox<T>(this.#o.device, parsed as SealedRecipientBox)
  }

  // ---- session.groups ----

  /** Submit a group op (public for `$keys`, encrypted for a private registry topic). */
  #submitGroupOp(updates: readonly TopicUpdate[], options: OpOptions): Promise<ApplicationOperation> {
    return this.#o.submit({
      awaitMaterialized: true,
      ...(updates.every(u => isControlTopic(u.topic)) ? { visibility: 'public' as const } : {}),
      ...opFields(options),
      updates,
    })
  }

  /** Transfer prepared CAS ownership only after the signed operation's inputs are durable. */
  async #submitPreparedKeyUpdate(prepared: PreparedKeyUpdate, options: OpOptions): Promise<ApplicationOperation> {
    const operation = await this.#submitGroupOp([prepared.update], options)
    // An uncertain submit failure leaves the publication recoverable. A successful submit waits
    // for materialization and durable input ownership, even when the reducer rejects the update.
    await prepared.publication?.finish()
    return operation
  }

  /** Seal a fresh epoch key of a private group to `members` (flat lockboxes); the key is installed first. */
  async #privateGroupEpoch(group: string, registry: string, epoch: number, members: readonly string[], link: boolean): Promise<Record<string, JsonValue>> {
    const key = crypto.getRandomValues(new Uint8Array(32))
    await this.installEpochKey(epoch, key, group, registry)
    const minSuite = this.#groupMinSuite(group, registry)
    const boxes: Record<string, EpochKeyBox> = {}
    const records = new Map(this.memberKeys(members).map(m => [m.publicKey, m]))
    for (const pk of members) {
      const m = records.get(pk)
      check(m !== undefined, 'GROUP_MEMBER_WRAP_KEY_MISSING')
      const box = await this.sealBoxForMember(m, key, this.#groupScope(group, registry), epoch, undefined, minSuite)
      check(box !== null, 'GROUP_MEMBER_PQ_KEY_REQUIRED')
      boxes[pk] = box
    }
    return {
      epoch, scopeLogId: this.#o.logId, suite: KEY_BOX_SUITE_MLKEM, keyCommitment: epochKeyCommitment(key), boxes: boxes as unknown as JsonValue,
      ...await this.#chainLinkField(group, registry, epoch, key, link),
    }
  }

  // ---- member policies (group-policy.ts) ----

  /** Bind `topics` (as `g.<group>.<name>`) and the policy topic in the group's encrypted partition. */
  async #bindGroupTopics(
    group: string,
    topics: Readonly<Record<string, { readonly module: string; readonly export?: string; readonly config?: JsonValue }>>,
    imports: Readonly<Record<string, string>>,
    withPolicy: boolean,
    options: OpOptions = {},
  ): Promise<void> {
    const bindings: Record<string, JsonValue> = {}
    for (const [name, b] of Object.entries(topics)) {
      bindings[privateGroupTopic(group, name)] = {
        module: b.module,
        ...(b.export === undefined ? {} : { export: b.export }),
        ...(b.config === undefined ? {} : { config: b.config }),
      }
    }
    if (withPolicy) bindings[memberPolicyTopic(group)] = { ...MEMBER_POLICY_BINDING }
    const pinned: Record<string, JsonValue> = {}
    const modules: Record<string, string> = {}
    let publication: CasPublication | undefined
    try {
      for (const [spec, val] of Object.entries(imports)) {
        if (val.startsWith('cas:sha256-')) { pinned[spec] = val; continue }
        publication ??= await this.#o.cas.beginPublication()
        const hash = await publication.cas.put(utf8(val), [], 'private')
        pinned[spec] = `cas:sha256-${hash}`
        modules[`cas:sha256-${hash}`] = val
      }
    } catch (error) {
      await publication?.abort().catch(() => {})
      throw error
    }
    const op = await this.#o.submit({
      awaitMaterialized: true,
      ...options,
      updates: [{
        topic: controlFamilyTopic('reducers', group),
        input: { imports: pinned, topics: bindings, ...(Object.keys(modules).length > 0 ? { modules } : {}) },
      }],
    })
    await publication?.finish()
    const outcome = await op.materialized()
    check(outcome.outcome === 'accepted', `GROUP_TOPICS_BIND_FAILED:${outcome.rejectionCode ?? outcome.outcome}`)
  }

  /** Roster members with the fields a policy reads (`attested`, `subject`). */
  #policyMembers(): PolicyMember[] {
    return this.#o.roster().members as unknown as PolicyMember[]
  }

  #ownerAccounts(): string[] {
    return ownerAccountsOf(this.#o.roster().admission)
  }

  /** A group's member policy, when this replica holds the group (null otherwise). */
  memberPolicy(group: string): MemberPolicy | null {
    if (group === DEFAULT_KEY_GROUP) return null
    return memberPolicyOf(this.#o.kernel().topicReadonly(memberPolicyTopic(group)))
  }

  /** Non-default envelope groups this replica holds the current key of and whose policy it reads. */
  #heldPolicies(): { readonly group: string; readonly policy: MemberPolicy }[] {
    const out: { readonly group: string; readonly policy: MemberPolicy }[] = []
    for (const group of Object.keys(this.keysState().groups).sort()) {
      if (group === DEFAULT_KEY_GROUP) continue
      const ep = this.currentGroupEpoch(group)
      if (ep < 0 || this.groupKey(group, ep) === undefined) continue
      const policy = this.memberPolicy(group)
      if (policy !== null) out.push({ group, policy })
    }
    return out
  }

  /**
   * Re-write a group's encrypted reducer bindings and member policy under its current epoch so a
   * newcomer joining at an unlinked (`history: 'from-join'`) epoch can resolve topics and read the
   * policy without decrypting pre-join epochs.
   */
  async reanchorGroupMetadata(group: string, rotationId: string): Promise<void> {
    if (!this.#o.privateLog || this.#o.blindHostMode || !this.#o.isAdministrator(this.#self)) return
    const raw = this.#o.kernel().topicReadonly(controlFamilyTopic('reducers', group))
    if (raw !== null && typeof raw === 'object' && !Array.isArray(raw)) {
      const rec = raw as { readonly imports?: Record<string, JsonValue>; readonly topics?: Record<string, JsonValue> }
      const imports = rec.imports && typeof rec.imports === 'object' ? rec.imports : {}
      const topics = rec.topics && typeof rec.topics === 'object' ? rec.topics : {}
      if (Object.keys(imports).length > 0 || Object.keys(topics).length > 0) {
        const bindings = Object.values(topics) as readonly { readonly module?: string }[]
        const refs = [...Object.values(imports), ...bindings.map(binding => binding.module)]
        const hashes = new Set(refs.flatMap(ref => typeof ref === 'string' ? tryParseCasRef(ref) ?? [] : []))
        const topic = controlFamilyTopic('reducers', group)
        const updates: TopicUpdate[] = []
        let casNodes: { hash: string; bytes: string }[] = []
        let batchBytes = 0
        // The original CAS encoding preserves package links and binary assets. Carry full batches
        // as earlier updates in the same encrypted op so the bindings and all their nodes land together.
        for (const hash of hashes) {
          const rawNode = await this.#o.cas.getRaw(hash)
          check(rawNode !== null, `GROUP_METADATA_REANCHOR_MISSING_NODE:${hash}`)
          check(rawNode.byteLength <= MAX_PRIVATE_REDUCER_INLINE_BYTES, 'GROUP_METADATA_REANCHOR_LIMIT')
          if (casNodes.length === MAX_PRIVATE_REDUCER_CAS_NODES || batchBytes + rawNode.byteLength > MAX_PRIVATE_REDUCER_INLINE_BYTES) {
            updates.push({ topic, input: { casNodes } })
            casNodes = []
            batchBytes = 0
          }
          casNodes.push({ hash, bytes: bytesToBase64(rawNode) })
          batchBytes += rawNode.byteLength
          for (const link of decodeCasNode(rawNode).links) hashes.add(link)
        }
        updates.push({ topic, input: { imports, topics, ...(casNodes.length > 0 ? { casNodes } : {}) } })
        const result = await (await this.#o.submit({
          awaitMaterialized: true,
          operationId: `reanchor-reducers:${group}:${rotationId}`,
          updates,
        })).materialized()
        check(result.outcome === 'accepted', `GROUP_METADATA_REANCHOR_FAILED:${result.rejectionCode ?? result.outcome}`)
      }
    }
    if (group !== DEFAULT_KEY_GROUP) {
      const policy = this.memberPolicy(group)
      if (policy !== null) {
        const result = await (await this.api.setPolicy(group, policy, {
          operationId: `reanchor-policy:${group}:${rotationId}`,
        })).materialized()
        check(result.outcome === 'accepted', `GROUP_METADATA_REANCHOR_FAILED:${result.rejectionCode ?? result.outcome}`)
      }
    }
  }

  /**
   * `$keys` companions of an admission: the current epoch of every held group whose policy selects
   * the newcomer (`visible`: `grantGroupBoxes`; `from-join`: an unlinked rotation by an administrator,
   * never exposing pre-join epochs; tree or non-admin `from-join` is healed by `reconcilePolicies`).
   * Returns both the public `$keys` updates and any groups that rotated unlinked (needing metadata
   * re-anchored under their new epoch once the admission op materializes).
   */
  async policyGrantUpdates(target: PolicyMember & GroupMemberKeys): Promise<PreparedKeyUpdates & { readonly unlinkedGroups: readonly string[] }> {
    const updates: TopicUpdate[] = [], publications: CasPublication[] = []
    const unlinkedGroups: string[] = []
    if (!this.#o.privateLog || this.#o.blindHostMode) return { updates, unlinkedGroups, publications }
    const append = (built: PreparedKeyUpdate): void => {
      updates.push(built.update)
      if (built.publication !== undefined) publications.push(built.publication)
    }
    try {
      const owners = this.#ownerAccounts()
      const isAdmin = this.#o.isAdministrator(this.#self)
      for (const { group, policy } of this.#heldPolicies()) {
        if (!matchesPolicy(policy, target, owners)) continue
        const gp = this.keysPolicy(group)
        if (gp.history === 'from-join') {
          if (!isAdmin) continue
          const state = this.keysState().groups[group]
          const latestIsTree = state !== undefined && isTreeEpochEntry(state.epochs[String(state.currentEpoch)])
          const wantsTree = gp.distribution === 'tree' || latestIsTree
          append(await this.buildRotationUpdate(group, { extraMembers: [target], link: false, ...(wantsTree ? { mode: 'tree' as const } : {}) }))
          unlinkedGroups.push(group)
          continue
        }
        const epochBoxes = await this.sealCurrentEpoch(group, KEYS_REGISTRY, target)
        if (Object.keys(epochBoxes).length === 0) continue
        append(await this.#grantUpdate(target.publicKey, epochBoxes, group))
      }
      return { updates, unlinkedGroups, publications }
    } catch (error) {
      await Promise.all(publications.map(publication => publication.abort().catch(() => {})))
      throw error
    }
  }

  /**
   * What a group's policy asks of its holders: members it selects that lack the current epoch
   * (`grant`) and holders it no longer selects (`remove`, a rotation).
   */
  policyPlan(group: string, policy: MemberPolicy | null = this.memberPolicy(group)): { readonly group: string; readonly desired: readonly string[]; readonly holders: readonly string[]; readonly grant: readonly string[]; readonly remove: readonly string[] } | null {
    if (policy === null) return null
    const desired = policyHolders(policy, this.#policyMembers(), this.#ownerAccounts())
    const holders = latestEpochHolders(this.keysState().groups[group])
    return {
      group,
      desired,
      holders,
      grant: desired.filter(pk => !holders.includes(pk)),
      remove: holders.filter(pk => !desired.includes(pk)),
    }
  }

  /**
   * Bring every held group in line with its policy: grant the current epoch to selected members
   * that lack it (any holder may), and rotate out holders the policy no longer selects (only an
   * administrator the policy itself selects: a rotation teaches its author the new key, so a holder
   * on its way out never rotates). Returns the groups it changed.
   */
  async reconcilePolicies(options: { readonly groups?: readonly string[] } & OpOptions = {}): Promise<{ readonly granted: number; readonly rotated: readonly string[] }> {
    if (!this.#o.privateLog || this.#o.blindHostMode) return { granted: 0, rotated: [] }
    await this.#o.flush()
    let granted = 0
    const rotated: string[] = []
    const isAdmin = this.#o.isAdministrator(this.#self)
    const baseOp = opFields(options)
    const scoped = (suffix: string): OpOptions => baseOp.operationId === undefined ? baseOp : { ...baseOp, operationId: `${baseOp.operationId}:${suffix}` }
    for (const { group, policy } of this.#heldPolicies()) {
      if (options.groups !== undefined && !options.groups.includes(group)) continue
      const plan = this.policyPlan(group, policy)
      if (plan === null) continue
      const gp = this.keysPolicy(group)
      if (plan.remove.length > 0 && isAdmin && plan.desired.includes(this.#self) && gp.rotateOnRemove) {
        const unlinked = gp.history === 'from-join' && plan.grant.length > 0
        const built = await this.buildRotationUpdate(group, { members: this.memberKeys(plan.desired), ...(unlinked ? { link: false } : {}) })
        const rotation = await this.#submitPreparedKeyUpdate(built, scoped(`rot:${group.slice(0, 12)}`))
        if ((await rotation.materialized()).outcome !== 'accepted') continue
        if (unlinked) await this.reanchorGroupMetadata(group, rotation.id)
        rotated.push(group)
        continue
      }
      const holdsTree = gp.distribution === 'tree'
      if (gp.history === 'from-join') {
        // Under 'from-join' only an administrator keys newcomers, via a fresh unlinked epoch so pre-join history stays sealed.
        if (!isAdmin || plan.grant.length === 0 || !plan.desired.includes(this.#self)) continue
        const state = this.keysState().groups[group]
        const latestIsTree = state !== undefined && isTreeEpochEntry(state.epochs[String(state.currentEpoch)])
        const wantsTree = holdsTree || latestIsTree
        const members = this.memberKeys([...new Set([...plan.holders, ...plan.grant])])
        const op = scoped(`join:${group.slice(0, 12)}`)
        const built = await this.buildRotationUpdate(group, { members, link: false, ...(wantsTree ? { mode: 'tree' as const } : {}) })
        const rotation = await this.#submitPreparedKeyUpdate(built, op)
        if ((await rotation.materialized()).outcome !== 'accepted') continue
        await this.reanchorGroupMetadata(group, rotation.id)
        granted += plan.grant.length
        rotated.push(group)
        continue
      }
      for (const target of this.memberKeys(plan.grant)) {
        const op = scoped(`grant:${group.slice(0, 12)}:${target.publicKey.slice(0, 12)}`)
        if (holdsTree && isAdmin) { await this.api.addMember(group, target.publicKey, op); granted++; continue }
        const epochBoxes = await this.sealCurrentEpoch(group, KEYS_REGISTRY, target)
        if (Object.keys(epochBoxes).length === 0) continue
        await this.#submitPreparedKeyUpdate(await this.#grantUpdate(target.publicKey, epochBoxes, group), op)
        granted++
      }
    }
    return { granted, rotated }
  }

  /**
   * Who can read a topic (or a key group, or a group box), as this viewer may know it. The default
   * group: every reader of the page. Another group: its current holders, with the policy's label and
   * selectors, but only when this viewer holds the group itself; otherwise \`{ canRead: false }\` and
   * nothing about its members.
   */
  visibility(target: string | { readonly group: string }): GroupVisibility {
    let group: string
    if (typeof target !== 'string') group = target.group
    else if (HASH.test(target)) group = target
    else {
      const kernel = this.#o.kernel()
      const topic = resolveTopicName(kernel, target)
      // A topic this viewer cannot resolve may be another group's: say nothing about it.
      if (!isControlTopic(topic) && !Object.hasOwn(kernel.allReducerTopics(), topic)) return { group: null, canRead: false, everyone: false, members: [] }
      group = this.topicGroup(topic)
    }
    const members = this.#policyMembers()
    const owners = this.#ownerAccounts()
    const person = (m: PolicyMember): VisibleMember => ({
      publicKey: m.publicKey,
      ...(memberAccount(m) === null ? {} : { accountId: memberAccount(m)! }),
      ...(typeof m.label === 'string' ? { label: m.label } : {}),
      agent: isAgentMember(m),
      owner: isOwnerMember(m, owners),
      self: m.publicKey === this.#self,
    })
    if (group === DEFAULT_KEY_GROUP) {
      return { group, canRead: this.#o.privateLog ? members.some(m => m.publicKey === this.#self && m.reader !== false) : true, everyone: true, members: members.filter(m => m.reader !== false).map(person) }
    }
    const ep = this.currentGroupEpoch(group)
    if (ep < 0 || this.groupKey(group, ep) === undefined) return { group, canRead: false, everyone: false, members: [] }
    const holders = new Set(latestEpochHolders(this.keysState().groups[group]))
    const policy = this.memberPolicy(group)
    return {
      group,
      canRead: true,
      everyone: false,
      members: members.filter(m => holders.has(m.publicKey)).map(person),
      ...(policy === null ? {} : { policy: { ...(policy.label === undefined ? {} : { label: policy.label }), members: policy.members, ...(policy.agents === false ? { agents: false } : {}) } }),
    }
  }

  /**
   * Key groups (`chronolog/groups`): the one model for every key this log distributes (the
   * `session.groups` API).
   *
   * - Envelope groups (`registry: '$keys'`, the default): opaque 64-hex ids in public `$keys`.
   *   Topics bound to a group (`create({ topics })`, recorded as `$reducers.topics[t].group`) are
   *   encrypted under that group's epoch key and the kernel scopes them to the group fail-closed.
   *   Membership is the set of lockbox holders; administrators create and rotate.
   * - Private groups (`registry: <topic>` bound to `chronolog/groups:privateGroups`): existence,
   *   admins and members are sealed in the encrypted partition (invisible to blind hosts), with O(1)
   *   adds and forward-secret removals. Their keys seal row-level payloads (`seal`, `unsealRows`).
   */
  readonly api = {
    /** Ids of the groups in a registry. */
    list: (options: { readonly registry?: string } = {}): string[] => {
      const registry = options.registry ?? KEYS_REGISTRY
      if (registry === KEYS_REGISTRY) return Object.keys(this.keysState().groups).sort()
      const raw = this.#o.kernel().topicReadonly(registry) as { readonly groups?: Record<string, unknown> } | null
      return Object.keys(raw?.groups ?? {}).sort()
    },

    get: (group: string, options: { readonly registry?: string } = {}): KeyGroupState | null =>
      this.keyGroupState(group, options.registry ?? KEYS_REGISTRY) ?? null,

    /** Key group a topic is bound to (`default` when unbound). */
    groupOf: (topic: string): string => this.topicGroup(resolveTopicName(this.#o.kernel(), topic)),

    /** A held group's member policy (`{ label?, members, revision }`), or null. */
    policy: (group: string): MemberPolicy | null => this.memberPolicy(group),

    /** Set a group's member policy (administrators holding the group; written encrypted under it). */
    setPolicy: async (group: string, policy: MemberPolicy, options: OpOptions = {}): Promise<ApplicationOperation> => {
      check(validMemberPolicy(policy), 'MEMBER_POLICY_INVALID')
      check(group !== DEFAULT_KEY_GROUP && this.keysState().groups[group] !== undefined, 'GROUP_NOT_FOUND')
      const ep = this.currentGroupEpoch(group)
      check(ep >= 0 && this.groupKey(group, ep) !== undefined, 'GROUP_KEY_MISSING')
      if (!Object.hasOwn(this.#o.kernel().allReducerTopics(), memberPolicyTopic(group))) {
        // Keep the caller's signed policy time; its prerequisite must sort before it.
        if (options.authorTimestampMs !== undefined) check(options.authorTimestampMs > 0n, 'GROUP_POLICY_TIMESTAMP_TOO_EARLY')
        await this.#bindGroupTopics(group, {}, {}, true, {
          ...(options.operationId === undefined ? {} : { operationId: `${options.operationId}:topics` }),
          ...(options.authorTimestampMs === undefined ? {} : { authorTimestampMs: options.authorTimestampMs - 1n }),
        })
      }
      const op = await this.#o.submit({
        awaitMaterialized: true,
        ...opFields(options),
        updates: [{ topic: memberPolicyTopic(group), input: { action: 'setPolicy', policy: { ...(policy.label === undefined ? {} : { label: policy.label }), members: [...policy.members], ...(policy.agents === false ? { agents: false } : {}) } } }],
      })
      return op
    },

    /** Selected members lacking the current epoch (`grant`) and holders no longer selected (`remove`). */
    plan: (group: string, policy?: MemberPolicy) =>
      this.policyPlan(group, policy === undefined ? this.memberPolicy(group) : policy),

    /** Grant and rotate held groups to match their policies (see `reconcilePolicies`). */
    reconcile: (options: { readonly groups?: readonly string[] } & OpOptions = {}) => this.reconcilePolicies(options),

    /** Who can read a topic or group, as far as this viewer may know (`visibility`). */
    visibility: (target: string | { readonly group: string }): GroupVisibility => this.visibility(target),

    hasKey: (group: string, epoch?: number, options: { readonly registry?: string } = {}): boolean => {
      const registry = options.registry ?? KEYS_REGISTRY
      if (epoch === undefined) return this.#keys.epochs(keyGroupSlot(group, registry)).length > 0
      return this.groupKey(group, epoch, undefined, registry) !== undefined
    },

    currentEpoch: (group: string, options: { readonly registry?: string } = {}): number =>
      this.currentGroupEpoch(group, options.registry ?? KEYS_REGISTRY),

    /** The held epoch key matching the on-log commitment (a copy), or null. */
    key: (group: string, epoch: number, options: { readonly registry?: string } = {}): Uint8Array | null =>
      this.groupKey(group, epoch, undefined, options.registry ?? KEYS_REGISTRY)?.slice() ?? null,

    installKey: (group: string, epoch: number, key: Uint8Array, options: { readonly registry?: string } = {}): Promise<void> =>
      this.installEpochKey(epoch, key, group, options.registry ?? KEYS_REGISTRY),

    /**
     * Create a key group sealed to `members` (the author is always included). Envelope groups get a
     * fresh opaque id unless `id` (64-hex) is given. With an explicit timestamp t, creation signs
     * the group at t, its encrypted topic bindings at t + 1 and its optional member policy at t + 2.
     * Give subsequent writes a timestamp after their prerequisites.
     */
    create: async (options: {
      readonly registry?: string
      readonly id?: string
      readonly members: readonly (string | GroupMemberKeys)[]
      readonly admins?: readonly string[]
      readonly topics?: Readonly<Record<string, { readonly module: string; readonly export?: string; readonly config?: JsonValue }>>
      readonly suite?: KeyBoxSuite | KeyTreeSuite
      readonly distribution?: 'flat' | 'tree'
      readonly policy?: KeysPolicy
      /** Private groups: who reads the group's history (`visible` default); envelope groups take `policy.history`. */
      readonly history?: GroupHistory
      /** Envelope groups: import map for \`topics\` (module sources are carried inline; \`cas:\` refs pin). */
      readonly imports?: Readonly<Record<string, string>>
      /** Envelope groups: who the group is for (\`group-policy.ts\`), stored encrypted under the group. */
      readonly memberPolicy?: MemberPolicy
    } & OpOptions): Promise<{ readonly groupId: string; readonly epoch: number; readonly operation: ApplicationOperation }> => {
      check(this.#o.privateLog, 'GROUPS_PRIVATE_LOG_ONLY')
      await this.#o.flush()
      const registry = options.registry ?? KEYS_REGISTRY
      if (options.memberPolicy !== undefined) check(validMemberPolicy(options.memberPolicy), 'MEMBER_POLICY_INVALID')
      const memberPks = options.members.map(m => typeof m === 'string' ? m : m.publicKey)
      if (registry !== KEYS_REGISTRY) {
        const group = options.id ?? bytesToHex(crypto.getRandomValues(new Uint8Array(16)))
        check(this.keyGroupState(group, registry) === undefined, 'GROUP_EXISTS')
        check(options.topics === undefined && options.memberPolicy === undefined, 'PRIVATE_GROUP_TOPICS_UNSUPPORTED')
        const admins = [...new Set([this.#self, ...(options.admins ?? [])])].sort()
        const members = [...new Set([...admins, ...memberPks])].sort()
        const epoch = await this.#privateGroupEpoch(group, registry, 0, members, false)
        const operation = await this.#submitGroupOp([{
          topic: registry,
          input: { action: 'createGroup', group, members, ...(options.admins ? { admins: [...options.admins] } : {}), ...(options.history === 'from-join' ? { history: 'from-join' } : {}), ...epoch },
        }], options)
        return { groupId: group, epoch: 0, operation }
      }
      const group = options.id ?? bytesToHex(crypto.getRandomValues(new Uint8Array(32)))
      check(/^[0-9a-f]{64}$/u.test(group), 'GROUP_ID_INVALID')
      check(this.keysState().groups[group] === undefined, 'GROUP_EXISTS')
      for (const name of Object.keys(options.topics ?? {})) {
        check(!isControlTopic(name) && selfIdentifiedGroupOf(name) === null && resolveTopicName(this.#o.kernel(), name) === name &&
          !Object.hasOwn(this.#o.kernel().allReducerTopics(), name), 'GROUP_TOPIC_ALREADY_BOUND')
      }
      const explicit = options.members.filter((m): m is GroupMemberKeys => typeof m !== 'string')
      const resolved = new Map(this.memberKeys([this.#self, ...memberPks]).map(m => [m.publicKey, m]))
      for (const m of explicit) resolved.set(m.publicKey, m)
      const built = await this.buildRotationUpdate(group, {
        members: [...resolved.values()],
        ...(options.suite === undefined ? {} : { suite: options.suite }),
        create: {
          ...(options.distribution === undefined ? {} : { distribution: options.distribution }),
          ...(options.policy === undefined ? {} : { policy: options.policy }),
        },
      })
      const operation = await this.#submitPreparedKeyUpdate(built, options)
      // Topics and the member policy are bound inside the group's own encrypted partition
      // (\`chronolog.reducers.<group>\`, names \`g.<group>.<name>\`), never in public \`$reducers\`.
      const topics = options.topics ?? {}
      if (Object.keys(topics).length > 0 || options.memberPolicy !== undefined) {
        if ((await operation.materialized()).outcome !== 'accepted') return { groupId: group, epoch: built.epoch, operation }
        const followup = (suffix: string, offset: bigint): OpOptions => ({
          ...(options.operationId === undefined ? {} : { operationId: `${options.operationId}:${suffix}` }),
          ...(options.authorTimestampMs === undefined ? {} : { authorTimestampMs: options.authorTimestampMs + offset }),
        })
        await this.#bindGroupTopics(group, topics, options.imports ?? {}, options.memberPolicy !== undefined, followup('topics', 1n))
        if (options.memberPolicy !== undefined) {
          const policyOp = await this.api.setPolicy(group, options.memberPolicy, followup('policy', 2n))
          const result = await policyOp.materialized()
          check(result.outcome === 'accepted', `GROUP_POLICY_FAILED:${group}:${result.rejectionCode ?? result.outcome}`)
        }
      }
      return { groupId: group, epoch: built.epoch, operation }
    },

    /** Rotate a group to a fresh epoch (envelope groups: `members` replaces the recipient set). */
    rotate: async (group: string, options: {
      readonly registry?: string
      readonly members?: readonly (string | GroupMemberKeys)[]
      readonly excludeMembers?: readonly string[]
      readonly mode?: 'flat' | 'tree'
      readonly suite?: KeyBoxSuite | KeyTreeSuite
    } & OpOptions = {}): Promise<{ readonly epoch: number; readonly operation: ApplicationOperation }> => {
      await this.#o.flush()
      const registry = options.registry ?? KEYS_REGISTRY
      if (registry === KEYS_REGISTRY) {
        const members = options.members === undefined ? undefined : [
          ...this.memberKeys(options.members.filter((m): m is string => typeof m === 'string')),
          ...options.members.filter((m): m is GroupMemberKeys => typeof m !== 'string'),
        ]
        const res = await this.rotateEpoch({
          group,
          ...(members === undefined ? {} : { members }),
          ...(options.excludeMembers === undefined ? {} : { excludeMembers: options.excludeMembers }),
          ...(options.mode === undefined ? {} : { mode: options.mode }),
          ...(options.suite === undefined ? {} : { suite: options.suite }),
          ...opFields(options),
        })
        return { epoch: res.epoch, operation: res.operation }
      }
      const state = this.keyGroupState(group, registry)
      check(state !== undefined, 'GROUP_NOT_FOUND')
      const exclude = new Set(options.excludeMembers ?? [])
      const members = (state.members ?? []).filter(pk => !exclude.has(pk))
      const nextEpoch = state.currentEpoch + 1
      const epoch = await this.#privateGroupEpoch(group, registry, nextEpoch, members, this.#mayLink(state, state.policy?.history === 'from-join' ? 'from-join' : 'visible', members))
      const operation = await this.#submitGroupOp([{ topic: registry, input: { action: 'rotateGroupEpoch', group, ...epoch } }], options)
      return { epoch: nextEpoch, operation }
    },

    /**
     * Add a member. `visible` history: one lockbox for the current epoch (the chain opens every
     * older one); an administrator of a tree group instead rotates the member's leaf into a linked
     * tree epoch. `from-join`: a fresh unlinked epoch that includes the member (envelope groups:
     * administrators only). Private groups also record the member (optionally as `admin`).
     */
    addMember: async (group: string, memberPublicKey: string, options: {
      readonly registry?: string
      readonly history?: GroupHistory
      readonly admin?: boolean
    } & OpOptions = {}): Promise<ApplicationOperation> => {
      await this.#o.flush()
      const registry = options.registry ?? KEYS_REGISTRY
      const target = this.memberKeys([memberPublicKey])[0]
      check(target !== undefined, 'GROUP_MEMBER_WRAP_KEY_MISSING')
      const state = this.keyGroupState(group, registry)
      check(state !== undefined && state.currentEpoch >= 0, 'GROUP_NOT_FOUND')
      if (registry !== KEYS_REGISTRY) {
        const history: GroupHistory = options.history ?? (state.policy?.history === 'from-join' ? 'from-join' : 'visible')
        const add = { action: 'addMember', group, member: memberPublicKey, ...(options.admin === true ? { admin: true } : {}) }
        if (history === 'from-join' && !(state.members ?? []).includes(memberPublicKey)) {
          const members = [...new Set([...(state.members ?? []), memberPublicKey])].sort()
          const epoch = await this.#privateGroupEpoch(group, registry, state.currentEpoch + 1, members, false)
          return this.#submitGroupOp([
            { topic: registry, input: add },
            { topic: registry, input: { action: 'rotateGroupEpoch', group, ...epoch } },
          ], options)
        }
        const epochBoxes = await this.sealCurrentEpoch(group, registry, target)
        return this.#submitGroupOp([{ topic: registry, input: { ...add, epochBoxes: epochBoxes as unknown as JsonValue } }], options)
      }
      const policy = this.keysPolicy(group)
      const history: GroupHistory = options.history ?? policy.history ?? 'visible'
      const latestIsTree = isTreeEpochEntry(state.epochs[String(state.currentEpoch)])
      const holders = latestEpochHolders(state)
      const nextCount = holders.includes(memberPublicKey) ? holders.length : holders.length + 1
      const wantsTree = policy.distribution === 'tree' || latestIsTree || (policy.autoTreeThreshold !== undefined && nextCount >= policy.autoTreeThreshold)
      const isAdmin = this.#o.isAdministrator(this.#self)
      if (history === 'from-join') {
        check(isAdmin, 'GROUP_ADMIN_REQUIRED')
        const built = await this.buildRotationUpdate(group, { extraMembers: [target], link: false, ...(wantsTree ? { mode: 'tree' as const } : {}) })
        const op = await this.#submitPreparedKeyUpdate(built, options)
        if ((await op.materialized()).outcome === 'accepted') {
          await this.reanchorGroupMetadata(group, op.id)
        }
        return op
      }
      if (isAdmin && wantsTree && policy.history !== 'from-join') {
        const built = await this.buildRotationUpdate(group, { mode: 'tree', extraMembers: [target] })
        if (built.treeRef !== undefined) return this.#submitPreparedKeyUpdate(built, options)
        await built.publication?.abort()
      }
      const epochBoxes = await this.sealCurrentEpoch(group, registry, target)
      check(Object.keys(epochBoxes).length > 0, 'GROUP_KEY_MISSING')
      return this.#submitPreparedKeyUpdate(await this.#grantUpdate(memberPublicKey, epochBoxes, group), options)
    },

    /** Remove a member and rotate (forward secrecy): the new epoch is sealed to the remaining members only. */
    removeMember: async (group: string, memberPublicKey: string, options: {
      readonly registry?: string
    } & OpOptions = {}): Promise<{ readonly epoch: number; readonly operation: ApplicationOperation }> => {
      await this.#o.flush()
      const registry = options.registry ?? KEYS_REGISTRY
      if (registry === KEYS_REGISTRY) {
        check(group !== DEFAULT_KEY_GROUP, 'DEFAULT_GROUP_MEMBERSHIP_IS_ADMISSION')
        return this.api.rotate(group, { ...options, excludeMembers: [memberPublicKey] })
      }
      const state = this.keyGroupState(group, registry)
      check(state !== undefined, 'GROUP_NOT_FOUND')
      const nextEpoch = state.currentEpoch + 1
      const members = (state.members ?? []).filter(pk => pk !== memberPublicKey)
      const epoch = await this.#privateGroupEpoch(group, registry, nextEpoch, members, true)
      const operation = await this.#submitGroupOp([{ topic: registry, input: { action: 'removeMember', group, member: memberPublicKey, ...epoch } }], options)
      return { epoch: nextEpoch, operation }
    },

    /** Seal a JSON value or bytes under the group's current epoch key (`chronolog-group-box/v1`). */
    seal: async (group: string, payload: JsonValue | Uint8Array, options: { readonly registry?: string } = {}): Promise<GroupSealedBox> => {
      const registry = options.registry ?? KEYS_REGISTRY
      const state = this.keyGroupState(group, registry)
      const epoch = registry === KEYS_REGISTRY ? this.writableEpoch(group) : state?.currentEpoch ?? -1
      check(epoch >= 0, 'GROUP_NOT_FOUND')
      // Seal only under the key the log commits to (never a losing concurrent rotation's key).
      const commitment = state?.epochs?.[String(epoch)]?.keyCommitment
      check(typeof commitment === 'string', 'GROUP_KEY_MISSING')
      const key = this.#keys.get(keyGroupSlot(group, registry), epoch, commitment)
      check(key !== undefined, 'GROUP_KEY_MISSING')
      const encoding: 'json' | 'bytes' = payload instanceof Uint8Array ? 'bytes' : 'json'
      const plainBytes = payload instanceof Uint8Array ? payload : utf8(canonicalJson(normalizeJsonValue(payload)))
      const enc = await encryptEpochPayload(key, BigInt(epoch), plainBytes, groupBoxAad(this.#o.logId, registry, group, epoch, commitment, encoding))
      return {
        format: 'chronolog-group-box/v1',
        logId: this.#o.logId,
        registry,
        group,
        epoch,
        keyCommitment: commitment,
        encoding,
        nonce: bytesToHex(enc.nonce),
        ciphertext: bytesToHex(enc.ciphertext),
      }
    },

    /** Non-throwing `unseal()` (null on failure unless `strict`). */
    unseal: async <T = JsonValue>(
      box: GroupSealedBox | SealedRecipientBox | string,
      options: { readonly strict?: boolean } = {},
    ): Promise<T | null> => {
      try {
        return await this.unseal<T>(box)
      } catch (err) {
        if (options.strict) throw err
        return null
      }
    },

    /** Replace every `chronolog-group-box/v1` / `chronolog-sealed/v1` cell of a row list or SQL result with its plaintext (null when not decryptable). */
    unsealRows: async <T>(rowsOrResult: T): Promise<T> => {
      const isBox = (v: unknown): boolean => {
        const fmt = v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as { readonly format?: unknown }).format : undefined
        return fmt === 'chronolog-group-box/v1' || fmt === 'chronolog-sealed/v1'
      }
      const unsealCell = async (val: unknown): Promise<unknown> => {
        if (typeof val === 'string') {
          const trimmed = val.trim()
          if (trimmed.startsWith('{') && trimmed.endsWith('}') && (trimmed.includes('"chronolog-group-box/v1"') || trimmed.includes('"chronolog-sealed/v1"'))) {
            let parsed: unknown
            try { parsed = JSON.parse(trimmed) } catch { return val }
            if (isBox(parsed)) return this.api.unseal(parsed as GroupSealedBox | SealedRecipientBox)
          }
          return val
        }
        return isBox(val) ? this.api.unseal(val as GroupSealedBox | SealedRecipientBox) : val
      }
      const unsealRowList = async (list: readonly unknown[]): Promise<unknown[]> => {
        const out: unknown[] = []
        for (const row of list) {
          if (Array.isArray(row)) {
            out.push(await Promise.all(row.map(unsealCell)))
          } else if (row !== null && typeof row === 'object') {
            const next: Record<string, unknown> = {}
            for (const [k, v] of Object.entries(row)) next[k] = await unsealCell(v)
            out.push(next)
          } else {
            out.push(row)
          }
        }
        return out
      }
      if (Array.isArray(rowsOrResult)) {
        return (await unsealRowList(rowsOrResult)) as unknown as T
      }
      if (rowsOrResult !== null && typeof rowsOrResult === 'object' && Array.isArray((rowsOrResult as { readonly rows?: unknown }).rows)) {
        const resObj = rowsOrResult as Record<string, unknown> & { readonly rows: readonly unknown[] }
        return { ...resObj, rows: await unsealRowList(resObj.rows) } as unknown as T
      }
      return rowsOrResult
    },
  }
}

/** `operationId` / `authorTimestampMs` submission fields, when given. */
export function opFields(options: OpOptions): OpOptions {
  return {
    ...(options.operationId === undefined ? {} : { operationId: options.operationId }),
    ...(options.authorTimestampMs === undefined ? {} : { authorTimestampMs: options.authorTimestampMs }),
  }
}

/** One reader in a `visibility()` answer. */
export interface VisibleMember {
  readonly publicKey: string
  readonly accountId?: string
  readonly label?: string
  readonly agent: boolean
  /** One of the page owner's accounts (or the page's creator). */
  readonly owner: boolean
  readonly self: boolean
}

/** Who can read a topic or key group, as far as the viewer may know. */
export interface GroupVisibility {
  /** null: a topic this viewer cannot resolve (it may belong to a group it does not hold). */
  readonly group: string | null
  /** This viewer holds the group's current key. */
  readonly canRead: boolean
  /** The default group: every reader of the page. */
  readonly everyone: boolean
  /** Current holders (empty when `canRead` is false: hidden memberships never leak). */
  readonly members: readonly VisibleMember[]
  /** The group's declared policy (label and selectors), for holders only. */
  readonly policy?: { readonly label?: string; readonly members: readonly string[]; readonly agents?: false }
}
