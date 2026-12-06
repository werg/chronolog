/**
 * Data shapes of an `ApplicationSession` (re-exported from session.ts). Kept free of runtime code
 * so the session's modules (fact store, key groups, admission, snapshots) share them without
 * import cycles.
 */
import type { AdmissionEvidence } from '@chronolog/authority'
import type { KeyBoxSuite, KeyTreeSuite } from '@chronolog/crypto'
import { compareOperationOrder, type ComputationResult, type ExecutionState, type EncryptedOperationEnvelope, type JsonValue, type OperationCore, type OperationVisibility, type SignedOperation } from '@chronolog/protocol'
import type { KernelOperationInput, KernelOperationOrder } from '@chronolog/materializer'
import type { CasPartition } from '@chronolog/records'
import type { EpochKeyBox, KeysPolicy } from './genesis.js'
import type { RetentionEvidence } from './operation.js'
import type { KeyedMap } from '@chronolog/protocol'
import type { ApplicationEvent } from './session-types.js'

export interface SessionCasNode {
  readonly hash: string
  readonly bytes: Uint8Array
  readonly partition: CasPartition
}

/** Sync-v3 fact scopes: public = public ops + admission evidence; private = encrypted envelopes. */
export type FactScope = 'public' | 'private'

/** Facts added since the last `onFacts` notification, tagged with the link that delivered them. */
export interface FactsDelta {
  readonly items: readonly { readonly scope: FactScope; readonly id: string; readonly source?: string }[]
}

export interface SessionFacts {
  readonly genesisBytes?: Uint8Array
  readonly publicOps: readonly Uint8Array[]
  readonly encryptedEnvelopes: readonly Uint8Array[]
  readonly casNodes: readonly SessionCasNode[]
  readonly retentions: readonly RetentionEvidence[]
  readonly evidence: readonly AdmissionEvidence[]
}

export interface AdmissionScheduleEntry {
  readonly effectiveAfterMs: number
  readonly policy: JsonValue
}

export interface SealsTopicState {
  readonly reducers: Readonly<Record<string, true>>
  readonly paths: Readonly<Record<string, Readonly<Record<string, 'frozen' | 'append-only'>>>>
}

export interface SimulationResult {
  readonly ok: boolean
  readonly outcome: 'accepted' | 'rejected'
  readonly rejectionCode: string | null
  readonly rejectionDetail?: string
  /** The accepted effect records a conflict instead of the proposed update. */
  readonly conflictRecorded?: boolean
  readonly events: readonly ApplicationEvent[]
  readonly changedTopics: readonly string[]
  readonly stateRoot: string
}

export interface MemberRecord {
  readonly accountId?: string
  readonly membershipId?: string
  readonly observation?: {readonly source:string;readonly projection:JsonValue;readonly expected:JsonValue;readonly exportName?:string}
  readonly publicKey: string
  readonly wrapKey?: string
  readonly label?: string
  readonly scopes?: readonly string[]
  readonly expiresAtMs?: number
  /** Author of the operation that admitted this member (may grant it lockboxes). */
  readonly admittedBy?: string
  readonly reader: boolean
  readonly writer: boolean
  readonly administrator: boolean
  readonly publisher: boolean
}

export interface GuardianMember {
  readonly publicKey: string
  readonly wrapKey?: string
  readonly label?: string
}

export interface GuardiansConfig {
  readonly threshold: number
  readonly members: readonly GuardianMember[]
}

export interface RecoveryRequestRecord {
  readonly requestId: string
  readonly newPublicKey: string
  readonly newWrapKey?: string
  readonly label: string
  readonly verificationCode: string
  readonly approvals: readonly string[]
  readonly status: 'pending' | 'completed'
  readonly createdAtMs: number
}

export interface AdmissionMultisigInfo {
  readonly threshold: number
  readonly signers: readonly string[]
  readonly proposals: Readonly<Record<string, JsonValue>>
}

export interface AdmissionRoster {
  readonly mode?: 'attested' | 'open' | 'multisig' | 'custom'
  readonly members: readonly MemberRecord[]
  readonly readers?: readonly string[]
  readonly writers?: readonly string[]
  readonly administrators?: readonly string[]
  readonly publishers?: readonly string[]
  readonly openReaders?: boolean
  readonly openWriters?: boolean
  readonly blockedAuthors?: readonly string[]
  readonly admission: { readonly hostKey?: string } | null
  readonly guardians?: GuardiansConfig | null
  readonly recoveryRequests?: Readonly<Record<string, RecoveryRequestRecord>>
  readonly multisig?: AdmissionMultisigInfo | null
}

/** One epoch of a key group (flat lockboxes or a Key-Tagged TreeKEM `treeRef`). */
export interface KeyGroupEpoch {
  readonly epoch: number
  /** Log identity whose HPKE/TreeKEM scope created this epoch, retained across forks. */
  readonly scopeLogId: string
  readonly suite?: KeyBoxSuite | KeyTreeSuite
  readonly keyCommitment: string
  readonly mailboxVerifyKey?: string
  /** Shared ML-KEM inbox key derived from this group's epoch secret and scope. */
  readonly recipientKey?: string
  readonly treeRef?: string
  readonly leafCount?: number
  /** Members holding the epoch: tree leaves, or the recipients of a CAS lockbox set (`boxesRef`). */
  readonly activeMembers?: readonly string[]
  /** A public-CAS lockbox set (`chronolog-lockbox-set/v1`, `lockbox-set.ts`) holding the rotation's boxes. */
  readonly boxesRef?: string
  /** Lockboxes by recipient, a bucketed keyed map (`keyed-map.ts`): read with `keyedMapGet` / `keyedMapKeys`. */
  readonly boxes: KeyedMap<EpochKeyBox>
  /**
   * Backward chain link (`chronolog-key-chain/v1`): the previous epoch's key sealed under this
   * epoch's key. Absent on epoch 0 and on a chain break (an unlinked `history: 'from-join'` admission).
   */
  readonly prev?: { readonly nonce: string; readonly ciphertext: string }
}

/**
 * One key group (`chronolog/groups`): `$keys.groups[id]` for envelope groups (`default` or an
 * opaque 64-hex id), or `<registry>.groups[id]` for private groups (with sealed `admins`/`members`).
 */
export interface KeyGroupState {
  readonly releaseKeys?: Readonly<Record<string, {readonly nonce:string; readonly ciphertext:string}>>
  readonly minimumWriteEpoch?: number
  readonly distribution?: 'flat' | 'tree'
  readonly policy?: KeysPolicy
  readonly currentEpoch: number
  readonly epochs: Readonly<Record<string, KeyGroupEpoch>>
  readonly admins?: readonly string[]
  readonly members?: readonly string[]
}

export interface KeysTopicState {
  readonly groups: Readonly<Record<string, KeyGroupState>>
  readonly recovery?: {
    readonly vault: { readonly nonce: string; readonly ciphertext: string }
    readonly guardianShares: Readonly<Record<string, { readonly index: number; readonly box: EpochKeyBox }>>
  }
  readonly recoveryGrants?: Readonly<Record<string, Readonly<Record<string, { readonly index: number; readonly box: EpochKeyBox }>>>>
}

/** Member keys a lockbox can be sealed to. */
export interface GroupMemberKeys {
  readonly publicKey: string
  readonly wrapKey?: string
}

export interface SealedRecipientBox {
  readonly format: 'chronolog-sealed/v1'
  /** Original cryptographic scope. Copying or importing this box never retargets its recipients. */
  readonly logId: string
  readonly encoding: 'json' | 'bytes'
  readonly nonce: string
  readonly ciphertext: string
  readonly boxes: Readonly<Record<string, EpochKeyBox>>
}

/** A payload sealed under a key group's epoch key (`session.groups.seal`). */
export interface GroupSealedBox {
  readonly format: 'chronolog-group-box/v1'
  /** Original cryptographic scope, independent of the log currently storing the row. */
  readonly logId: string
  /** Registry topic of the group: `$keys` for envelope groups, else the private registry topic. */
  readonly registry: string
  readonly group: string
  readonly epoch: number
  /** Distinguishes a retained source epoch from the fork's fresh epoch of the same number. */
  readonly keyCommitment: string
  readonly encoding: 'json' | 'bytes'
  readonly nonce: string
  readonly ciphertext: string
}

export interface CheckpointBootstrapSnapshot {
  readonly derivation: ComputationResult
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly executionState: ExecutionState
  readonly historyDigest: string
  /** Per-partition rolling history digests that combine to `historyDigest`. */
  readonly historyDigests: Readonly<Record<string, string>>
  readonly stateRoot: string
}

export interface PublicOpBody {
  readonly raw: Uint8Array
  readonly signed: SignedOperation
  readonly core: OperationCore
}

/**
 * A held public op. `body` is null while a warm open has not read it from this device's store yet
 * (an op the sealed local cache folded); `held` then carries the cache's order fields and operation id.
 */
export interface StoredPublicOp {
  body: PublicOpBody | null
  readonly held?: { readonly order: KernelOperationOrder; readonly operationId: string }
}

/** What an envelope's store key alone does not say: its op id, key group and epoch (`fact-heads`). */
export interface EnvelopeHead {
  readonly opId: string
  readonly group: string
  readonly epoch: number
}

export interface StoredEncryptedEnvelope {
  readonly digest: string
  readonly head: EnvelopeHead
  /** Bytes and decoded envelope; null while a warm open has not read the envelope from the store yet. */
  body: { readonly raw: Uint8Array; readonly envelope: EncryptedOperationEnvelope } | null
  decrypted?: { readonly opId: string; readonly signed: SignedOperation; readonly core: OperationCore }
  /** Process-local result of authenticated plaintext validation; never restored from a peer flag. */
  authenticatedInvalid?: true
  /** Re-read from this device's own store (written by this replica), not received from a peer. */
  readonly fromStore?: true
}

export interface LocalPendingOp {
  readonly raw: Uint8Array
  readonly signed: SignedOperation
  readonly core: OperationCore
  currentEnvelopeDigest: string
  currentEpoch: number
  /** Commitment of the epoch key the current envelope is encrypted under. */
  currentCommitment: string
}

/**
 * Order fields of a kernel input without loading a deferred core (inputs whose envelopes stay
 * encrypted until a replay needs them; see `FactStore.deferCovered`).
 */
export function inputOrder(input: KernelOperationInput): { readonly authorTimestampMs: bigint; readonly author: Uint8Array; readonly visibility: OperationVisibility } {
  return input.order ?? input.core
}

/** Canonical-order comparator over kernel inputs (`inputOrder` fields). */
export function compareInputs(a: KernelOperationInput, b: KernelOperationInput): number {
  const x = inputOrder(a), y = inputOrder(b)
  return compareOperationOrder(
    { authorTimestampMs: x.authorTimestampMs, author: x.author, opId: a.opId },
    { authorTimestampMs: y.authorTimestampMs, author: y.author, opId: b.opId },
  )
}
