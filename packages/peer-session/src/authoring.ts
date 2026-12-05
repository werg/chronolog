/**
 * Local authoring of an `ApplicationSession`: validate an operation's partition, visibility and
 * key group, sign it, and store it durably — a public op, or an encrypted envelope sealed under its
 * key group's current epoch plus its `local-pending` record — before any network delivery.
 * Idempotent per `(log, application owner, request scope, author, operationId)`.
 */
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { epochKeyCommitment } from '@chronolog/crypto'
import {
  applicationRequestScope,
  decodeTrustedOperationCore,
  encodeEncryptedEnvelope,
  encodeOperationCore,
  encodeSignedOperation,
  encryptedEnvelopeDigest,
  isControlTopic,
  MAX_CONTROL_OP_BYTES,
  normalizeAssumptionsConfig,
  normalizeJsonValue,
  operationIdDigest,
  signOperationCore,
  type OperationAssumption,
  type ExecutionState,
  type OperationAssumptionsConfig,
  type OperationCore,
  type OperationVisibility,
  type SignedOperation,
  type TopicUpdate,
} from '@chronolog/protocol'
import { check } from '@chronolog/authority'
import { coreExecutionHandle, coreExecutionIntent, executionHandle, executionView, readExecutionHandle, readExecutionReceipt, type KernelOperationInput } from '@chronolog/materializer'
import type { ContentAddressedStore } from '@chronolog/records'
import type { ApplicationDevice } from './device.js'
import type { FactStore } from './fact-store.js'
import type { KeyGroups } from './key-groups.js'
import type { ApplicationSubmission } from './operation.js'

interface PreparedOperation {
  readonly updates: readonly TopicUpdate[]
  readonly visibility: OperationVisibility
  readonly assumptions: OperationAssumptionsConfig | undefined
  readonly importedFrom: SignedOperation | undefined
  readonly historyInclusion: OperationCore['historyInclusion']
  readonly encryptionContext: OperationCore['encryptionContext']
  readonly attestation: OperationCore['attestation']
  /** Key group of an encrypted op (undefined for public ops). */
  readonly group: string | undefined
}

export class OperationAuthor {
  readonly #logId: string
  readonly #privateLog: boolean
  readonly #device: ApplicationDevice
  readonly #facts: FactStore
  readonly #keyGroups: KeyGroups
  readonly #originFloorMs: bigint
  readonly #cas: ContentAddressedStore
  readonly #executionState: () => ExecutionState
  readonly #frontierFloorMs: () => bigint
  readonly #authorityOpIds: () => Promise<readonly string[]>
  /** This device's last automatic stamp: its next op sorts after it, never tied with it. */
  #lastStampMs = 0n

  /**
   * `frontierFloorMs`: the earliest timestamp an op may carry so it orders after the kernel's
   * adopted or folded frontier. A replica booted from a snapshot holds no ops before it, so an op
   * stamped at or below it (a clock behind the snapshot's newest op) would force a rewind that only
   * history could serve.
   *
   * `authorityOpIds`: the latest accepted ops that define who may author (`$admission`, `$keys`).
   * An op is stamped after each of them, so it never sorts before the admission or grant it relies
   * on, even when the admitting device's clock ran ahead of this one.
   */
  constructor(options: { readonly logId: string; readonly privateLog: boolean; readonly device: ApplicationDevice; readonly facts: FactStore; readonly keyGroups: KeyGroups; readonly cas: ContentAddressedStore; readonly executionState: () => ExecutionState; readonly originFloorMs?: bigint; readonly frontierFloorMs?: () => bigint; readonly authorityOpIds?: () => Promise<readonly string[]> }) {
    this.#logId = options.logId
    this.#privateLog = options.privateLog
    this.#device = options.device
    this.#facts = options.facts
    this.#keyGroups = options.keyGroups
    this.#originFloorMs = options.originFloorMs ?? 0n
    this.#cas = options.cas
    this.#executionState = options.executionState
    this.#frontierFloorMs = options.frontierFloorMs ?? (() => 0n)
    this.#authorityOpIds = options.authorityOpIds ?? (async () => [])
  }

  /** One past the newest accepted authority op (`$admission`, `$keys`) this replica holds; 0 when none. */
  async authorityFloorMs(): Promise<bigint> {
    const view = executionView(this.#executionState(), 'public', this.#privateLog)
    let floor = 0n
    for (const id of await this.#authorityOpIds()) {
      const receipt = await readExecutionReceipt(this.#cas, view, id)
      if (receipt !== null && receipt.outcome === 'accepted') {
        const after = BigInt(receipt.stamp.authorTimestampMs) + 1n
        if (after > floor) floor = after
      }
    }
    return floor
  }

  async #timestamp(prepared: PreparedOperation, explicit: bigint | undefined, remember: boolean): Promise<bigint> {
    if (explicit !== undefined) return explicit
    const referenced = new Set<string>()
    for (const chk of prepared.assumptions?.checks ?? []) {
      if (chk.kind === 'op_accepted' || chk.kind === 'op_rejected' || chk.kind === 'op_present') referenced.add(chk.opId)
      else if ((chk.kind === 'topic_revision' || chk.kind === 'author_last_op') && chk.lastOpId !== null) referenced.add(chk.lastOpId)
    }
    const view = executionView(this.#executionState(), prepared.group ?? 'public', this.#privateLog)
    let floor = this.#originFloorMs
    const frontierFloor = this.#frontierFloorMs()
    if (frontierFloor > floor) floor = frontierFloor
    const authorityFloor = await this.authorityFloorMs()
    if (authorityFloor > floor) floor = authorityFloor
    for (const id of referenced) {
      const receipt = await readExecutionReceipt(this.#cas, view, id)
      if (receipt !== null) {
        const after = BigInt(receipt.stamp.authorTimestampMs) + 1n
        if (after > floor) floor = after
      }
    }
    // A just-authored local dependency may still be waiting to enter execution state. Pending
    // authoring facts supplement its timestamp; restored checkpoints never need historical facts.
    const pendingFloor = this.#facts.causalFloorMs(referenced)
    if (pendingFloor > floor) floor = pendingFloor
    if (this.#lastStampMs + 1n > floor) floor = this.#lastStampMs + 1n
    const now = BigInt(Date.now())
    const stamp = now > floor ? now : floor
    if (remember) this.#lastStampMs = stamp
    return stamp
  }

  /** Visibility, normalized assumptions and the key group of an op about to be authored. */
  #prepare(input: ApplicationSubmission): PreparedOperation {
    const history = input.historyInclusion !== undefined
    check(Array.isArray(input.updates) && (history ? input.updates.length === 0 : input.updates.length > 0), 'OPERATION_UPDATES_REQUIRED')
    check(input.keyGroup === undefined || history, 'OPERATION_KEY_GROUP_HINT_FORBIDDEN')
    const updates: readonly TopicUpdate[] = input.updates
    const allControl = history ? input.visibility !== 'encrypted' : updates.every(u => isControlTopic(u.topic))
    check(!updates.some(u => isControlTopic(u.topic)) || allControl, 'OPERATION_CROSS_PARTITION_FORBIDDEN')
    const visibility: OperationVisibility = input.visibility ?? (this.#privateLog && !allControl ? 'encrypted' : 'public')
    if (!this.#privateLog) check(visibility === 'public', 'PUBLIC_LOG_ENCRYPTED_OP_FORBIDDEN')
    if (this.#privateLog) {
      if (allControl) check(visibility === 'public', 'CONTROL_OP_MUST_BE_PUBLIC')
      else check(visibility === 'encrypted', 'PRIVATE_OP_MUST_BE_ENCRYPTED')
    }
    const checks: OperationAssumption[] = [...(input.assumptions?.checks ?? [])]
    const onFailed = input.assumptions?.onFailed
    const assumptions = checks.length > 0 ? normalizeAssumptionsConfig({ checks, ...(onFailed === undefined ? {} : { onFailed }) }) : undefined
    let group: string | undefined
    if (this.#privateLog && visibility === 'encrypted') {
      const groups = new Set(history ? [input.keyGroup ?? 'default'] : updates.map(u => this.#keyGroups.topicGroup(u.topic)))
      check(groups.size === 1, 'OPERATION_CROSS_GROUP_FORBIDDEN')
      group = [...groups][0]!
    }
    return { updates, visibility, assumptions, group, importedFrom: input.importedFrom, historyInclusion: input.historyInclusion, encryptionContext: undefined, attestation: input.attestation }
  }

  /** Fresh work needs today's write epoch. An exact retry retains its original signed epoch. */
  #freshContext(prepared: PreparedOperation): PreparedOperation {
    if (prepared.group === undefined) return prepared
    const epoch = this.#keyGroups.writableEpoch(prepared.group)
    check(epoch >= 0, 'EPOCH_KEY_REQUIRED')
    return { ...prepared, encryptionContext: { group: prepared.group, epoch } }
  }

  #core(prepared: PreparedOperation, operationId: string, authorTimestampMs: bigint): OperationCore {
    return {
      version: 1,
      logId: hexToBytes(this.#logId),
      author: hexToBytes(this.#device.identity.publicKey),
      operationId,
      authorTimestampMs,
      nonce: crypto.getRandomValues(new Uint8Array(16)),
      visibility: prepared.visibility,
      updates: prepared.updates.map(u => ({ topic: u.topic, input: normalizeJsonValue(u.input) })),
      ...(prepared.assumptions === undefined ? {} : { assumptions: prepared.assumptions }),
      ...(prepared.importedFrom === undefined ? {} : { importedFrom: prepared.importedFrom }),
      ...(prepared.historyInclusion === undefined ? {} : { historyInclusion: prepared.historyInclusion }),
      ...(prepared.encryptionContext === undefined ? {} : { encryptionContext: prepared.encryptionContext }),
      ...(prepared.attestation === undefined ? {} : { attestation: prepared.attestation }),
    }
  }

  /** Shared authoring/preview preparation; only genuinely fresh work selects a new time and epoch. */
  async #resolveIntent(input: ApplicationSubmission, simulation: boolean): Promise<{ readonly core: OperationCore; readonly existing?: string }> {
    const prepared = this.#prepare(input)
    const operationId = input.operationId ?? (simulation ? `sim:${crypto.randomUUID()}` : crypto.randomUUID())
    // Retries bind the original confidentiality group, including cold settled operations.
    const scope = applicationRequestScope(prepared.visibility, prepared.group)
    const handle = executionHandle(this.#logId, scope, this.#device.identity.publicKey, operationId)
    const settled = await readExecutionHandle(this.#cas, executionView(this.#executionState(), prepared.group ?? 'public', this.#privateLog), handle)
    const existing = settled?.opId ?? this.#facts.ownOpId(scope, operationId)
    if (existing !== undefined) {
      const signed = await this.#facts.signedOperation(existing)
      check(signed !== null, 'OPERATION_RETRY_ORIGINAL_REQUIRED')
      const original = decodeTrustedOperationCore(signed.coreBytes)
      check(coreExecutionHandle(original) === handle, 'OPERATION_RETRY_IDENTITY_MISMATCH')
      // Omitted author time and the current transport epoch never rewrite an existing intent.
      // Explicitly changed time, payload, assumptions or imported evidence is a conflict.
      const retry = this.#core({ ...prepared, encryptionContext: original.encryptionContext }, operationId,
        input.authorTimestampMs ?? original.authorTimestampMs)
      check(coreExecutionIntent(retry) === coreExecutionIntent(original), 'operation_conflict')
      return { core: original, existing }
    }
    const fresh = this.#freshContext(prepared)
    return { core: this.#core(fresh, operationId, await this.#timestamp(fresh, input.authorTimestampMs, !simulation)) }
  }

  /** Sign and durably store a new operation; returns its ids (`created: false` for an idempotent repeat). */
  async author(input: ApplicationSubmission): Promise<{ readonly opId: string; readonly operationId: string; readonly created: boolean }> {
    const { core, existing } = await this.#resolveIntent(input, false)
    const operationId = core.operationId
    if (existing !== undefined) return { opId: existing, operationId, created: false }
    const signed = await signOperationCore(core, this.#device.identity.privateKey)
    const opBytes = encodeSignedOperation(signed)
    // No host stores (and no peer receives through one) a control op over the shared bound:
    // refuse it here, before it is stored and offered in every later sync round.
    if (core.visibility === 'public' && core.updates.every(u => isControlTopic(u.topic))) {
      check(opBytes.byteLength <= MAX_CONTROL_OP_BYTES, 'CONTROL_OP_TOO_LARGE')
    }
    const opIdBytes = operationIdDigest(signed.coreBytes)
    const opId = bytesToHex(opIdBytes)
    const group = core.encryptionContext?.group
    if (group === undefined) {
      await this.#facts.addOwnPublicOp(opId, opBytes, signed, core)
      return { opId, operationId, created: true }
    }
    const epoch = core.encryptionContext!.epoch
    check(epoch >= 0, 'EPOCH_KEY_REQUIRED')
    const epochKey = this.#keyGroups.groupKey(group, epoch)
    check(epochKey !== undefined, 'EPOCH_KEY_MISSING')
    const envelope = await this.#keyGroups.encryptOperationEnvelope({
      epochKey,
      epoch,
      opBytes,
      logIdBytes: core.logId,
      opIdBytes,
      authorBytes: core.author,
      group,
    })
    const envelopeBytes = encodeEncryptedEnvelope(envelope)
    await this.#facts.addOwnEncryptedOp({
      opId,
      raw: opBytes,
      signed,
      core,
      envelope,
      envelopeBytes,
      envelopeDigest: bytesToHex(encryptedEnvelopeDigest(envelopeBytes)),
      epoch,
      commitment: epochKeyCommitment(epochKey),
    })
    return { opId, operationId, created: true }
  }

  /** The kernel input `submit` would produce, unsigned, for a dry run. */
  async simulationInput(input: ApplicationSubmission): Promise<KernelOperationInput> {
    const { core } = await this.#resolveIntent(input, true)
    // Retries reuse their original core; fresh work sees the same epoch budget as submit().
    const group = core.encryptionContext?.group
    const epoch = core.encryptionContext?.epoch ?? -1
    return {
      opId: operationIdDigest(encodeOperationCore(core)),
      core,
      verified: true,
      ...(group === undefined ? {} : epoch >= 0 ? { group, epoch } : { group }),
    }
  }
}
