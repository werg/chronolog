/**
 * Local authoring of an `ApplicationSession`: validate an operation's partition, visibility and
 * key group, sign it, and store it durably — a public op, or an encrypted envelope sealed under its
 * key group's current epoch plus its `local-pending` record — before any network delivery.
 * Idempotent per `(visibility, author, operationId)`.
 */
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { epochKeyCommitment } from '@chronolog/crypto'
import {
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
  type OperationAssumptionsConfig,
  type OperationCore,
  type OperationVisibility,
  type TopicUpdate,
} from '@chronolog/protocol'
import { check } from '@chronolog/authority'
import type { KernelOperationInput } from '@chronolog/materializer'
import type { ApplicationDevice } from './device.js'
import type { FactStore } from './fact-store.js'
import type { KeyGroups } from './key-groups.js'
import type { ApplicationSubmission } from './operation.js'

interface PreparedOperation {
  readonly updates: readonly TopicUpdate[]
  readonly visibility: OperationVisibility
  readonly assumptions: OperationAssumptionsConfig | undefined
  /** Key group of an encrypted op (undefined for public ops). */
  readonly group: string | undefined
}

export class OperationAuthor {
  readonly #logId: string
  readonly #privateLog: boolean
  readonly #device: ApplicationDevice
  readonly #facts: FactStore
  readonly #keyGroups: KeyGroups

  constructor(options: { readonly logId: string; readonly privateLog: boolean; readonly device: ApplicationDevice; readonly facts: FactStore; readonly keyGroups: KeyGroups }) {
    this.#logId = options.logId
    this.#privateLog = options.privateLog
    this.#device = options.device
    this.#facts = options.facts
    this.#keyGroups = options.keyGroups
  }

  /** Visibility, normalized assumptions and the key group of an op about to be authored. */
  #prepare(input: ApplicationSubmission): PreparedOperation {
    check(Array.isArray(input.updates) && input.updates.length > 0, 'OPERATION_UPDATES_REQUIRED')
    const updates: readonly TopicUpdate[] = input.updates
    const allControl = updates.every(u => isControlTopic(u.topic))
    check(!updates.some(u => isControlTopic(u.topic)) || allControl, 'OPERATION_CROSS_PARTITION_FORBIDDEN')
    const visibility: OperationVisibility = input.visibility ?? (this.#privateLog && !allControl ? 'encrypted' : 'public')
    if (this.#privateLog) {
      if (allControl) check(visibility === 'public', 'CONTROL_OP_MUST_BE_PUBLIC')
      else check(visibility === 'encrypted', 'PRIVATE_OP_MUST_BE_ENCRYPTED')
    }
    const checks: OperationAssumption[] = [...(input.assumptions?.checks ?? [])]
    const onFailed = input.assumptions?.onFailed
    const assumptions = checks.length > 0 ? normalizeAssumptionsConfig({ checks, ...(onFailed === undefined ? {} : { onFailed }) }) : undefined
    let group: string | undefined
    if (this.#privateLog && visibility === 'encrypted') {
      const groups = new Set(updates.map(u => this.#keyGroups.topicGroup(u.topic)))
      check(groups.size === 1, 'OPERATION_CROSS_GROUP_FORBIDDEN')
      group = [...groups][0]!
    }
    return { updates, visibility, assumptions, group }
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
    }
  }

  /** Sign and durably store a new operation; returns its ids (`created: false` for an idempotent repeat). */
  async author(input: ApplicationSubmission): Promise<{ readonly opId: string; readonly operationId: string; readonly created: boolean }> {
    const prepared = this.#prepare(input)
    const operationId = input.operationId ?? crypto.randomUUID()
    // Idempotent per (visibility, author, operationId), including ops already settled remotely.
    const existing = this.#facts.ownOpId(prepared.visibility, operationId)
    if (existing !== undefined) return { opId: existing, operationId, created: false }
    // An op referenced by an assumption must sort first: author no earlier than it.
    let causalFloorMs = 0n
    if (prepared.assumptions !== undefined) {
      const referenced = new Set<string>()
      for (const chk of prepared.assumptions.checks) {
        if (chk.kind === 'op_accepted' || chk.kind === 'op_rejected' || chk.kind === 'op_present') referenced.add(chk.opId)
        else if ((chk.kind === 'topic_revision' || chk.kind === 'author_last_op') && chk.lastOpId !== null) referenced.add(chk.lastOpId)
      }
      causalFloorMs = this.#facts.causalFloorMs(referenced)
    }
    const nowMs = BigInt(Date.now())
    const core = this.#core(prepared, operationId, input.authorTimestampMs ?? (nowMs >= causalFloorMs ? nowMs : causalFloorMs))
    const signed = await signOperationCore(core, this.#device.identity.privateKey)
    const opBytes = encodeSignedOperation(signed)
    // No host stores (and no peer receives through one) a control op over the shared bound:
    // refuse it here, before it is stored and offered in every later sync round.
    if (prepared.visibility === 'public' && prepared.updates.every(u => isControlTopic(u.topic))) {
      check(opBytes.byteLength <= MAX_CONTROL_OP_BYTES, 'CONTROL_OP_TOO_LARGE')
    }
    const opIdBytes = operationIdDigest(signed.coreBytes)
    const opId = bytesToHex(opIdBytes)
    const group = prepared.group
    if (group === undefined) {
      await this.#facts.addOwnPublicOp(opId, opBytes, signed, core)
      return { opId, operationId, created: true }
    }
    const epoch = this.#keyGroups.currentEpoch(group)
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
  simulationInput(input: ApplicationSubmission): KernelOperationInput {
    const prepared = this.#prepare(input)
    const core = this.#core(prepared, input.operationId ?? `sim:${crypto.randomUUID()}`, input.authorTimestampMs ?? BigInt(Date.now()))
    // The epoch submit() would seal under, so a simulation sees the same `maxOpsPerEpoch` budget.
    const group = prepared.group
    const epoch = group === undefined ? -1 : this.#keyGroups.currentEpoch(group)
    return {
      opId: operationIdDigest(encodeOperationCore(core)),
      core,
      verified: true,
      ...(group === undefined ? {} : epoch >= 0 ? { group, epoch } : { group }),
    }
  }
}
