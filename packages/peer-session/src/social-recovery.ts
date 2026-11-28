/**
 * Threshold social recovery ("trusted backup contacts") of an `ApplicationSession`: a recovery
 * key split into Shamir shares sealed to guardians, a recovery vault holding every key group's
 * keys, guardian approvals that re-seal shares to a recovering device, and the recovering
 * device's reconstruction. Guardians never see application data.
 */
import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import { combineShares, decryptEpochPayload, encryptEpochPayload, splitSecret } from '@chronolog/crypto'
import type { JsonValue, TopicUpdate } from '@chronolog/protocol'
import { check } from '@chronolog/authority'
import type { ApplicationDevice } from './device.js'
import type { EpochKeyBox } from './genesis.js'
import { DEFAULT_KEY_GROUP, parseKeyGroupSlot } from './key-store.js'
import { opFields, type KeyGroups } from './key-groups.js'
import type { ApplicationOperation, ApplicationSubmission } from './operation.js'
import type { GuardianMember, GuardiansConfig, RecoveryRequestRecord } from './session-model.js'

type OpOptions = { readonly operationId?: string; readonly authorTimestampMs?: bigint }

export interface SocialRecoveryOptions {
  readonly logId: string
  readonly privateLog: boolean
  readonly device: ApplicationDevice
  readonly keyGroups: KeyGroups
  readonly query: (topic: string, input: JsonValue) => Promise<JsonValue>
  readonly submit: (input: ApplicationSubmission) => Promise<ApplicationOperation>
  /** Run `work` on the session's serial lane, then rematerialize (`rematerialize` is lane-internal). */
  readonly serial: <T>(work: () => Promise<T>) => Promise<T>
  readonly rematerialize: () => Promise<void>
}

export class SocialRecovery {
  readonly #o: SocialRecoveryOptions

  constructor(options: SocialRecoveryOptions) { this.#o = options }

  #submitPublic(updates: readonly TopicUpdate[], options: OpOptions): Promise<ApplicationOperation> {
    return this.#o.submit({ visibility: 'public', awaitMaterialized: true, updates, ...opFields(options) })
  }

  /**
   * Split a fresh recovery key into N shares (threshold M), encrypt every held key-group key in a
   * recovery vault under it, seal each share to its guardian, and set `$admission.guardians` and
   * `$keys.recovery` atomically.
   */
  async setup(options: { readonly guardians: readonly GuardianMember[]; readonly threshold: number } & OpOptions): Promise<ApplicationOperation> {
    check(options.guardians.length > 0, 'GUARDIANS_REQUIRED')
    check(Number.isSafeInteger(options.threshold) && options.threshold >= 1 && options.threshold <= options.guardians.length, 'INVALID_GUARDIAN_THRESHOLD')
    const updates: TopicUpdate[] = [{
      topic: '$admission',
      input: {
        action: 'setGuardians',
        guardians: {
          threshold: options.threshold,
          members: options.guardians.map(g => ({
            publicKey: g.publicKey,
            ...(g.wrapKey ? { wrapKey: g.wrapKey } : {}),
            ...(g.pqWrapKey ? { pqWrapKey: g.pqWrapKey } : {}),
            ...(g.label ? { label: g.label } : {}),
          })),
        },
      },
    }]
    if (this.#o.privateLog) {
      const recoveryKey = crypto.getRandomValues(new Uint8Array(32))
      // Every key group's held keys (on-log commitment matches), keyed by key-store slot.
      const vaultPayload = { groups: this.#o.keyGroups.heldGroupKeys(parseKeyGroupSlot) }
      const aad = utf8(`chronolog-recovery-vault:${this.#o.logId}`)
      const encVault = await encryptEpochPayload(recoveryKey, 0n, utf8(JSON.stringify(vaultPayload)), aad)
      const shares = splitSecret(recoveryKey, options.threshold, options.guardians.length)
      const guardianShares: Record<string, { readonly index: number; readonly box: EpochKeyBox }> = {}
      for (let i = 0; i < options.guardians.length; i++) {
        const g = options.guardians[i]!
        const share = shares[i]!
        const box = await this.#o.keyGroups.sealBoxForMember(g, share.bytes, `${this.#o.logId}:recovery-share`, share.index)
        check(box !== null, 'GUARDIAN_WRAP_KEY_REQUIRED')
        guardianShares[g.publicKey] = { index: share.index, box }
      }
      updates.push({
        topic: '$keys',
        input: {
          action: 'setRecoveryVault',
          vault: { nonce: bytesToHex(encVault.nonce), ciphertext: bytesToHex(encVault.ciphertext) },
          guardianShares: guardianShares as unknown as JsonValue,
        },
      })
    }
    return this.#submitPublic(updates, options)
  }

  /** A fresh device requests recovery with a short human-readable match code. */
  async request(options: { readonly requestId?: string; readonly label?: string; readonly verificationCode?: string } & OpOptions = {}): Promise<{
    readonly requestId: string
    readonly verificationCode: string
    readonly operation: ApplicationOperation
  }> {
    const device = this.#o.device
    const requestId = options.requestId ?? crypto.randomUUID()
    const codeBytes = crypto.getRandomValues(new Uint8Array(3))
    const codeNum = ((codeBytes[0]! << 16) | (codeBytes[1]! << 8) | codeBytes[2]!) % 1_000_000
    const verificationCode = options.verificationCode ?? String(codeNum).padStart(6, '0')
    const operation = await this.#submitPublic([{
      topic: '$admission',
      input: {
        action: 'requestRecovery',
        requestId,
        newPublicKey: device.identity.publicKey,
        newWrapKey: device.wrapKey.publicKey,
        ...(device.pqWrapKey ? { newPqWrapKey: device.pqWrapKey.publicKey } : {}),
        label: options.label ?? 'Recovered device',
        verificationCode,
      },
    }], options)
    return { requestId, verificationCode, operation }
  }

  /** A guardian approves a pending request and re-seals its Shamir share to the recovering device. */
  async approve(requestId: string, options: OpOptions = {}): Promise<ApplicationOperation> {
    const admInfo = (await this.#o.query('$admission', { kind: 'guardians' })) as {
      readonly recoveryRequests?: Readonly<Record<string, RecoveryRequestRecord>>
    }
    const req = admInfo?.recoveryRequests?.[requestId]
    check(req !== undefined && req.status === 'pending', 'RECOVERY_REQUEST_NOT_FOUND')
    const updates: TopicUpdate[] = [{ topic: '$admission', input: { action: 'approveRecovery', requestId } }]
    if (this.#o.privateLog) {
      const myShare = (await this.#o.query('$keys', { guardianShareFor: this.#o.device.identity.publicKey })) as {
        readonly index: number
        readonly box: EpochKeyBox
      } | null
      check(myShare !== null, 'GUARDIAN_SHARE_MISSING')
      const shareBytes = await this.#o.keyGroups.openBox(myShare.box, `${this.#o.logId}:recovery-share`, myShare.index)
      const resealedBox = await this.#o.keyGroups.sealBoxForMember(
        { ...(req.newWrapKey ? { wrapKey: req.newWrapKey } : {}), ...(req.newPqWrapKey ? { pqWrapKey: req.newPqWrapKey } : {}) },
        shareBytes,
        `${this.#o.logId}:recovery-grant`,
        myShare.index,
      )
      check(resealedBox !== null, 'RECOVERY_TARGET_WRAP_KEY_REQUIRED')
      updates.push({
        topic: '$keys',
        input: { action: 'submitRecoveryShare', member: req.newPublicKey, index: myShare.index, box: resealedBox as unknown as JsonValue },
      })
    }
    return this.#submitPublic(updates, options)
  }

  /**
   * On the recovering device once threshold guardians approved: open the shares, reconstruct the
   * recovery key, decrypt the vault, install every key group's keys and rematerialize.
   */
  complete(): Promise<{ readonly restoredEpochs: number; readonly restoredGroups: number }> {
    return this.#o.serial(async () => {
      if (!this.#o.privateLog) return { restoredEpochs: 0, restoredGroups: 0 }
      const self = this.#o.device.identity.publicKey
      const admInfo = (await this.#o.query('$admission', { kind: 'guardians' })) as { readonly guardians?: GuardiansConfig | null }
      const threshold = admInfo?.guardians?.threshold ?? 1
      const rec = (await this.#o.query('$keys', { recoveryFor: self })) as unknown as {
        readonly vault: { readonly nonce: string; readonly ciphertext: string } | null
        readonly shares: Readonly<Record<string, { readonly index: number; readonly box: EpochKeyBox }>>
      }
      check(rec?.vault !== null && rec?.vault !== undefined, 'RECOVERY_VAULT_MISSING')
      const shareEntries = Object.values(rec.shares ?? {})
      check(shareEntries.length >= threshold, 'INSUFFICIENT_RECOVERY_SHARES')
      const decodedShares: { index: number; bytes: Uint8Array }[] = []
      for (const entry of shareEntries.slice(0, threshold)) {
        decodedShares.push({ index: entry.index, bytes: await this.#o.keyGroups.openBox(entry.box, `${this.#o.logId}:recovery-grant`, entry.index) })
      }
      const recoveryKey = combineShares(decodedShares)
      const plainBytes = await decryptEpochPayload(recoveryKey, {
        epoch: 0n,
        nonce: hexToBytes(rec.vault.nonce),
        ciphertext: hexToBytes(rec.vault.ciphertext),
      }, utf8(`chronolog-recovery-vault:${this.#o.logId}`))
      const parsed = JSON.parse(new TextDecoder().decode(plainBytes)) as { readonly groups?: Record<string, Record<string, string>> }
      let restoredEpochs = 0
      let restoredGroups = 0
      for (const [slot, eps] of Object.entries(parsed.groups ?? {})) {
        const parsedSlot = parseKeyGroupSlot(slot)
        if (parsedSlot === null) continue
        for (const [epStr, hexKey] of Object.entries(eps)) {
          await this.#o.keyGroups.installEpochKey(Number(epStr), hexToBytes(hexKey), parsedSlot.group, parsedSlot.registry)
          if (slot === DEFAULT_KEY_GROUP) restoredEpochs++
        }
        if (slot !== DEFAULT_KEY_GROUP) restoredGroups++
      }
      await this.#o.rematerialize()
      return { restoredEpochs, restoredGroups }
    })
  }
}
