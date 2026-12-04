import { hkdf } from '@noble/hashes/hkdf'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, hexToBytes, utf8, buildOutboxTree, normalizeOutboxBatch, normalizeOutboxLeaf,
  outboxEncryptionContext, outboxMessageCommitment, outboxRecipientCommitment, verifyOutboxPath,
  OUTBOX_MAX_CIPHERTEXT_BYTES, OUTBOX_MAX_LEAVES, type OutboxBatch, type OutboxLeaf, type OutboxPath, type OutboxCasNode } from '@chronolog/protocol'
import { hpkeSendExportBase, hpkeReceiveExportBase } from './hpke.js'

const EXPORTER = utf8('chronolog/outbox/batch-secret/v1')
const buffer = (bytes: Uint8Array): ArrayBuffer => Uint8Array.from(bytes).buffer
function messageKey(secret: Uint8Array, index: number): Uint8Array {
  const slot = new Uint8Array(4)
  new DataView(slot.buffer).setUint32(0, index)
  return Uint8Array.from(hkdf(sha256, secret, slot, utf8('chronolog/outbox/message-key/v1'), 32))
}
function aad(context: Uint8Array, encapsulation: string, index: number, commitment: string): Uint8Array {
  const suffix = utf8(JSON.stringify([encapsulation, index, commitment]))
  const result = new Uint8Array(4 + context.length + suffix.length)
  new DataView(result.buffer).setUint32(0, context.length)
  result.set(context, 4); result.set(suffix, 4 + context.length)
  return result
}

/** One pure ML-KEM encapsulation per batch; independent per-leaf AEAD keys.
 * Source authorization and the original operation signature are checked separately. */
export async function sealOutboxBatch(options: {
  readonly source: string
  readonly author: string
  readonly target: string
  readonly channel: string
  readonly generation: string
  readonly wrapKey: string
  readonly recipientPublicKey: Uint8Array
  readonly recipientEpoch: number
  readonly messages: readonly Uint8Array[]
}): Promise<{ readonly batch: OutboxBatch; readonly leaves: readonly OutboxLeaf[]; readonly paths: readonly OutboxPath[]; readonly nodes: readonly OutboxCasNode[] }> {
  if (!Array.isArray(options.messages) || options.messages.length < 1 || options.messages.length > OUTBOX_MAX_LEAVES ||
      options.messages.some(m => !(m instanceof Uint8Array) || m.length > OUTBOX_MAX_CIPHERTEXT_BYTES - 48)) throw new Error('OUTBOX_MESSAGE_LIMIT')
  const recipient = Uint8Array.from(options.recipientPublicKey)
  const header = { format: 'chronolog-outbox-batch/v1' as const, target: options.target, channel: options.channel,
    generation: options.generation, wrapKey: options.wrapKey, recipient: outboxRecipientCommitment(recipient), recipientEpoch: options.recipientEpoch,
    nonce: bytesToHex(crypto.getRandomValues(new Uint8Array(32))), count: options.messages.length }
  const context = outboxEncryptionContext(options.source, options.author, header)
  const { encapsulatedKey, exportedSecret } = await hpkeSendExportBase(recipient, context, EXPORTER, 32)
  const encapsulation = bytesToHex(encapsulatedKey), leaves: OutboxLeaf[] = []
  try {
    for (const [index, raw] of (options.messages as readonly Uint8Array[]).entries()) {
      const message = Uint8Array.from(raw), salt = crypto.getRandomValues(new Uint8Array(32)), keyBytes = messageKey(exportedSecret, index)
      const plaintext = new Uint8Array(32 + message.length)
      try {
        plaintext.set(salt); plaintext.set(message, 32)
        const commitment = outboxMessageCommitment(message, salt)
        const key = await crypto.subtle.importKey('raw', buffer(keyBytes), 'AES-GCM', false, ['encrypt'])
        // Independent random KEM secret and independently derived key for every index.
        const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12),
          additionalData: buffer(aad(context, encapsulation, index, commitment)), tagLength: 128 }, key, buffer(plaintext))
        leaves.push({ commitment, ciphertext: bytesToHex(new Uint8Array(ciphertext)) })
      } finally { keyBytes.fill(0); plaintext.fill(0); message.fill(0); salt.fill(0) }
    }
    const tree = buildOutboxTree(leaves)
    return { batch: normalizeOutboxBatch({ ...header, encapsulation, root: tree.root }), leaves, paths: tree.paths, nodes: tree.nodes }
  } finally { exportedSecret.fill(0) }
}

/** Caller first verifies source acceptance; decryptability does not confer authorship. */
export async function openOutboxMessage(options: {
  readonly source: string
  readonly author: string
  readonly batch: OutboxBatch
  readonly leaf: OutboxLeaf
  readonly path: OutboxPath
  readonly recipientPublicKey: Uint8Array
  readonly recipientPrivateKey: Uint8Array
}): Promise<{ readonly bytes: Uint8Array; readonly salt: Uint8Array }> {
  const batch = normalizeOutboxBatch(options.batch), leaf = normalizeOutboxLeaf(options.leaf)
  const path = { index: options.path.index, siblings: [...options.path.siblings] }
  verifyOutboxPath(batch, leaf, path)
  const recipient = Uint8Array.from(options.recipientPublicKey), seed = Uint8Array.from(options.recipientPrivateKey)
  let secret: Uint8Array | undefined, keyBytes: Uint8Array | undefined, plaintext: Uint8Array | undefined
  try {
    if (outboxRecipientCommitment(recipient) !== batch.recipient) throw new Error('OUTBOX_RECIPIENT_MISMATCH')
    const { root: _root, encapsulation, ...header } = batch
    const context = outboxEncryptionContext(options.source, options.author, header)
    secret = await hpkeReceiveExportBase(seed, recipient, hexToBytes(encapsulation), context, EXPORTER, 32)
    keyBytes = messageKey(secret, path.index)
    const key = await crypto.subtle.importKey('raw', buffer(keyBytes), 'AES-GCM', false, ['decrypt'])
    plaintext = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(12),
      additionalData: buffer(aad(context, encapsulation, path.index, leaf.commitment)), tagLength: 128 }, key, buffer(hexToBytes(leaf.ciphertext))))
    if (plaintext.length < 32 || outboxMessageCommitment(plaintext.subarray(32), plaintext.subarray(0, 32)) !== leaf.commitment) throw new Error('OUTBOX_MESSAGE_MISMATCH')
    return { bytes: plaintext.slice(32), salt: plaintext.slice(0, 32) }
  } finally { seed.fill(0); secret?.fill(0); keyBytes?.fill(0); plaintext?.fill(0) }
}
