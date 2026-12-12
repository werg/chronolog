import { concatBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { encodeKernelCbor } from '@chronolog/kernel'
export const DEFAULT_NOTARY_WATERMARK_LAG_MS = 5_000
export interface NotaryReceipt {
  readonly v: 1
  readonly logId: string
  readonly domain: string
  readonly factId: string
  readonly receivedAtMs: number
  readonly signature: Uint8Array
}
export interface NotaryCheckpointClaim {
  readonly v: 1
  readonly logId: string
  readonly domain: string
  readonly throughMs: number
  readonly authorityThroughMs: number
  readonly lastAuthorKey?: { readonly authorTime: number; readonly factId: string }
  readonly stateRoot: string
  readonly signer: Uint8Array
  readonly signature: Uint8Array
}
type Signer = { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
type ReceiptBody = Omit<NotaryReceipt, 'v' | 'signature'>
type CheckpointBody = Omit<NotaryCheckpointClaim, 'v' | 'signer' | 'signature'>

/** Fixed-width millisecond coordinates sort lexicographically in both storage backends. */
export function notaryTimeKey(ms: number): string {
  if (!Number.isSafeInteger(ms) || ms < 0 || ms >= 1e15) throw new Error('NOTARY_TIME_INVALID')
  return String(ms).padStart(15, '0')
}
function receiptBytes(body: ReceiptBody): Uint8Array {
  notaryTimeKey(body.receivedAtMs)
  return concatBytes(utf8('chronolog/notary-receipt/v1'), encodeKernelCbor([body.logId, body.domain, body.factId, body.receivedAtMs]))
}
function checkpointBytes(body: CheckpointBody): Uint8Array {
  notaryTimeKey(body.throughMs)
  notaryTimeKey(body.authorityThroughMs)
  return concatBytes(utf8('chronolog/notary-checkpoint/v1'), encodeKernelCbor([body.logId, body.domain, body.throughMs, body.authorityThroughMs, body.stateRoot, body.lastAuthorKey ?? null]))
}
export function signNotaryReceipt(identity: Signer, body: ReceiptBody): NotaryReceipt {
  return { ...body, v: 1, signature: signMLDSA65Sync(identity.signingSeed, receiptBytes(body)) }
}
export function verifyNotaryReceipt(receipt: NotaryReceipt, notaryPublicKeyHex: string): boolean {
  try { return receipt.v === 1 && verifyMLDSA65Sync(hexToBytes(notaryPublicKeyHex), receiptBytes(receipt), receipt.signature) } catch { return false }
}
export function signNotaryCheckpoint(signer: Signer, body: CheckpointBody): NotaryCheckpointClaim {
  return { ...body, v: 1, signer: signer.publicKey, signature: signMLDSA65Sync(signer.signingSeed, checkpointBytes(body)) }
}
export function verifyNotaryCheckpoint(claim: NotaryCheckpointClaim): boolean {
  try { return claim.v === 1 && verifyMLDSA65Sync(claim.signer, checkpointBytes(claim), claim.signature) } catch { return false }
}
export interface NotaryExportedViewSignature {
  readonly v: 1
  readonly logId: string
  readonly domain: string
  readonly viewName: string
  readonly cutTimeMs: number
  readonly viewRoot: string
  readonly signature: Uint8Array
}
type ViewBody = Omit<NotaryExportedViewSignature, 'signature' | 'v'>
function viewBytes(body: ViewBody): Uint8Array {
  notaryTimeKey(body.cutTimeMs)
  return concatBytes(utf8('chronolog/notary-exported-view/v1'), encodeKernelCbor([body.logId, body.domain, body.viewName, body.cutTimeMs, body.viewRoot]))
}
export function signNotaryExportedView(identity: Signer, body: ViewBody): NotaryExportedViewSignature {
  return { ...body, v: 1, signature: signMLDSA65Sync(identity.signingSeed, viewBytes(body)) }
}
export function verifyNotaryExportedView(cut: NotaryExportedViewSignature, notaryPublicKeyHex: string): boolean {
  try { return cut.v === 1 && verifyMLDSA65Sync(hexToBytes(notaryPublicKeyHex), viewBytes(cut), cut.signature) } catch { return false }
}
