import { concatBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { encodeKernelCbor } from '@chronolog/kernel'

type Signer = { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }

/** Fixed-width millisecond coordinates sort lexicographically in both storage backends. */
export function logTimeKey(ms: number): string {
  if (!Number.isSafeInteger(ms) || ms < 0 || ms >= 1e15) throw new Error('LOG_TIME_INVALID')
  return String(ms).padStart(15, '0')
}

/** A checkpoint of a domain's final state through `throughMs` (the final cut), signed by its publisher. */
export interface LogCheckpointClaim {
  readonly v: 1
  readonly logId: string
  readonly domain: string
  readonly throughMs: number
  readonly stateRoot: string
  readonly signer: Uint8Array
  readonly signature: Uint8Array
}
type CheckpointBody = Omit<LogCheckpointClaim, 'v' | 'signer' | 'signature'>

function checkpointBytes(body: CheckpointBody): Uint8Array {
  logTimeKey(body.throughMs)
  return concatBytes(utf8('chronolog/log-checkpoint/v1'), encodeKernelCbor([body.logId, body.domain, body.throughMs, body.stateRoot]))
}
export function signCheckpointClaim(signer: Signer, body: CheckpointBody): LogCheckpointClaim {
  return { ...body, v: 1, signer: signer.publicKey, signature: signMLDSA65Sync(signer.signingSeed, checkpointBytes(body)) }
}
export function verifyCheckpointClaim(claim: LogCheckpointClaim): boolean {
  try { return claim.v === 1 && verifyMLDSA65Sync(claim.signer, checkpointBytes(claim), claim.signature) } catch { return false }
}

/** An exported view's cut: its root at `cutTimeMs`, signed by an exporter of the source log. */
export interface ExportedViewCut {
  readonly v: 1
  readonly logId: string
  readonly domain: string
  readonly viewName: string
  readonly cutTimeMs: number
  readonly viewRoot: string
  /** The exporter's ML-DSA-65 public key (hex). */
  readonly signer: string
  readonly signature: Uint8Array
}
type ViewBody = Omit<ExportedViewCut, 'signature' | 'v' | 'signer'>
function viewBytes(body: ViewBody): Uint8Array {
  logTimeKey(body.cutTimeMs)
  return concatBytes(utf8('chronolog/exported-view/v2'), encodeKernelCbor([body.logId, body.domain, body.viewName, body.cutTimeMs, body.viewRoot]))
}
export function signExportedViewCut(signer: Signer & { readonly publicKeyHex: string }, body: ViewBody): ExportedViewCut {
  return { ...body, v: 1, signer: signer.publicKeyHex, signature: signMLDSA65Sync(signer.signingSeed, viewBytes(body)) }
}
/** Whether `cut` is signed by `exporterHex` (when given, else by the key it names). */
export function verifyExportedViewCut(cut: ExportedViewCut, exporterHex?: string): boolean {
  try {
    return cut.v === 1 && (exporterHex === undefined || cut.signer === exporterHex) && verifyMLDSA65Sync(hexToBytes(cut.signer), viewBytes(cut), cut.signature)
  } catch { return false }
}
