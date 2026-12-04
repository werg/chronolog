import { canonicalJson, type JsonValue } from './v2.js'

export interface ReceiveEpoch {
  readonly group: string
  readonly epoch: number
  readonly scopeLogId: string
  readonly keyCommitment: string
  readonly mailboxVerifyKey: string
}
/** A permission to receive specific keys; it confers no membership or writing rights. */
export interface ReceivePermit {
  readonly id: string
  readonly source: string
  readonly generation: string
  readonly publicKey: string
  readonly wrapKey: string
  readonly epochs: readonly ReceiveEpoch[]
}
export function normalizeReceivePermit(raw: unknown): ReceivePermit {
  const hash = /^[0-9a-f]{64}$/u, signer = /^[0-9a-f]{3904}$/u
  const fail = (): never => { throw new Error('INVITATION_INVALID') }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return fail()
  const p = raw as ReceivePermit
  if (Object.keys(p).sort().join(',') !== 'epochs,generation,id,publicKey,source,wrapKey' ||
      ![p.id,p.source,p.generation].every(v => typeof v === 'string' && hash.test(v)) ||
      typeof p.publicKey !== 'string' || !signer.test(p.publicKey) || typeof p.wrapKey !== 'string' || !/^[0-9a-f]{2368}$/u.test(p.wrapKey) ||
      !Array.isArray(p.epochs) || p.epochs.length < 1 || p.epochs.length > 8) return fail()
  const epochs: readonly ReceiveEpoch[] = p.epochs
  for (const [i,e] of epochs.entries()) {
    if (!e || typeof e !== 'object' || Object.keys(e).sort().join(',') !== 'epoch,group,keyCommitment,mailboxVerifyKey,scopeLogId' ||
        typeof e.group !== 'string' || !(e.group === 'default' || hash.test(e.group)) ||
        !Number.isSafeInteger(e.epoch) || e.epoch < 0 || !hash.test(e.scopeLogId) || !hash.test(e.keyCommitment) ||
        !signer.test(e.mailboxVerifyKey) || (i > 0 && epochs[i-1]!.group >= e.group)) return fail()
  }
  return JSON.parse(canonicalJson(p as unknown as JsonValue)) as ReceivePermit
}
