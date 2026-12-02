import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import { deriveEpochMailboxKeyPair, epochKeyCommitment, signEd25519Sync, verifyEd25519Sync } from '@chronolog/crypto'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { AdmissionEvidence } from '@chronolog/authority'

export interface KeyExposureRecipient {
  readonly publicKey:string
  readonly wrapKey?:string
  readonly pqWrapKey?:string
}
export interface KeyExposure {
  readonly kind:'key-exposure'
  readonly payload:{readonly logId:string;readonly group:string;readonly keyCommitment:string;readonly mailboxVerifyKey:string;readonly recipient:KeyExposureRecipient}
  readonly data:{readonly signature:string}
}
const HEX=/^[0-9a-f]{64}$/u
function message(payload:KeyExposure['payload']):Uint8Array {
  return utf8(canonicalJson(['chronolog-key-exposure/v1',payload] as unknown as JsonValue))
}

/** Proof of potential disclosure, not a claim that the recipient has decrypted a box. */
export function signKeyExposure(logId:string,group:string,epochKey:Uint8Array,recipient:KeyExposureRecipient):KeyExposure {
  const signer=deriveEpochMailboxKeyPair(epochKey)
  const payload={logId,group,keyCommitment:epochKeyCommitment(epochKey),mailboxVerifyKey:bytesToHex(signer.publicKey),recipient}
  const exposure:KeyExposure={kind:'key-exposure',payload,data:{signature:bytesToHex(signEd25519Sync(signer.seed,message(payload)))}}
  signer.seed.fill(0)
  if (verifiedKeyExposures([exposure as unknown as AdmissionEvidence],logId).length!==1) throw new Error('KEY_EXPOSURE_INVALID')
  return exposure
}

/** Forged notices cannot affect a key whose committed mailbox public key they do not control. */
export function verifiedKeyExposures(evidence:readonly AdmissionEvidence[],logId:string):readonly KeyExposure[] {
  const out=new Map<string,KeyExposure>()
  for(const raw of evidence){
    if(raw.kind!=='key-exposure')continue
    const e=raw as unknown as KeyExposure
    const p=e.payload,r=p?.recipient,s=e.data?.signature
    if(!p||Object.keys(p).length!==5||p.logId!==logId||!HEX.test(p.logId)||
       !(p.group==='default'||HEX.test(p.group))||!HEX.test(p.keyCommitment)||!HEX.test(p.mailboxVerifyKey)||
       !r||typeof r!=='object'||Array.isArray(r)||!HEX.test(r.publicKey)||
       Object.keys(r).some(k=>!['publicKey','wrapKey','pqWrapKey'].includes(k))||
       (r.wrapKey!==undefined&&!HEX.test(r.wrapKey))||(r.pqWrapKey!==undefined&&!/^[0-9a-f]{2432}$/u.test(r.pqWrapKey))||
       !e.data||Object.keys(e.data).length!==1||typeof s!=='string'||!/^[0-9a-f]{128}$/u.test(s))continue
    if(!verifyEd25519Sync(hexToBytes(p.mailboxVerifyKey),message(p),hexToBytes(s)))continue
    const value:KeyExposure={kind:'key-exposure',payload:{...p,recipient:{...r}},data:{signature:s}}
    out.set(canonicalJson(p as unknown as JsonValue),value)
  }
  return [...out.entries()].sort(([a],[b])=>a<b?-1:a>b?1:0).map(([,e])=>e)
}

export function keyExposureKey(group:string,commitment:string,verifyKey:string):string {
  return canonicalJson([group,commitment,verifyKey])
}
export function keyExposureValues(evidence:readonly KeyExposure[]):Readonly<Record<string,JsonValue>> {
  const values:Record<string,JsonValue>={}
  for(const {payload:p} of evidence){
    const key=keyExposureKey(p.group,p.keyCommitment,p.mailboxVerifyKey)
    const rows=(values[key]??[]) as JsonValue[]
    rows.push(p.recipient as unknown as JsonValue)
    values[key]=rows
  }
  return values
}
