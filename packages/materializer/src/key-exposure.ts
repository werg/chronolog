import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import { deriveEpochMailboxKeyPair, epochKeyCommitment, signMLDSA65Sync, verifyMLDSA65Sync, MLKEM_PUBLIC_KEY_BYTES } from '@chronolog/crypto'
import { canonicalJson, isSignatureHex, isSigningPublicKeyHex, type JsonValue } from '@chronolog/protocol'

/** A signed evidence record as it travels (`kind` names its shape; only `key-exposure` is read here). */
export interface EvidenceRecord {
  readonly kind: string
  readonly payload: unknown
  readonly data: unknown
}

export interface KeyExposureRecipient {
  readonly publicKey:string
  readonly wrapKey?:string
}
export interface KeyExposure {
  readonly kind:'key-exposure'
  readonly payload:{readonly logId:string;readonly group:string;readonly keyCommitment:string;readonly mailboxVerifyKey:string;readonly recipient:KeyExposureRecipient}
  readonly data:{readonly signature:string}
}
const HEX=/^[0-9a-f]{64}$/u
const WRAP_KEY=new RegExp(`^[0-9a-f]{${MLKEM_PUBLIC_KEY_BYTES * 2}}$`, 'u')
function message(payload:KeyExposure['payload']):Uint8Array {
  return utf8(canonicalJson(['chronolog-key-exposure/v1',payload] as unknown as JsonValue))
}

/** Proof of potential disclosure, not a claim that the recipient has decrypted a box. */
export function signKeyExposure(logId:string,group:string,epochKey:Uint8Array,recipient:KeyExposureRecipient):KeyExposure {
  const signer=deriveEpochMailboxKeyPair(epochKey)
  const payload={logId,group,keyCommitment:epochKeyCommitment(epochKey),mailboxVerifyKey:bytesToHex(signer.publicKey),recipient}
  let exposure:KeyExposure
  try {
    exposure={kind:'key-exposure',payload,data:{signature:bytesToHex(signMLDSA65Sync(signer.seed,message(payload)))}}
  } finally { signer.seed.fill(0) }
  if (verifiedKeyExposures([exposure as unknown as EvidenceRecord],logId).length!==1) throw new Error('KEY_EXPOSURE_INVALID')
  return exposure
}

/** Forged notices cannot affect a key whose committed mailbox public key they do not control. */
export function verifiedKeyExposures(evidence:readonly EvidenceRecord[],logId:string):readonly KeyExposure[] {
  const out=new Map<string,KeyExposure>()
  for(const raw of evidence){
    if(raw.kind!=='key-exposure')continue
    const e=raw as unknown as KeyExposure
    const p=e.payload,r=p?.recipient,s=e.data?.signature
    if(!p||Object.keys(p).length!==5||p.logId!==logId||!HEX.test(p.logId)||
       !(p.group==='default'||HEX.test(p.group))||!HEX.test(p.keyCommitment)||!isSigningPublicKeyHex(p.mailboxVerifyKey)||
       !r||typeof r!=='object'||Array.isArray(r)||!isSigningPublicKeyHex(r.publicKey)||
       Object.keys(r).some(k=>!['publicKey','wrapKey'].includes(k))||
       (r.wrapKey!==undefined&&(typeof r.wrapKey!=='string'||!WRAP_KEY.test(r.wrapKey)))||
       !e.data||Object.keys(e.data).length!==1||!isSignatureHex(s))continue
    if(!verifyMLDSA65Sync(hexToBytes(p.mailboxVerifyKey),message(p),hexToBytes(s)))continue
    // Evidence may arrive directly or through canonical record decoding. Rebuild
    // every field in a fixed order so replay cache bytes do not depend on transport
    // object insertion order (the signature itself already binds canonical JSON).
    const value:KeyExposure={kind:'key-exposure',payload:{logId:p.logId,group:p.group,keyCommitment:p.keyCommitment,mailboxVerifyKey:p.mailboxVerifyKey,
      recipient:{publicKey:r.publicKey,...(r.wrapKey===undefined?{}:{wrapKey:r.wrapKey})}},data:{signature:s}}
    const id=canonicalJson(p as unknown as JsonValue),previous=out.get(id)
    // Hedged signatures can authenticate the same fact with different bytes. Select one
    // deterministically so delivery order cannot change revision/cache commitments.
    if(previous===undefined||s<previous.data.signature)out.set(id,value)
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
