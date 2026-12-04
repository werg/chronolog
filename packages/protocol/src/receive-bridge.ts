import {canonicalJson,type JsonValue} from './v2.js'
import type {ReceiveEpoch} from './invitation.js'

export interface ReceiveBridgeEpoch extends ReceiveEpoch {
  readonly recipientKey:string
  readonly rotateOnRemove:true
}
/** A group decryption permission. Its recipient label is never an operation author. */
export interface ReceiveBridge {
  readonly id:string
  readonly source:string
  readonly sourceRecipient:ReceiveBridgeEpoch | {readonly enrollment:string; readonly mailboxVerifyKey:string; readonly recipientKey:string}
  readonly groups:readonly string[]
}
export function normalizeReceiveBridge(raw:unknown):ReceiveBridge {
  const hash=/^[0-9a-f]{64}$/u,signer=/^[0-9a-f]{3904}$/u,wrap=/^[0-9a-f]{2368}$/u
  const fail=():never=>{throw new Error('RECEIVE_BRIDGE_INVALID')}
  if(!raw || typeof raw!=='object' || Array.isArray(raw))return fail()
  const b=raw as ReceiveBridge,e=b.sourceRecipient
  if(Object.keys(b).sort().join(',')!=='groups,id,source,sourceRecipient' || typeof b.id!=='string' || !hash.test(b.id) ||
    typeof b.source!=='string' || !hash.test(b.source) || !Array.isArray(b.groups) || b.groups.length<1 || b.groups.length>8 ||
    !e || typeof e !== 'object' || !signer.test(e.mailboxVerifyKey) || !wrap.test(e.recipientKey))return fail()
  if ('enrollment' in e) {
    if (Object.keys(e).sort().join(',') !== 'enrollment,mailboxVerifyKey,recipientKey' || !hash.test(e.enrollment)) return fail()
  } else if (Object.keys(e).sort().join(',') !== 'epoch,group,keyCommitment,mailboxVerifyKey,recipientKey,rotateOnRemove,scopeLogId' ||
      !(e.group==='default'||hash.test(e.group)) || !Number.isSafeInteger(e.epoch) || e.epoch<0 ||
      !hash.test(e.scopeLogId) || !hash.test(e.keyCommitment) || e.rotateOnRemove!==true) return fail()
  const groups:readonly string[]=b.groups
  if(groups.some((g,i)=>typeof g!=='string' || !(g==='default'||hash.test(g)) || i>0 && groups[i-1]!>=g))return fail()
  return JSON.parse(canonicalJson(b as unknown as JsonValue)) as ReceiveBridge
}
