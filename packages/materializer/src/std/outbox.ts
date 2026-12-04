import { OUTBOX_MAX_CIPHERTEXT_BYTES } from '@chronolog/protocol'
import { domainSeparatedBytes } from '@chronolog/canonical'

/** Deterministic target-side opening and deduplication over native verified observations. */
export const STD_OUTBOX_SOURCE = `
import { sha256, canonicalJson } from 'chronolog:crypto';
const PREFIX = ${JSON.stringify([...domainSeparatedBytes('outboxMessage', new Uint8Array())])};
const HASH = /^[0-9a-f]{64}$/;
function utf8(text) {
  const out=[];
  for(const char of text) {
    const n=char.codePointAt(0);
    if(n<128)out.push(n);
    else if(n<2048)out.push(192|(n>>6),128|(n&63));
    else if(n<65536)out.push(224|(n>>12),128|((n>>6)&63),128|(n&63));
    else out.push(240|(n>>18),128|((n>>12)&63),128|((n>>6)&63),128|(n&63));
  }
  return out;
}
/** Proves source authorization and plaintext binding. The calling reducer still selects allowed origins/channels. */
export function verifyMessage(ctx,input) {
  if(!input || !HASH.test(input.source||'') || !HASH.test(input.operation||'') ||
      !HASH.test(input.salt||'') || !Number.isInteger(input.index) || input.index<0 || input.index>=256 || input.value===undefined)
    return {ok:false,code:'message_input_invalid'};
  const observation=ctx.observe(input.source,{kind:'outbox-message',operation:input.operation,index:input.index});
  const result=observation?.result;
  if(observation?.status!=='verified' || result?.present!==true || !result.value) return {ok:false,code:'message_authority_unavailable'};
  const claim=result.value, batch=claim.batch;
  if(batch?.target!==ctx.logId || claim.index!==input.index) return {ok:false,code:'message_target_mismatch'};
  const bytes=utf8(canonicalJson(input.value));
  if(bytes.length>${OUTBOX_MAX_CIPHERTEXT_BYTES - 48})return {ok:false,code:'message_size_limit'};
  const salt=input.salt.match(/../g).map(h=>parseInt(h,16));
  if(sha256(new Uint8Array([...PREFIX,...salt,...bytes]))!==claim.commitment)return {ok:false,code:'message_commitment_mismatch'};
  return {ok:true,id:input.source+':'+input.operation+':'+input.index,source:input.source,channel:batch.channel,author:claim.author,value:input.value};
}
/** Bind with config.sources = { sourceLogId: [channel,...] } (or self).
 * Set admission topicAccess.requiredCapability='reader' to allow reader relays. Relayers confer no source authority. */
export default {
  reduce(state,tx,ctx) {
    if(!ctx.can('reader'))return {ok:false,code:'reader_required'};
    const message=verifyMessage(ctx,tx.payload);
    if(!message.ok)return message;
    const allowed=ctx.config?.sources?.[message.source] ?? (message.source===ctx.logId ? ctx.config?.sources?.self : undefined);
    if(!Array.isArray(allowed)||!allowed.includes(message.channel))return {ok:false,code:'message_source_denied'};
    const rows=state||{};
    if(Object.prototype.hasOwnProperty.call(rows,message.id))return {ok:true,state:rows};
    if(Object.keys(rows).length>=1024)return {ok:false,code:'inbox_full'};
    return {ok:true,state:{...rows,[message.id]:{source:message.source,channel:message.channel,author:message.author,value:message.value}}};
  },
  query(state,input) { return input?.id ? state?.[input.id]??null : state||{}; }
};
`.trimStart()
