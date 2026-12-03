import { XWING_PUBLIC_KEY_BYTES } from '@chronolog/crypto'
import { MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'

/** Relationships consume kernel-verified computations; producers have no trust role. */
export const STD_OBSERVATIONS_SOURCE = `
const HEX = /^[0-9a-f]{64}$/;
const SIGNER = /^[0-9a-f]{${MLDSA65_PUBLIC_KEY_BYTES * 2}}$/;
const WRAP = /^[0-9a-f]{${XWING_PUBLIC_KEY_BYTES * 2}}$/;
const NAME = /^[a-z][a-z0-9_-]{0,63}$/;
const own = (o,k) => Object.prototype.hasOwnProperty.call(o,k);
export default {
  reduce(state, tx, ctx) {
    const input = tx.payload;
    if (!input || !NAME.test(input.name || '')) return {ok:false,code:'observation_name_invalid'};
    const rows = state && typeof state === 'object' ? state : {};
    const row = own(rows,input.name) ? rows[input.name] : null;
    if (input.action === 'configure') {
      if (!ctx.can('administrator')) return {ok:false,code:'admin_required'};
      const p = input.projection;
      const valid = p && (p.kind === 'json-path'
        ? typeof p.topic === 'string' && Array.isArray(p.path) && p.path.length <= 32 && p.path.every(k => (typeof k === 'string' && k.length <= 256) || (Number.isSafeInteger(k) && k >= 0))
        : p.kind === 'query' ? typeof p.topic==='string' && p.input!==undefined && JSON.stringify(p.input).length<=16384
        : p.kind === 'device-authorized' && typeof p.target === 'string' && HEX.test(p.target) &&
          typeof p.publicKey === 'string' && SIGNER.test(p.publicKey) && typeof p.wrapKey === 'string' && WRAP.test(p.wrapKey));
      if (!HEX.test(input.source || '') || !valid || (input.exportName !== undefined && !NAME.test(input.exportName))) return {ok:false,code:'observation_policy_invalid'};
      if (!row && Object.keys(rows).length >= 64) return {ok:false,code:'observation_relationship_limit'};
      return {ok:true,state:{...rows,[input.name]:{source:input.source,projection:p,enabled:true,...(input.exportName === undefined ? {} : {exportName:input.exportName})}}};
    }
    if (input.action === 'disable') {
      if (!ctx.can('administrator')) return {ok:false,code:'admin_required'};
      if (!row) return {ok:false,code:'observation_relationship_missing'};
      return {ok:true,state:{...rows,[input.name]:{...row,enabled:false}}};
    }
    return {ok:false,code:'observation_action_invalid'};
  },
  query(state, input, ctx) {
    if (!input || !NAME.test(input.name || '') || !state || !own(state,input.name)) return null;
    const row = state[input.name];
    if (!row.enabled) return {source:row.source,projection:row.projection,enabled:false,status:'disabled',permitted:false,result:null};
    const observation = ctx.observe(row.source, row.projection);
    const permitted = row.exportName === undefined || observation.disclosures?.some(d => d.permitted && d.target === ctx.logId && d.exportName === row.exportName);
    return {source:row.source,projection:row.projection,enabled:row.enabled,...observation,permitted,
      ...(!permitted ? {status:'not-permitted',result:null} : {})};
  }
};
`.trimStart()
