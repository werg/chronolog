/** Explicit source consent to disclose a complete replay closure to a named target. */
export const STD_EXPORTS_SOURCE = `
const HEX = /^[0-9a-f]{64}$/;
const stable=v=>v && typeof v==='object' ? Array.isArray(v)?v.map(stable):Object.fromEntries(Object.keys(v).sort().map(k=>[k,stable(v[k])])) : v;
const NAME = /^[a-z][a-z0-9_-]{0,63}$/;
export default {
  reduce(state, tx, ctx) {
    if (!ctx.can('administrator')) return {ok:false,code:'administrator_required'};
    const p = tx.payload;
    if (!p || !NAME.test(p.name || '')) return {ok:false,code:'export_name_invalid'};
    const rows = state && typeof state === 'object' ? state : {};
    if (p.action === 'withdraw') {
      if (!Object.prototype.hasOwnProperty.call(rows,p.name)) return {ok:false,code:'export_missing'};
      return {ok:true,state:{...rows,[p.name]:{...rows[p.name],enabled:false}}};
    }
    const projection=p.projection;
    const validProjection=projection && typeof projection.topic==='string' && (projection.kind==='query' ? projection.input!==undefined && JSON.stringify(projection.input).length<=16384 : projection.kind==='json-path' && Array.isArray(projection.path) && projection.path.length<=32 && projection.path.every(k=>(typeof k==='string' && k.length<=256)||(Number.isSafeInteger(k)&&k>=0)));
    if (p.action !== 'define' || p.disclosure !== 'full-replay' || !validProjection ||
        !Array.isArray(p.recipients) || !p.recipients.length || p.recipients.length > 64 || p.recipients.some(v => typeof v !== 'string' || !HEX.test(v))) return {ok:false,code:'export_policy_invalid'};
    const previous=rows[p.name],recipients=[...new Set(p.recipients)].sort();
    if (previous && (!previous.enabled || JSON.stringify(stable(previous.projection))!==JSON.stringify(stable(p.projection)) || JSON.stringify(previous.recipients)!==JSON.stringify(recipients))) return {ok:false,code:'export_definition_immutable'};
    if (!Object.prototype.hasOwnProperty.call(rows,p.name) && Object.keys(rows).length >= 1024) return {ok:false,code:'export_limit'};
    return {ok:true,state:{...rows,[p.name]:{projection:p.projection,recipients:[...new Set(p.recipients)].sort(),disclosure:'full-replay',enabled:true}}};
  },
  query(state, input) { return input && state && Object.prototype.hasOwnProperty.call(state,input.name) ? state[input.name] : null; }
};
`.trimStart()
