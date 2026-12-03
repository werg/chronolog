/** Target-scoped grants with permanent tombstones. Governance is the source log's admission. */
export const STD_DEVICE_GRANTS_SOURCE = `
const HEX = /^[0-9a-f]{64}$/;
const ID = /^[0-9a-f]{32}$/;
const own = (o,k) => Object.prototype.hasOwnProperty.call(o,k);
export default {
  reduce(state,tx,ctx) {
    const cur=state || {grants:{},retired:{},controllers:{}};
    const i=tx.payload;
    if (!ctx.can('administrator')) return {ok:false,code:'admin_required'};
    if (!i || !ID.test(i.generation || '')) return {ok:false,code:'grant_generation_invalid'};
    if (i.action==='issue') {
      if (own(cur.grants,i.generation) || own(cur.retired,i.generation)) return {ok:false,code:'grant_generation_used'};
      if (![i.target,i.publicKey,i.wrapKey].every(x=>typeof x==='string' && HEX.test(x)) ||
          (i.pqWrapKey!==undefined && (typeof i.pqWrapKey!=='string' || !/^[0-9a-f]{2432}$/.test(i.pqWrapKey)))) return {ok:false,code:'grant_keys_invalid'};
      if (Object.keys(cur.grants).length>=1024) return {ok:false,code:'grant_limit'};
      const grant={target:i.target,publicKey:i.publicKey,wrapKey:i.wrapKey,generation:i.generation,...(i.pqWrapKey===undefined?{}:{pqWrapKey:i.pqWrapKey})};
      const controller=ctx.query('$admission',{kind:'members',publicKeys:[tx.author]})[tx.author];
      if (!controller?.reader || !controller.member) return {ok:false,code:'controller_required'};
      return {ok:true,state:{...cur,grants:{...cur.grants,[i.generation]:grant},controllers:{...cur.controllers,[i.generation]:{publicKey:tx.author,membershipId:controller.member.membershipId || 'genesis'}}}};
    }
    if (i.action==='revoke') {
      if (!own(cur.grants,i.generation)) return {ok:false,code:'grant_missing'};
      const grants={...cur.grants};delete grants[i.generation];
      return {ok:true,state:{...cur,grants,retired:{...cur.retired,[i.generation]:true}}};
    }
    return {ok:false,code:'grant_action_invalid'};
  },
  query(state,input,ctx) {
    if (!input?.generation) return state || {grants:{},retired:{},controllers:{}};
    const grant=state?.grants?.[input.generation],controller=state?.controllers?.[input.generation];
    if (!grant || !controller) return null;
    const member=ctx.query('$admission',{kind:'members',publicKeys:[controller.publicKey]})[controller.publicKey];
    return member?.reader && member.member && (member.member.membershipId || 'genesis')===controller.membershipId ? grant : null;
  }
};
`.trimStart()
