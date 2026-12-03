/** Target-scoped grants with permanent tombstones. Governance is the source log's admission. */
export const STD_DEVICE_GRANTS_SOURCE = `
const HEX = /^[0-9a-f]{64}$/;
const SIGNING_KEY = /^[0-9a-f]{3904}$/;
const WRAP_KEY = /^[0-9a-f]{2432}$/;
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
      if (typeof i.target!=='string' || !HEX.test(i.target) || typeof i.publicKey!=='string' || !SIGNING_KEY.test(i.publicKey) ||
          typeof i.wrapKey!=='string' || !WRAP_KEY.test(i.wrapKey) || Object.keys(i).length!==5) return {ok:false,code:'grant_keys_invalid'};
      if (Object.keys(cur.grants).length>=1024) return {ok:false,code:'grant_limit'};
      const grant={target:i.target,publicKey:i.publicKey,wrapKey:i.wrapKey,generation:i.generation};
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
