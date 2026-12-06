import { AUTHORITY_COMMAND_SCHEMA } from '../../../../protocol/src/authority-command-schema.ts';
import { MAX_DELEGATION_DEPTH } from '../../../../protocol/src/standard-constants.ts';
import { canonicalJson } from 'chronolog:crypto';
import { componentProgram } from 'chronolog/reducer';
import { attestedAdmission } from 'chronolog/admission';
import {
  AUTHORITY_CONTEXT, AUTHORITY_TOPIC, authorityEndorsement, normalizeAuthorityPolicy,
  queryAuthority,
} from '../../../../protocol/src/authority-model.ts';
export * from '../../../../protocol/src/authority-model.ts';

function context(ctx, policy) {
  const value = ctx.views && ctx.views[AUTHORITY_CONTEXT];
  if (!value || value.format !== 'chronolog-authority-interpretation/v1' || value.source !== ctx.logId ||
      canonicalJson(value.policy) !== canonicalJson(normalizeAuthorityPolicy(policy)))
    ctx.reject('authority:interpretation_required');
  if (!value.view.available) ctx.reject('authority:unavailable');
  return value;
}
const string = { type: 'string' };
const hash = { type: 'string', pattern: '^[0-9a-f]{64}$' };
const signer = { type: 'string', pattern: '^[0-9a-f]{3904}$' };
const wrap = { type: 'string', pattern: '^[0-9a-f]{2368}$' };
const schema = (properties, required = Object.keys(properties)) => ({ type: 'object', properties, required });
const namedQueries = [
  { name: 'view', input: schema({}) },
  { name: 'contributors', input: schema({}) },
  { name: 'grant', input: schema({ generation: hash }) },
  { name: 'delegation', input: schema({ generation: hash }) },
  { name: 'devices', input: schema({ publicKey: signer, target: hash }) },
  { name: 'authorized', input: schema({ generation: hash, publicKey: signer, wrapKey: wrap, target: hash, capability: string }) },
  { name: 'delegated', input: schema({ generation: hash, delegateLogId: hash, target: hash, capability: string,
    delegateCapability: string, minMaxDepth: { type: 'integer', minimum: 1, maximum: MAX_DELEGATION_DEPTH } },
    ['generation', 'delegateLogId', 'target', 'capability']) },
  { name: 'controllers', input: schema({}) },
];

/** Raw component for explicit composition; public programs use the canonical named ABI. */
export const authorityComponent = {
  reduce(state, tx, ctx) {
    if (!tx.payload || tx.payload.action !== 'endorse') ctx.reject('authority:invalid');
    try { authorityEndorsement({ command: 'endorse', arguments: { command: tx.payload.command } }); }
    catch { ctx.reject('authority:invalid'); }
    const derived = context(ctx, ctx.config && ctx.config.policy);
    const outcome = derived.outcomes[tx.opId];
    if (!outcome || !outcome.accepted) ctx.reject(outcome && outcome.code || 'authority:invalid');
    return { state };
  },
  query(_state, input, ctx) {
    const derived = context(ctx, ctx.config && ctx.config.policy);
    if (input === null || input.query === 'view') return derived.view;
    if (input.query === 'contributors') return derived.contributors;
    const { query, ...args } = input;
    try { return queryAuthority(derived.view, ctx.logId, { ...args, kind: query }); }
    catch { ctx.reject('authority:invalid_query'); }
  },
  describe() {
    return { commands: [{ name: 'endorse', input: schema({ command: AUTHORITY_COMMAND_SCHEMA }) }], queries: namedQueries };
  },
};
export const authority = /* @__PURE__ */ componentProgram(authorityComponent);

/** Admit isolated domain endorsements through the same pinned composition as application work. */
export function withAuthorityAdmission(base) {
  return {
    ...base,
    authorize(state, tx, ctx) {
      const policy = ctx.config && ctx.config.authority;
      if (policy !== undefined && tx.visibility === 'public' && tx.updates.length === 1 && tx.updates[0].topic === AUTHORITY_TOPIC) {
        try { authorityEndorsement(tx.updates[0].input); } catch { return { ok: false, code: 'authority:invalid' }; }
        const derived = context(ctx, policy);
        const outcome = derived.outcomes[tx.opId];
        return outcome && outcome.accepted ? { ok: true } : { ok: false, code: outcome && outcome.code || 'authority:invalid' };
      }
      return base.authorize(state, tx, ctx);
    },
  };
}
export const admission = /* @__PURE__ */ withAuthorityAdmission(attestedAdmission);
export default authority;
