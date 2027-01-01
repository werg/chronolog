import { componentProgram } from 'chronolog/reducer';
import { getOwn } from '../../../../canonical/src/own-key.ts';
import { adminWord, holds, withAdminWord } from './shared/holds.mjs';

function normalizeWorkflow(state, config) {
  const cfg = config && typeof config === 'object' ? config : {};
  const s = state && typeof state === 'object' ? state : {};
  const word = adminWord(cfg) ?? 'bind';
  const def = s.definition && typeof s.definition === 'object'
    ? s.definition
    : (cfg.definition && typeof cfg.definition === 'object' ? cfg.definition : {
        initialState: 'proposed',
        states: ['proposed', 'approved', 'rejected', 'expired'],
        transitions: [
          { name: 'approve', from: 'proposed', to: 'approved', roles: [word], distinctFromCreator: false, requiredApprovals: 1 },
          { name: 'reject', from: 'proposed', to: 'rejected', roles: [word], distinctFromCreator: false, requiredApprovals: 1 },
        ],
      });
  return {
    definition: def,
    items: s.items && typeof s.items === 'object' ? { ...s.items } : {},
  };
}

/** Until when each transition out of `state` that has a time limit can be made by an item that enters it now. A definition that changes later leaves them. */
function limitsIn(definition, state, nowMs, ctx) {
  const limits = {};
  for (const r of definition.transitions) {
    if (r.slaMs === undefined || r.slaMs === null || !(Array.isArray(r.from) ? r.from.includes(state) : r.from === state)) continue;
    limits[r.name] = ctx.deadline(nowMs + Number(r.slaMs));
  }
  return limits;
}

/**
 * Deterministic Workflow / State-Machine & Approval Queue Reducer.
 * Supports role guards, separation of duties (reviewer !== creator), M-of-N item sign-offs,
 * SLA expiry, and AI-agent proposal review queues.
 *
 * A transition's `roles` are words (`bind`, `write`, one that the log declares), circles by their ids, `agent` or `confirmed`: whoever is one of them may
 * make it. Without `roles` everybody may who writes here, guests too. With them no guest may, unless the config says `guests: true`: then a guest counts
 * by the words the log gives it, `write` among them.
 *
 * `configure`, choosing the state that an item is created in, and the transitions of the built-in definition are for whoever may `bind`. A config can name
 * another word in its place: `policy: { word }`.
 */
export const stateMachineComponent = {
  reduce(state, tx, ctx) {
    const cur = normalizeWorkflow(state, ctx.config);
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const word = adminWord(ctx.config);
    if (word === null) return { ok: false, code: 'workflow:invalid_policy' };
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = typeof input.action === 'string' ? input.action : 'create';

    if (action === 'configure') {
      const def = input.definition;
      if (!def || typeof def !== 'object' || !Array.isArray(def.states) || !Array.isArray(def.transitions) || typeof def.initialState !== 'string') {
        return { ok: false, code: 'workflow:invalid_definition' };
      }
      return { ok: true, state: { ...cur, definition: def }, events: [{ topic: 'workflow.configured', payload: { states: def.states } }] };
    }

    if (action === 'create') {
      const id = typeof input.id === 'string' && input.id.length > 0 ? input.id : tx.opId;
      if (Object.hasOwn(cur.items, id)) return { ok: false, code: 'workflow:item_exists' };
      const initialState = (typeof input.initialState === 'string' && ctx.can(word)) ? input.initialState : cur.definition.initialState;
      if (!cur.definition.states.includes(initialState)) return { ok: false, code: 'workflow:invalid_state' };
      cur.items[id] = {
        id,
        title: typeof input.title === 'string' ? input.title : '',
        state: initialState,
        createdBy: tx.author,
        createdAtMs: nowMs,
        enteredAtMs: nowMs,
        limits: limitsIn(cur.definition, initialState, nowMs, ctx),
        payload: input.payload === undefined ? null : input.payload,
        approvals: {},
        history: [{ state: initialState, actor: tx.author, ts: nowMs, opId: tx.opId }],
      };
      return { ok: true, state: cur, events: [{ topic: 'workflow.created', payload: { id, state: initialState } }] };
    }

    if (action === 'transition') {
      const id = typeof input.id === 'string' ? input.id : '';
      const item = getOwn(cur.items, id);
      if (!item) return { ok: false, code: 'workflow:item_not_found' };
      const tName = typeof input.transition === 'string' ? input.transition : '';
      const rule = cur.definition.transitions.find(r =>
        r.name === tName && (Array.isArray(r.from) ? r.from.includes(item.state) : r.from === item.state),
      );
      if (!rule) return { ok: false, code: 'workflow:transition_not_allowed' };
      const limit = getOwn(item.limits, tName);
      if (limit !== undefined && !ctx.before(limit)) {
        return { ok: false, code: 'workflow:sla_expired' };
      }
      if (rule.distinctFromCreator === true && tx.author === item.createdBy) {
        return { ok: false, code: 'workflow:separation_of_duties' };
      }
      const roles = Array.isArray(rule.roles) && rule.roles.length > 0 ? rule.roles : ['write'];
      const authorized = roles.some(role => typeof role === 'string' && holds(ctx, tx, role, {}, rule.roles === undefined || ctx.config?.guests === true));
      if (!authorized) return { ok: false, code: 'workflow:role_required' };

      const required = Number.isSafeInteger(rule.requiredApprovals) && rule.requiredApprovals > 0 ? rule.requiredApprovals : 1;
      const nextApprovals = { ...(item.approvals || {}) };
      const currentSigners = Array.isArray(getOwn(nextApprovals, tName)) ? nextApprovals[tName].slice() : [];
      if (!currentSigners.includes(tx.author)) currentSigners.push(tx.author);
      currentSigners.sort();
      nextApprovals[tName] = currentSigners;

      if (currentSigners.length < required) {
        cur.items[id] = { ...item, approvals: nextApprovals };
        return {
          ok: true,
          state: cur,
          events: [{ topic: 'workflow.approval_recorded', payload: { id, transition: tName, count: currentSigners.length, required } }],
        };
      }

      const nextHistory = item.history.concat([{
        transition: tName,
        from: item.state,
        state: rule.to,
        actor: tx.author,
        ts: nowMs,
        opId: tx.opId,
        ...(typeof input.note === 'string' && input.note.length > 0 ? { note: input.note } : {}),
      }]);
      cur.items[id] = {
        ...item,
        state: rule.to,
        enteredAtMs: nowMs,
        limits: limitsIn(cur.definition, rule.to, nowMs, ctx),
        approvals: {},
        ...(input.payload !== undefined ? { payload: input.payload } : {}),
        history: nextHistory,
      };
      return {
        ok: true,
        state: cur,
        events: [{ topic: 'workflow.transitioned', payload: { id, transition: tName, from: item.state, to: rule.to } }],
      };
    }

    if (action === 'expire') {
      const id = typeof input.id === 'string' ? input.id : '';
      const item = getOwn(cur.items, id);
      if (!item) return { ok: false, code: 'workflow:item_not_found' };
      const rule = cur.definition.transitions.find(r =>
        getOwn(item.limits, r.name) !== undefined && r.expiredTo &&
        (Array.isArray(r.from) ? r.from.includes(item.state) : r.from === item.state),
      );
      if (!rule) return { ok: false, code: 'workflow:no_sla_rule' };
      if (ctx.before(item.limits[rule.name])) return { ok: false, code: 'workflow:not_yet_expired' };
      cur.items[id] = {
        ...item,
        state: rule.expiredTo,
        enteredAtMs: nowMs,
        limits: limitsIn(cur.definition, rule.expiredTo, nowMs, ctx),
        approvals: {},
        history: item.history.concat([{ transition: 'expire', from: item.state, state: rule.expiredTo, actor: tx.author, ts: nowMs, opId: tx.opId }]),
      };
      return { ok: true, state: cur, events: [{ topic: 'workflow.expired', payload: { id, to: rule.expiredTo } }] };
    }

    return { ok: false, code: 'unknown_action' };
  },

  query(state, input) {
    const cur = normalizeWorkflow(state, null);
    const q = input && typeof input === 'object' ? input : {};
    const kind = q.query || 'list';
    if (kind === 'config') return cur.definition;
    if (kind === 'item' && typeof q.id === 'string') return getOwn(cur.items, q.id) || null;
    const all = Object.values(cur.items);
    const filtered = typeof q.state === 'string' ? all.filter(i => i.state === q.state) : all;
    filtered.sort((a, b) => (a.createdAtMs !== b.createdAtMs ? a.createdAtMs - b.createdAtMs : (a.id < b.id ? -1 : 1)));
    return { items: filtered };
  },

  describe(_state, ctx) {
    const anyPayload = true;
    return withAdminWord({
      commands: [
        { name: 'configure', needs: 'bind', description: 'Configure states, transitions, role guards, and SLA rules.', input: { type: 'object', properties: { definition: { type: 'object', properties: {}, additionalProperties: true } }, required: ['definition'] } },
        { name: 'create', description: 'Create a workflow item or AI proposal.', input: { type: 'object', properties: { id: { type: 'string' }, title: { type: 'string' }, initialState: { type: 'string' }, payload: anyPayload } } },
        { name: 'transition', description: 'Approve or execute a state transition.', input: { type: 'object', properties: { id: { type: 'string' }, transition: { type: 'string' }, note: { type: 'string' }, payload: anyPayload }, required: ['id', 'transition'] } },
        { name: 'expire', description: 'Transition an item past its SLA deadline.', input: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } },
      ],
      queries: [
        { name: 'list', description: 'List workflow items (optionally filtered by state).', input: { type: 'object', properties: { state: { type: 'string' } } } },
        { name: 'item', description: 'Inspect one workflow item and its history.', input: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } },
        { name: 'config', description: 'Inspect active state machine definition.', input: { type: 'object', properties: {} } },
      ],
    }, ctx);
  },
};

export const stateMachine = componentProgram(stateMachineComponent);
