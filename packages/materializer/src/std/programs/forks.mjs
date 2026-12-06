import { componentProgram } from 'chronolog/reducer';

/** Cooperative fork notices and destination-controlled import permissions. */
const HEX32 = /^[0-9a-f]{64}$/;
const own = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

function forksOf(state) {
  return state && typeof state === 'object' && state.forks && typeof state.forks === 'object' && !Array.isArray(state.forks)
    ? state.forks : {};
}

/**
 * Registration is a notice by a member, not proof of ancestry or permission to import. The
 * destination's administrators review the notice and separately select operation hashes or
 * include the fork. Signature/provenance validation of imports belongs to the protocol.
 */
export const registeredForksComponent = {
  reduce(state, tx, ctx) {
    if (tx.logId !== ctx.logId || tx.importedFrom !== undefined) return { ok: false, code: 'fork_management_local_only' };
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input) ||
        typeof input.logId !== 'string' || !HEX32.test(input.logId) || input.logId === ctx.logId) {
      return { ok: false, code: 'invalid_fork' };
    }
    const forks = forksOf(state);
    const base = state && typeof state === 'object' && !Array.isArray(state) ? state : {};
    const prior = own(forks, input.logId) ? forks[input.logId] : null;
    if (input.action === 'register') {
      if (!ctx.can('member', tx.author) && !ctx.can('administrator', tx.author)) return { ok: false, code: 'member_required' };
      if (input.parentLogId !== ctx.logId || typeof input.originHash !== 'string' || !HEX32.test(input.originHash) ||
          (input.label !== undefined && (typeof input.label !== 'string' || input.label.length > 128))) {
        return { ok: false, code: 'invalid_fork' };
      }
      if (prior) return { ok: false, code: 'fork_exists' };
      const fork = {
        logId: input.logId,
        parentLogId: input.parentLogId,
        originHash: input.originHash,
        ...(input.label === undefined ? {} : { label: input.label }),
        registeredBy: tx.author,
        registeredAtMs: tx.authorTimestampMs,
        status: 'registered',
        selectedOpIds: [],
      };
      return {
        ok: true,
        state: { ...base, forks: { ...forks, [input.logId]: fork } },
        events: [{ topic: '$forks.registered', payload: fork }],
      };
    }
    if (!ctx.can('administrator', tx.author)) return { ok: false, code: 'admin_required' };
    if (!prior) return { ok: false, code: 'fork_not_registered' };
    let fork;
    let event;
    if (input.action === 'select') {
      if (prior.status === 'closed') return { ok: false, code: 'fork_closed' };
      if (!Array.isArray(input.opIds) || input.opIds.length === 0 || input.opIds.length > 1024 ||
          input.opIds.some(id => typeof id !== 'string' || !HEX32.test(id))) return { ok: false, code: 'invalid_fork_selection' };
      const selectedOpIds = Array.from(new Set([...(prior.selectedOpIds || []), ...input.opIds])).sort();
      if (selectedOpIds.length > 4096) return { ok: false, code: 'fork_selection_limit' };
      fork = { ...prior, selectedOpIds };
      event = { topic: '$forks.selected', payload: { logId: input.logId, opIds: Array.from(new Set(input.opIds)).sort() } };
    } else if (input.action === 'include') {
      fork = { ...prior, status: 'included' };
      event = { topic: '$forks.included', payload: { logId: input.logId } };
    } else if (input.action === 'close') {
      fork = { ...prior, status: 'closed' };
      event = { topic: '$forks.closed', payload: { logId: input.logId } };
    } else {
      return { ok: false, code: 'unknown_fork_action' };
    }
    return { ok: true, state: { ...base, forks: { ...forks, [input.logId]: fork } }, events: [event] };
  },
  query(state, input) {
    const forks = forksOf(state);
    if (input && input.query === 'get' && typeof input.logId === 'string') {
      return own(forks, input.logId) ? forks[input.logId] : null;
    }
    if (input && input.query === 'list') return Object.keys(forks).sort().map(id => forks[id]);
    return { forks };
  },
  describe() {
    const hash = { type: 'string', pattern: '^[0-9a-f]{64}$' };
    return {
      commands: [
        {
          name: 'register', description: 'Notify this community of a fork. A notice grants no import permission.',
          input: { type: 'object', properties: { logId: hash, parentLogId: hash, originHash: hash, label: { type: 'string', maxLength: 128 } }, required: ['logId', 'parentLogId', 'originHash'] },
        },
        {
          name: 'select', description: 'Allow selected original operation hashes from a registered fork (administrator).',
          input: { type: 'object', properties: { logId: hash, opIds: { type: 'array', items: hash, minItems: 1, maxItems: 1024 } }, required: ['logId', 'opIds'] },
        },
        { name: 'include', description: 'Allow application operations from this entire fork, including future operations (administrator). Control changes remain excluded.', input: { type: 'object', properties: { logId: hash }, required: ['logId'] } },
        { name: 'close', description: 'Stop admitting new imports and later operations from this fork (administrator).', input: { type: 'object', properties: { logId: hash }, required: ['logId'] } },
      ],
      queries: [
        { name: 'get', description: 'Read one fork notice and its import permissions.', input: { type: 'object', properties: { logId: hash }, required: ['logId'] } },
        { name: 'list', description: 'List registered forks in log-id order.', input: { type: 'object', properties: {} } },
      ],
    };
  },
};


export const registeredForks = componentProgram(registeredForksComponent);

export default registeredForks;
