/** Cooperative branch notices and destination-controlled import permissions. */
export const STD_BRANCHES_SOURCE = `
import { componentProgram } from 'chronolog/reducer';
const HEX32 = /^[0-9a-f]{64}$/;
const own = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

function branchesOf(state) {
  return state && typeof state === 'object' && state.branches && typeof state.branches === 'object' && !Array.isArray(state.branches)
    ? state.branches : {};
}

/**
 * Registration is a notice by a member, not proof of ancestry or permission to import. The
 * destination's administrators review the notice and separately select operation hashes or
 * include the branch. Signature/provenance validation of imports belongs to the protocol.
 */
export const registeredBranchesComponent = {
  reduce(state, tx, ctx) {
    if (tx.logId !== ctx.logId || tx.importedFrom !== undefined) return { ok: false, code: 'branch_management_local_only' };
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input) ||
        typeof input.logId !== 'string' || !HEX32.test(input.logId) || input.logId === ctx.logId) {
      return { ok: false, code: 'invalid_branch' };
    }
    const branches = branchesOf(state);
    const base = state && typeof state === 'object' && !Array.isArray(state) ? state : {};
    const prior = own(branches, input.logId) ? branches[input.logId] : null;
    if (input.action === 'register') {
      if (!ctx.can('member', tx.author) && !ctx.can('administrator', tx.author)) return { ok: false, code: 'member_required' };
      if (input.parentLogId !== ctx.logId || typeof input.originHash !== 'string' || !HEX32.test(input.originHash) ||
          (input.label !== undefined && (typeof input.label !== 'string' || input.label.length > 128))) {
        return { ok: false, code: 'invalid_branch' };
      }
      if (prior) return { ok: false, code: 'branch_exists' };
      const branch = {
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
        state: { ...base, branches: { ...branches, [input.logId]: branch } },
        events: [{ topic: '$branches.registered', payload: branch }],
      };
    }
    if (!ctx.can('administrator', tx.author)) return { ok: false, code: 'admin_required' };
    if (!prior) return { ok: false, code: 'branch_not_registered' };
    let branch;
    let event;
    if (input.action === 'select') {
      if (prior.status === 'closed') return { ok: false, code: 'branch_closed' };
      if (!Array.isArray(input.opIds) || input.opIds.length === 0 || input.opIds.length > 1024 ||
          input.opIds.some(id => typeof id !== 'string' || !HEX32.test(id))) return { ok: false, code: 'invalid_branch_selection' };
      const selectedOpIds = Array.from(new Set([...(prior.selectedOpIds || []), ...input.opIds])).sort();
      if (selectedOpIds.length > 4096) return { ok: false, code: 'branch_selection_limit' };
      branch = { ...prior, selectedOpIds };
      event = { topic: '$branches.selected', payload: { logId: input.logId, opIds: Array.from(new Set(input.opIds)).sort() } };
    } else if (input.action === 'include') {
      branch = { ...prior, status: 'included' };
      event = { topic: '$branches.included', payload: { logId: input.logId } };
    } else if (input.action === 'close') {
      branch = { ...prior, status: 'closed' };
      event = { topic: '$branches.closed', payload: { logId: input.logId } };
    } else {
      return { ok: false, code: 'unknown_branch_action' };
    }
    return { ok: true, state: { ...base, branches: { ...branches, [input.logId]: branch } }, events: [event] };
  },
  query(state, input) {
    const branches = branchesOf(state);
    if (input && input.query === 'get' && typeof input.logId === 'string') {
      return own(branches, input.logId) ? branches[input.logId] : null;
    }
    if (input && input.query === 'list') return Object.keys(branches).sort().map(id => branches[id]);
    return { branches };
  },
  describe() {
    const hash = { type: 'string', pattern: '^[0-9a-f]{64}$' };
    return {
      commands: [
        {
          name: 'register', description: 'Notify this community of a branch. A notice grants no import permission.',
          input: { type: 'object', properties: { logId: hash, parentLogId: hash, originHash: hash, label: { type: 'string', maxLength: 128 } }, required: ['logId', 'parentLogId', 'originHash'] },
        },
        {
          name: 'select', description: 'Allow selected original operation hashes from a registered branch (administrator).',
          input: { type: 'object', properties: { logId: hash, opIds: { type: 'array', items: hash, minItems: 1, maxItems: 1024 } }, required: ['logId', 'opIds'] },
        },
        { name: 'include', description: 'Allow application operations from this entire branch, including future operations (administrator). Control changes remain excluded.', input: { type: 'object', properties: { logId: hash }, required: ['logId'] } },
        { name: 'close', description: 'Stop admitting new imports and later operations from this branch (administrator).', input: { type: 'object', properties: { logId: hash }, required: ['logId'] } },
      ],
      queries: [
        { name: 'get', description: 'Read one branch notice and its import permissions.', input: { type: 'object', properties: { logId: hash }, required: ['logId'] } },
        { name: 'list', description: 'List registered branches in log-id order.', input: { type: 'object', properties: {} } },
      ],
    };
  },
};


export const registeredBranches = componentProgram(registeredBranchesComponent);

export default registeredBranches;
`.trimStart()
