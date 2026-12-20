import { sha256 } from 'chronolog:crypto';
import { componentProgram } from 'chronolog/reducer';

function canWrite(ctx, tx) {
  if (tx.guest !== undefined) return true;
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicWrite === true) return true;
  return ctx.can('writer', tx.author);
}

/** Consumed continuation steps and fork descriptors a process remembers (the oldest are forgotten first). */
const MAX_REMEMBERED = 256;

/**
 * Remember a consumed continuation step. Each is numbered in the order it was consumed, and the
 * oldest beyond `max` are forgotten by that number (then by id), never by the order an object's
 * keys come in: a state kept in memory and the same state read back from storage list its keys
 * differently, and must forget the same steps. A step remembered as `true` (older states) is
 * older than every numbered one.
 */
function rememberConsumedStep(steps, id, max) {
  let last = 0;
  for (const key of Object.keys(steps)) if (typeof steps[key] === 'number' && steps[key] > last) last = steps[key];
  steps[id] = last + 1;
  const keys = Object.keys(steps);
  if (keys.length <= max) return;
  const order = key => (typeof steps[key] === 'number' ? steps[key] : 0);
  keys.sort((a, b) => order(a) - order(b) || (a < b ? -1 : a > b ? 1 : 0));
  for (let i = 0; i < keys.length - max; i++) delete steps[keys[i]];
}

/** Whether a step was consumed (`true` in older states, its number since). */
function consumedStep(steps, id) {
  return Object.hasOwn(steps, id) && steps[id] !== false && steps[id] != null;
}

function normalizeProc(state) {
  if (!state || typeof state !== 'object') {
    return {
      status: 'uninitialized',
      pid: null,
      profileId: null,
      programRef: null,
      parentTopic: null,
      branchId: 'main',
      incarnation: 0,
      step: 0,
      stateRoot: null,
      checkpointRoot: null,
      ramRoot: null,
      outputRoot: null,
      resultValue: null,
      exitCode: null,
      lastSignal: null,
      monotonicTime: true,
      lastTimeMs: 0,
      nextDeadlineMs: null,
      pendingContinuation: null,
      consumedSteps: {},
      children: [],
      vmgenid: null,
      label: null,
      owner: null,
    };
  }
  return {
    ...state,
    consumedSteps: state.consumedSteps && typeof state.consumedSteps === 'object' ? { ...state.consumedSteps } : {},
    children: Array.isArray(state.children) ? state.children.slice() : [],
  };
}

function computeProcStateRoot(cur) {
  return sha256(JSON.stringify({
    status: cur.status,
    pid: cur.pid,
    profileId: cur.profileId,
    programRef: cur.programRef,
    branchId: cur.branchId,
    incarnation: cur.incarnation,
    step: cur.step,
    checkpointRoot: cur.checkpointRoot,
    ramRoot: cur.ramRoot,
    outputRoot: cur.outputRoot,
    exitCode: cur.exitCode,
    pendingStepId: cur.pendingContinuation?.stepId ?? null,
  }));
}

/**
 * Deterministic Process Topic Reducer (`chronolog/proc`).
 *
 * Manages lifecycle, linear assumption guards (`expectedStateRoot` -> `proc:state_diverged`,
 * `monotonicTime` -> `proc:clock_regression`), durable continuation fencing
 * (`{ incarnation, branchId, expectedCheckpointRoot, consumedStepId }` -> `proc:continuation_fenced`),
 * and fork activation (`vmgenid` derived from `tx.opId`, zero inherited secrets).
 */
export const procComponent = {
  reduce(state, tx, ctx) {
    if (!canWrite(ctx, tx)) return { ok: false, code: 'writer_required' };
    const cur = normalizeProc(state);
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = typeof input.action === 'string' ? input.action : 'step';

    // Linear assumption guard: monotonic time
    if (cur.status !== 'uninitialized' && cur.monotonicTime === true && nowMs < cur.lastTimeMs) {
      return { ok: false, code: 'proc:clock_regression', detail: String(nowMs) + '<' + String(cur.lastTimeMs) };
    }

    // Linear assumption guard: expected prior stateRoot
    if (input.expectedStateRoot !== undefined && cur.stateRoot !== input.expectedStateRoot) {
      return { ok: false, code: 'proc:state_diverged', detail: String(cur.stateRoot) };
    }

    if (action === 'spawn') {
      if (cur.status !== 'uninitialized') return { ok: false, code: 'proc:already_spawned' };
      if (typeof input.programRef !== 'string' || input.programRef.length === 0) {
        return { ok: false, code: 'proc:program_ref_required' };
      }
      cur.status = 'running';
      cur.owner = tx.author;
      cur.pid = typeof input.pid === 'string' && input.pid.length > 0 ? input.pid : tx.opId.slice(0, 16);
      cur.profileId = typeof input.profileId === 'string' ? input.profileId : 'wasi-proc-v2';
      cur.programRef = input.programRef;
      cur.parentTopic = typeof input.parentTopic === 'string' ? input.parentTopic : null;
      cur.branchId = typeof input.branchId === 'string' && input.branchId.length > 0 ? input.branchId : 'main';
      cur.incarnation = Number.isSafeInteger(input.incarnation) && input.incarnation >= 1 ? input.incarnation : 1;
      cur.monotonicTime = input.monotonicTime !== false;
      cur.checkpointRoot = typeof input.checkpointRoot === 'string' ? input.checkpointRoot : null;
      cur.ramRoot = typeof input.ramRoot === 'string' ? input.ramRoot : null;
      cur.label = typeof input.label === 'string' ? input.label : null;
      cur.vmgenid = sha256('vmgenid:' + cur.pid + ':' + cur.branchId + ':' + String(cur.incarnation) + ':' + tx.opId);
      cur.lastTimeMs = nowMs;
      cur.nextDeadlineMs = null;
      cur.step = 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return {
        ok: true,
        state: cur,
        events: [{ type: 'proc.spawned', payload: { pid: cur.pid, profileId: cur.profileId, stateRoot: cur.stateRoot } }],
      };
    }

    if (cur.status === 'uninitialized') {
      return { ok: false, code: 'proc:not_spawned' };
    }

    if (action === 'yield') {
      if (cur.status !== 'running') return { ok: false, code: 'proc:not_running' };
      const stepId = typeof input.stepId === 'string' && input.stepId.length > 0 ? input.stepId : tx.opId;
      if (typeof input.checkpointRoot !== 'string' || input.checkpointRoot.length === 0) {
        return { ok: false, code: 'proc:checkpoint_required' };
      }
      cur.status = 'yielded';
      cur.checkpointRoot = input.checkpointRoot;
      if (typeof input.ramRoot === 'string') cur.ramRoot = input.ramRoot;
      cur.pendingContinuation = {
        stepId,
        incarnation: cur.incarnation,
        branchId: cur.branchId,
        checkpointRoot: cur.checkpointRoot,
        reason: typeof input.reason === 'string' ? input.reason : 'yield',
        wakeAtMs: Number.isSafeInteger(input.wakeAtMs) ? input.wakeAtMs : null,
      };
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return {
        ok: true,
        state: cur,
        events: [{ type: 'proc.yielded', payload: { pid: cur.pid, stepId, checkpointRoot: cur.checkpointRoot, stateRoot: cur.stateRoot } }],
      };
    }

    if (action === 'resume') {
      const fence = input.fence;
      if (!fence || typeof fence !== 'object') {
        return { ok: false, code: 'proc:continuation_fence_required' };
      }
      if (
        cur.status !== 'yielded' ||
        !cur.pendingContinuation ||
        fence.incarnation !== cur.incarnation ||
        fence.branchId !== cur.branchId ||
        fence.expectedCheckpointRoot !== cur.checkpointRoot ||
        fence.consumedStepId !== cur.pendingContinuation.stepId ||
        consumedStep(cur.consumedSteps, fence.consumedStepId)
      ) {
        return { ok: false, code: 'proc:continuation_fenced', detail: String(fence.consumedStepId ?? '') };
      }
      rememberConsumedStep(cur.consumedSteps, fence.consumedStepId, MAX_REMEMBERED);
      cur.pendingContinuation = null;
      cur.status = input.exited === true ? 'exited' : 'running';
      if (typeof input.checkpointRoot === 'string') cur.checkpointRoot = input.checkpointRoot;
      if (typeof input.ramRoot === 'string') cur.ramRoot = input.ramRoot;
      if (typeof input.outputRoot === 'string') cur.outputRoot = input.outputRoot;
      if (input.exited === true) {
        cur.exitCode = Number.isSafeInteger(input.exitCode) ? input.exitCode : 0;
      }
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return {
        ok: true,
        state: cur,
        events: [{
          type: cur.status === 'exited' ? 'proc.exited' : 'proc.resumed',
          payload: { pid: cur.pid, consumedStepId: fence.consumedStepId, exitCode: cur.exitCode, stateRoot: cur.stateRoot },
        }],
      };
    }

    if (action === 'step') {
      if (cur.status !== 'running') return { ok: false, code: 'proc:not_running' };
      if (typeof input.checkpointRoot === 'string') cur.checkpointRoot = input.checkpointRoot;
      if (typeof input.ramRoot === 'string') cur.ramRoot = input.ramRoot;
      if (typeof input.outputRoot === 'string') cur.outputRoot = input.outputRoot;
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return { ok: true, state: cur, events: [{ type: 'proc.stepped', payload: { pid: cur.pid, step: cur.step, stateRoot: cur.stateRoot } }] };
    }

    if (action === 'fork') {
      if (cur.status === 'exited' || cur.status === 'killed') return { ok: false, code: 'proc:terminated' };
      const childBranchId = typeof input.branchId === 'string' && input.branchId.length > 0
        ? input.branchId
        : cur.branchId + '/fork-' + tx.opId.slice(0, 8);
      const childTopic = typeof input.childTopic === 'string' && input.childTopic.length > 0
        ? input.childTopic
        : 'proc/' + cur.pid + '/' + tx.opId.slice(0, 8);
      const childVmgenid = sha256('vmgenid:fork:' + childTopic + ':' + childBranchId + ':' + tx.opId);
      const childDescriptor = {
        childTopic,
        branchId: childBranchId,
        incarnation: cur.incarnation + 1,
        checkpointRoot: cur.checkpointRoot,
        ramRoot: cur.ramRoot,
        vmgenid: childVmgenid,
        createdAtMs: nowMs,
      };
      cur.children.push(childDescriptor);
      if (cur.children.length > MAX_REMEMBERED) cur.children.splice(0, cur.children.length - MAX_REMEMBERED);
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return { ok: true, state: cur, events: [{ type: 'proc.forked', payload: childDescriptor }] };
    }

    if (action === 'exit') {
      if (cur.status === 'exited' || cur.status === 'killed') return { ok: false, code: 'proc:already_terminated' };
      cur.status = 'exited';
      cur.exitCode = Number.isSafeInteger(input.exitCode) ? input.exitCode : 0;
      if (typeof input.outputRoot === 'string') cur.outputRoot = input.outputRoot;
      if (typeof input.checkpointRoot === 'string') cur.checkpointRoot = input.checkpointRoot;
      cur.pendingContinuation = null;
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return { ok: true, state: cur, events: [{ type: 'proc.exited', payload: { pid: cur.pid, exitCode: cur.exitCode, outputRoot: cur.outputRoot } }] };
    }

    if (action === 'signal') {
      // A process is signalled by the device that spawned it, or an administrator
      if (tx.author !== cur.owner && !ctx.can('administrator', tx.author)) return { ok: false, code: 'proc:not_owner' };
      // An exited or killed process keeps its exit code
      if (cur.status === 'exited' || cur.status === 'killed') return { ok: false, code: 'proc:already_terminated' };
      const sig = typeof input.signal === 'string' ? input.signal : 'SIGTERM';
      cur.lastSignal = sig;
      if (sig === 'SIGKILL' || sig === 'SIGTERM') {
        cur.status = 'killed';
        cur.exitCode = sig === 'SIGKILL' ? 137 : 143;
        cur.pendingContinuation = null;
      }
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return { ok: true, state: cur, events: [{ type: 'proc.signal', payload: { pid: cur.pid, signal: sig, status: cur.status } }] };
    }

    return { ok: false, code: 'proc:unknown_action' };
  },

  query(state, req) {
    const cur = normalizeProc(state);
    const q = req && typeof req === 'object' ? req : {};
    const qKind = q.query ?? q.kind;
    if (qKind === 'status') {
      return {
        status: cur.status,
        pid: cur.pid,
        profileId: cur.profileId,
        branchId: cur.branchId,
        incarnation: cur.incarnation,
        step: cur.step,
        stateRoot: cur.stateRoot,
        checkpointRoot: cur.checkpointRoot,
        outputRoot: cur.outputRoot,
        exitCode: cur.exitCode,
      };
    }
    if (qKind === 'continuation') {
      return cur.pendingContinuation;
    }
    if (qKind === 'describe') {
      return {
        format: 'chronolog-tool/v1',
        kind: 'wasm-proc',
        profile: cur.profileId ?? 'wasi-proc-v3',
        status: cur.status,
        pid: cur.pid,
        supportsBranchPreview: true,
        supportsContinuations: true,
        supportsCowFork: true,
      };
    }
    return cur;
  },

  describe() {
    const anyObj = { type: 'object', properties: {}, additionalProperties: true };
    return {
      commands: [
        { name: 'spawn', description: 'Initialize a deterministic process topic', input: anyObj },
        { name: 'step', description: 'Advance checkpoint/RAM roots with linear stateRoot & clock guards', input: anyObj },
        { name: 'yield', description: 'Suspend execution with a durable continuation fence', input: anyObj },
        { name: 'resume', description: 'Atomically consume a fenced durable continuation', input: anyObj },
        { name: 'fork', description: 'Allocate a secret-free child branch descriptor with fresh vmgenid', input: anyObj },
        { name: 'exit', description: 'Terminate process with exitCode and optional outputRoot', input: anyObj },
        { name: 'signal', description: 'Deliver a deterministic POSIX signal', input: anyObj },
      ],
      queries: [
        { name: 'status', description: 'Read current process lifecycle state & roots', input: anyObj },
        { name: 'continuation', description: 'Read pending durable continuation fence if yielded', input: anyObj },
        { name: 'describe', description: 'Unified chronolog-tool/v1 process contract descriptor', input: anyObj },
      ],
    };
  },
};

export default componentProgram(procComponent);
