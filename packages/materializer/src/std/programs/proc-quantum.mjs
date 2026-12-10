import { sha256 } from 'chronolog:crypto';
import { derive } from 'chronolog:derive';
import { procComponent } from 'chronolog/proc';
import { componentProgram } from 'chronolog/reducer';

const MAX_REMEMBERED = 256;

function descriptorOf(ctx) {
  const list = ctx.config && ctx.config.derive && ctx.config.derive.descriptors;
  return Array.isArray(list) && typeof list[0] === 'string' ? list[0] : null;
}

function hasWriter(ctx, author) {
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicWrite === true) return true;
  return ctx.can('writer', author);
}

function computeStateRoot(cur) {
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
 * Derivation-backed Resumable Wasm Process Reducer (`chronolog/proc-quantum`).
 *
 * Extends `chronolog/proc` with `runQuantum` powered by `chronolog:derive` (`wasi-proc-v3`
 * Merkle-paged Asyncify continuations) and O(1) CoW `fork` sharing `checkpointRoot` & `ramRoot`.
 */
export const procQuantumComponent = {
  reduce(state, tx, ctx) {
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const action = typeof input.action === 'string' ? input.action : 'step';

    if (action === 'spawn') {
      const nextTx = {
        ...tx,
        payload: { ...input, profileId: typeof input.profileId === 'string' ? input.profileId : 'wasi-proc-v3' },
      };
      return procComponent.reduce(state, nextTx, ctx);
    }

    if (action !== 'runQuantum') {
      return procComponent.reduce(state, tx, ctx);
    }

    if (!hasWriter(ctx, tx.author)) return { ok: false, code: 'writer_required' };
    if (!state || typeof state !== 'object' || state.status === 'uninitialized') {
      return { ok: false, code: 'proc:not_spawned' };
    }
    const cur = {
      ...state,
      consumedSteps: state.consumedSteps && typeof state.consumedSteps === 'object' ? { ...state.consumedSteps } : {},
      children: Array.isArray(state.children) ? state.children.slice() : [],
    };
    const nowMs = Number(tx.authorTimestampMs || 0);
    if (cur.monotonicTime === true && nowMs < cur.lastTimeMs) {
      return { ok: false, code: 'proc:clock_regression', detail: String(nowMs) + '<' + String(cur.lastTimeMs) };
    }
    if (input.expectedStateRoot !== undefined && cur.stateRoot !== input.expectedStateRoot) {
      return { ok: false, code: 'proc:state_diverged', detail: String(cur.stateRoot) };
    }
    if (cur.status === 'exited' || cur.status === 'killed') return { ok: false, code: 'proc:terminated' };

    const fn = descriptorOf(ctx);
    if (fn === null) return { ok: false, code: 'proc:no_descriptor' };
    const qIn = input.quantum && typeof input.quantum === 'object' ? input.quantum : null;
    if (qIn === null) return { ok: false, code: 'proc:quantum_required' };

    if (cur.status === 'yielded' && input.fence && typeof input.fence === 'object') {
      const fence = input.fence;
      if (
        !cur.pendingContinuation ||
        fence.incarnation !== cur.incarnation ||
        fence.branchId !== cur.branchId ||
        fence.expectedCheckpointRoot !== cur.checkpointRoot ||
        fence.consumedStepId !== cur.pendingContinuation.stepId ||
        cur.consumedSteps[fence.consumedStepId] === true
      ) {
        return { ok: false, code: 'proc:continuation_fenced', detail: String(fence.consumedStepId ?? '') };
      }
      cur.consumedSteps[fence.consumedStepId] = true;
      const consumed = Object.keys(cur.consumedSteps);
      for (let i = 0; i < consumed.length - MAX_REMEMBERED; i++) delete cur.consumedSteps[consumed[i]];
    }

    const out = derive({
      fn,
      inputs: {
        quantum: {
          ...qIn,
          ...(cur.checkpointRoot !== null ? { checkpointRoot: cur.checkpointRoot } : {}),
        },
        timeMs: nowMs,
        intentId: tx.opId,
      },
      context: {},
    });
    if (!out || out.rejected !== undefined) {
      return { ok: false, code: 'proc:' + String(out?.rejected ?? 'quantum_failed') };
    }
    if (typeof out.memoryRoot === 'string') cur.ramRoot = out.memoryRoot;
    cur.lastTimeMs = nowMs;
    cur.step += 1;
    if (out.status === 'suspended') {
      cur.status = 'yielded';
      cur.checkpointRoot = out.checkpointRoot;
      const wakeAtMs = Number.isSafeInteger(input.wakeAtMs) ? input.wakeAtMs : null;
      cur.nextDeadlineMs = wakeAtMs;
      cur.pendingContinuation = {
        stepId: tx.opId,
        incarnation: cur.incarnation,
        branchId: cur.branchId,
        checkpointRoot: cur.checkpointRoot,
        reason: 'quantum_suspended',
        wakeAtMs,
      };
      cur.stateRoot = computeStateRoot(cur);
      return {
        ok: true,
        state: cur,
        events: [{ type: 'proc.yielded', payload: { pid: cur.pid, stepId: tx.opId, checkpointRoot: cur.checkpointRoot, ramRoot: cur.ramRoot, stateRoot: cur.stateRoot } }],
      };
    }
    cur.status = 'exited';
    cur.exitCode = Number.isSafeInteger(out.exitCode) ? out.exitCode : 0;
    cur.resultValue = out.value ?? null;
    cur.pendingContinuation = null;
    cur.nextDeadlineMs = null;
    cur.stateRoot = computeStateRoot(cur);
    return {
      ok: true,
      state: cur,
      events: [{ type: 'proc.exited', payload: { pid: cur.pid, exitCode: cur.exitCode, value: cur.resultValue, ramRoot: cur.ramRoot, stateRoot: cur.stateRoot } }],
    };
  },

  query(state, req) {
    return procComponent.query(state, req);
  },

  describe() {
    const base = procComponent.describe();
    const anyObj = { type: 'object', properties: {}, additionalProperties: true };
    return {
      commands: [
        ...base.commands,
        { name: 'runQuantum', description: 'Execute one bounded Merkle-paged Wasm continuation quantum via chronolog:derive', input: anyObj },
      ],
      queries: base.queries,
    };
  },
};

export default componentProgram(procQuantumComponent);
