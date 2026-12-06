/**
 * Deterministic CRDT job queue with time-based leases (tx.authorTimestampMs),
 * idempotent claims, retries, and dead-letter queue — ideal for multi-agent workspaces.
 */

export const jobQueue = {
  reduce(state, tx, ctx) {
    const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
    const defaultLeaseMs = Number(cfg.defaultLeaseMs || 30_000);
    const defaultMaxAttempts = Number(cfg.maxAttempts || 3);
    const cur = state && typeof state === 'object' ? state : { jobs: {} };
    const jobs = { ...(cur.jobs || {}) };
    const input = tx.payload || {};
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = input.action;

    if (action === 'enqueue') {
      const id = String(input.id || tx.operationId || tx.opId);
      if (jobs[id]) return { ok: false, code: 'queue:job_exists' };
      jobs[id] = {
        id,
        kind: String(input.kind || 'default'),
        payload: input.payload === undefined ? null : input.payload,
        status: 'pending',
        attempts: 0,
        maxAttempts: Number(input.maxAttempts || defaultMaxAttempts),
        createdAtMs: nowMs,
        createdBy: tx.author,
        claimedBy: null,
        leaseUntilMs: null,
        result: null,
        lastError: null,
      };
      return { ok: true, state: { jobs }, events: [{ topic: 'queue.enqueued', payload: { id, kind: jobs[id].kind } }] };
    }

    if (action === 'claim') {
      const id = String(input.id || '');
      const job = jobs[id];
      if (!job) return { ok: false, code: 'queue:not_found' };
      const leaseExpired = job.status === 'claimed' && job.leaseUntilMs !== null && nowMs >= job.leaseUntilMs;
      if (job.status !== 'pending' && !leaseExpired) return { ok: false, code: 'queue:already_claimed' };
      const nextAttempts = job.attempts + 1;
      if (nextAttempts > job.maxAttempts) {
        jobs[id] = { ...job, status: 'dead', claimedBy: null, leaseUntilMs: null, lastError: 'max_attempts_exceeded' };
        return { ok: true, state: { jobs }, events: [{ topic: 'queue.dead_letter', payload: { id } }] };
      }
      const leaseMs = Number(input.leaseMs || defaultLeaseMs);
      jobs[id] = { ...job, status: 'claimed', attempts: nextAttempts, claimedBy: tx.author, leaseUntilMs: nowMs + leaseMs };
      return { ok: true, state: { jobs }, events: [{ topic: 'queue.claimed', payload: { id, worker: tx.author, leaseUntilMs: nowMs + leaseMs } }] };
    }

    if (action === 'complete') {
      const id = String(input.id || '');
      const job = jobs[id];
      if (!job) return { ok: false, code: 'queue:not_found' };
      if (job.status !== 'claimed' || job.claimedBy !== tx.author) return { ok: false, code: 'queue:not_lease_holder' };
      jobs[id] = { ...job, status: 'completed', leaseUntilMs: null, completedAtMs: nowMs, result: input.result === undefined ? null : input.result };
      return { ok: true, state: { jobs }, events: [{ topic: 'queue.completed', payload: { id, worker: tx.author } }] };
    }

    if (action === 'fail') {
      const id = String(input.id || '');
      const job = jobs[id];
      if (!job) return { ok: false, code: 'queue:not_found' };
      if (job.status !== 'claimed' || job.claimedBy !== tx.author) return { ok: false, code: 'queue:not_lease_holder' };
      const dead = job.attempts >= job.maxAttempts;
      jobs[id] = {
        ...job,
        status: dead ? 'dead' : 'pending',
        claimedBy: null,
        leaseUntilMs: null,
        lastError: typeof input.error === 'string' ? input.error : 'failed',
      };
      return { ok: true, state: { jobs }, events: [{ topic: dead ? 'queue.dead_letter' : 'queue.requeued', payload: { id } }] };
    }

    return { ok: false, code: 'queue:unknown_action' };
  },
  query(state, input) {
    const jobs = (state && state.jobs) || {};
    const list = Object.values(jobs);
    if (!input || typeof input !== 'object') return list;
    if (typeof input.id === 'string') return jobs[input.id] || null;
    const nowMs = typeof input.nowMs === 'number' ? input.nowMs : null;
    return list.filter(j => {
      if (input.kind && j.kind !== input.kind) return false;
      if (input.status === 'claimable') {
        return j.status === 'pending' || (j.status === 'claimed' && nowMs !== null && j.leaseUntilMs !== null && nowMs >= j.leaseUntilMs);
      }
      if (input.status && j.status !== input.status) return false;
      return true;
    });
  },
};

export default jobQueue;
