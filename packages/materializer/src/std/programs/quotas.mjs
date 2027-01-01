import { getOwn } from '../../../../canonical/src/own-key.ts';
import { holds, needWord } from './shared/holds.mjs';

/**
 * Deterministic per-author token-bucket rate limiter, payload-size quota & moderation helpers
 * driven purely by tx.authorTimestampMs (with bounded bucket retention so public logs stay small).
 * Usable both as a standalone topic reducer AND as helpers inside custom public reducers.
 */

export function consumeTokenBucket(buckets, actor, nowMs, { capacity = 60, refillPerSec = 1, cost = 1, maxBuckets = 2048 } = {}) {
  const cur = getOwn(buckets, actor) || { tokens: capacity, lastMs: nowMs };
  const elapsedSec = Math.max(0, (nowMs - cur.lastMs) / 1000);
  const replenished = Math.min(capacity, cur.tokens + elapsedSec * refillPerSec);
  if (replenished < cost) {
    return {
      ok: false,
      code: 'quota:rate_limited',
      retryAfterMs: Math.ceil(((cost - replenished) / Math.max(refillPerSec, 0.0001)) * 1000),
      remaining: replenished,
    };
  }
  const nextTokens = replenished - cost;
  const next = { ...(buckets || {}), [actor]: { tokens: nextTokens, lastMs: nowMs } };
  const keys = Object.keys(next);
  if (keys.length > maxBuckets) {
    // Deterministically prune already-full/oldest idle buckets so public state stays bounded.
    keys.sort((a, b) => (next[a].lastMs - next[b].lastMs) || (a < b ? -1 : a > b ? 1 : 0));
    const drop = keys.length - maxBuckets;
    for (let i = 0; i < drop; i++) {
      if (keys[i] !== actor) delete next[keys[i]];
    }
  }
  return {
    ok: true,
    remaining: nextTokens,
    buckets: next,
  };
}

/**
 * One-line guard for open/public collaborative reducers: enforces payload size cap and
 * per-author cooldown/token bucket. Whoever may `bind` is exempt, and whoever holds `moderator` (a word,
 * `moderate` if the application names none; null: nobody more) is from the cooldown. A guest is no moderator, unless `guests` is true.
 */
export function enforcePublicQuota(buckets, tx, ctx, { maxPayloadBytes = 16384, minIntervalMs = 0, capacity = 0, refillPerSec = 1, maxBuckets = 2048, moderator = 'moderate', guests = false } = {}) {
  if (ctx.can('bind')) return { ok: true, buckets: buckets || {} };
  if (maxPayloadBytes > 0 && JSON.stringify(tx.payload ?? null).length > maxPayloadBytes) {
    return { ok: false, code: 'quota:payload_too_large' };
  }
  const isMod = typeof moderator === 'string' && holds(ctx, tx, moderator, {}, guests);
  const nowMs = Number(tx.authorTimestampMs || 0);
  if (!isMod && minIntervalMs > 0 && typeof ctx.authorLastOpTime === 'function') {
    const prev = ctx.authorLastOpTime(tx.author);
    if (prev !== null && nowMs - prev < minIntervalMs) {
      return { ok: false, code: 'quota:rate_limited', retryAfterMs: minIntervalMs - (nowMs - prev) };
    }
  }
  if (!isMod && capacity > 0) {
    return consumeTokenBucket(buckets, tx.author, nowMs, { capacity, refillPerSec, cost: 1, maxBuckets });
  }
  return { ok: true, buckets: buckets || {} };
}

/** Hide or tombstone helper for public collaborative feeds: for whoever may `bind`, and holders of `moderator` (see `enforcePublicQuota`). */
export function moderateItem(hidden, itemId, hide, tx, ctx, reason = '', { moderator = 'moderate', guests = false } = {}) {
  if (!ctx.can('bind') && !(typeof moderator === 'string' && holds(ctx, tx, moderator, {}, guests))) {
    needWord(ctx, moderator ?? 'bind');
    return { ok: false, code: 'moderator_required' };
  }
  if (typeof itemId !== 'string' || itemId.length === 0) return { ok: false, code: 'invalid_item_id' };
  const next = { ...(hidden || {}) };
  if (hide === false) delete next[itemId];
  else next[itemId] = { by: tx.author, atMs: Number(tx.authorTimestampMs || 0), ...(typeof reason === 'string' && reason ? { reason: reason.slice(0, 160) } : {}) };
  return { ok: true, hidden: next };
}

export const tokenBucketQuotas = {
  reduce(state, tx, ctx) {
    const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
    const cur = state && typeof state === 'object' ? state : { buckets: {}, usage: {} };
    const input = tx.payload || {};
    const action = input.action || 'consume';
    const nowMs = Number(tx.authorTimestampMs || 0);
    if (action === 'consume') {
      const cost = Number(input.cost === undefined ? 1 : input.cost);
      if (!Number.isFinite(cost) || cost <= 0) return { ok: false, code: 'quota:invalid_cost' };
      const res = consumeTokenBucket(cur.buckets, tx.author, nowMs, {
        capacity: Number(cfg.capacity || 60),
        refillPerSec: Number(cfg.refillPerSec || 1),
        cost,
        maxBuckets: Number(cfg.maxBuckets || 2048),
      });
      if (!res.ok) return { ok: false, code: res.code, detail: 'Retry after ' + res.retryAfterMs + 'ms' };
      const prevUsage = Number(getOwn(cur.usage, tx.author) || 0);
      return {
        ok: true,
        state: { buckets: res.buckets, usage: { ...(cur.usage || {}), [tx.author]: prevUsage + cost } },
        events: [{ topic: 'quota.consumed', payload: { actor: tx.author, cost, remaining: res.remaining } }],
      };
    }
    return { ok: false, code: 'quota:unknown_action' };
  },
  query(state, input) {
    const cur = state && typeof state === 'object' ? state : { buckets: {}, usage: {} };
    if (input && typeof input.actor === 'string') {
      return {
        bucket: getOwn(cur.buckets, input.actor) || null,
        usage: Number(getOwn(cur.usage, input.actor) || 0),
      };
    }
    return cur;
  },
  describe() {
    return {
      commands: [{ name: 'consume', description: 'Take `cost` tokens (default 1) out of your bucket.', input: { type: 'object', properties: { cost: { type: 'number' } } } }],
      queries: [],
    };
  },
};

export default tokenBucketQuotas;
