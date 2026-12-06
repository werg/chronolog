import { canonicalJson, sha256 } from 'chronolog:crypto';

const GENESIS_CHAIN_HASH = '0'.repeat(64);

/**
 * Deterministic hash-chained tamper-evident audit log reducer.
 */
export const auditLog = {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' ? state : { head: GENESIS_CHAIN_HASH, entries: [] };
    const input = tx.payload || {};
    if (input.action && input.action !== 'append') return { ok: false, code: 'audit:unknown_action' };
    const entryCore = {
      seq: cur.entries.length,
      prevHash: cur.head,
      opId: tx.opId,
      actor: tx.author,
      atMs: Number(tx.authorTimestampMs || 0),
      category: String(input.category || 'general'),
      subject: input.subject === undefined ? null : input.subject,
      detail: input.detail === undefined ? null : input.detail,
    };
    const hash = sha256(canonicalJson(entryCore));
    const entry = { ...entryCore, hash };
    return {
      ok: true,
      state: { head: hash, entries: cur.entries.concat([entry]) },
      events: [{ topic: 'audit.appended', payload: { seq: entry.seq, category: entry.category, hash } }],
    };
  },
  query(state, input) {
    const cur = state && typeof state === 'object' ? state : { head: GENESIS_CHAIN_HASH, entries: [] };
    if (input && input.verify === true) {
      let prev = GENESIS_CHAIN_HASH;
      for (const e of cur.entries) {
        const { hash, ...core } = e;
        if (core.prevHash !== prev || sha256(canonicalJson(core)) !== hash) {
          return { valid: false, brokenAt: e.seq };
        }
        prev = hash;
      }
      return { valid: prev === cur.head, count: cur.entries.length, head: cur.head };
    }
    let list = cur.entries;
    if (input && typeof input.actor === 'string') list = list.filter(e => e.actor === input.actor);
    if (input && typeof input.category === 'string') list = list.filter(e => e.category === input.category);
    if (input && typeof input.sinceMs === 'number') list = list.filter(e => e.atMs >= input.sinceMs);
    return { head: cur.head, count: list.length, entries: list };
  },
};

export default auditLog;
