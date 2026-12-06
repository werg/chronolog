/** Fixed semantics for independently provable record snapshots. No snapshot authority. */

const caps = ['writer', 'administrator', 'publisher', 'member', 'reader'];
const name = s => typeof s === 'string' && /^[a-zA-Z0-9_-]{1,64}$/.test(s);
const scalar = v => v === null || typeof v === 'boolean' ||
  (typeof v === 'number' && Number.isSafeInteger(v)) ||
  (typeof v === 'string' && /^[\x20-\x7e]{0,128}$/.test(v));
export const governance = {
  reduce() { return { ok: false, code: 'immutable_governance' }; },
  authorize(s, tx) { return { ok: s.writers.includes(tx.author) }; },
  query(s, q) { return !!q && q.kind === 'can' && s.writers.includes(q.actor) && caps.includes(q.capability); }
};
export const records = {
  reduce(s, tx, ctx) {
    const p = tx.payload;
    if (!ctx.can('writer') || !p || typeof p !== 'object' || Array.isArray(p) || !name(p.key) ||
        !['put', 'remove'].includes(p.action) || Object.keys(p).length !== (p.action === 'put' ? 3 : 2))
      return { ok: false, code: 'invalid_record' };
    const next = { ...s };
    if (p.action === 'remove') delete next[p.key];
    else {
      if (!p.value || typeof p.value !== 'object' || Array.isArray(p.value) ||
          Object.keys(p.value).length > 16 || Object.entries(p.value).some(([k,v]) => !name(k) || !scalar(v)))
        return { ok: false, code: 'invalid_record' };
      if (!Object.hasOwn(next, p.key) && Object.keys(next).length >= 256) return { ok: false, code: 'records_full' };
      // Define as an own data property, including names such as __proto__.
      Object.defineProperty(next, p.key, { value: p.value, enumerable: true, writable: true, configurable: true });
    }
    return { ok: true, state: next };
  },
  query(s) { return s; }
};
