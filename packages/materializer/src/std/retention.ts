// Each attachment reference owns one opaque root. Deleting one reference leaves other
// references to the same chunks intact. The blind mirror enforces byte quotas separately.
export const STD_RETENTION_SOURCE = `
import { sha256 } from 'chronolog:crypto';
const hash = /^[0-9a-f]{64}$/;
export function reduce(state, tx, ctx) {
  const input = tx.payload, entries = state || {};
  if (!ctx.can('writer') && !ctx.can('administrator')) return { ok: false, code: 'writer_required' };
  if (!input || !hash.test(input.id || '') || typeof input.id !== 'string') return { ok: false, code: 'invalid_attachment' };
  const existing = entries[input.id], owner = sha256(tx.author);
  if (input.action === 'release') {
    if (existing && existing.owner !== owner && !ctx.can('administrator')) return { ok: false, code: 'attachment_owner_required' };
    const next = { ...entries };
    delete next[input.id];
    return { ok: true, state: next };
  }
  if (input.action !== 'retain' || typeof input.root !== 'string' || !hash.test(input.root)) return { ok: false, code: 'invalid_attachment' };
  if (existing) return existing.owner === owner && existing.root === input.root ? { ok: true, state: entries } : { ok: false, code: 'attachment_conflict' };
  if (Object.keys(entries).length >= 4096) return { ok: false, code: 'attachment_limit' };
  return { ok: true, state: { ...entries, [input.id]: { owner, root: input.root } } };
}
export default { reduce };
`
