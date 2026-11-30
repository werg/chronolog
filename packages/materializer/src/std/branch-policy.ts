/**
 * The one branch write rule, shared by `chronolog/publications` (publishing a branch release) and
 * `chronolog/source` (moving a branch ref). The JS below is spliced into both module sources, so a
 * branch's `$publications` policy means the same thing whichever topic the write targets.
 *
 * `policy.write.mode`:
 * - `admins`: administrators only;
 * - `publishers` (the default for a missing policy): publishers and administrators (`isPublisher`
 *   lets `chronolog/source` honour its own `allowPublicPush` configuration);
 * - `restricted`: administrators, plus current writers named by `keys`, holding one of `scopes`
 *   (`ctx.can('scope:<name>')`), owning the branch by `owner.publicKey`, or (unless
 *   `allowOwnerAccount: false`) admitted with a host attestation of `owner.accountId`.
 *
 * A key named in a policy grants nothing once it is no longer a writer, so a removed member's
 * stale entry is inert.
 */
export const BRANCH_POLICY_JS = String.raw`
function branchAttestedAccount(ctx, author) {
  if (typeof author !== 'string' || !/^[0-9a-f]{64}$/.test(author)) return null;
  const adm = ctx.topic('$admission');
  const members = adm && typeof adm === 'object' ? adm.members : null;
  if (!members || typeof members !== 'object') return null;
  const bucket = members[author.slice(0, 2)];
  const rec = (bucket && typeof bucket === 'object' && bucket[author]) || members[author] || null;
  return rec && rec.attested && typeof rec.attested.accountId === 'string' ? rec.attested.accountId : null;
}
/** May author write a branch governed by policy ({ ok } or { ok: false, code })? */
function branchWriteAllowed(ctx, author, policy, isPublisher) {
  if (ctx.can('administrator', author)) return { ok: true };
  const p = policy && typeof policy === 'object' ? policy : null;
  const write = p && p.write && typeof p.write === 'object' ? p.write : { mode: 'publishers' };
  if (write.mode === 'admins') return { ok: false, code: 'admin_required' };
  if (write.mode !== 'restricted') return isPublisher(ctx, author) ? { ok: true } : { ok: false, code: 'publisher_required' };
  if (!ctx.can('writer', author)) return { ok: false, code: 'branch_write_forbidden' };
  if (Array.isArray(write.keys) && write.keys.includes(author)) return { ok: true };
  if (Array.isArray(write.scopes)) {
    for (const s of write.scopes) {
      if (typeof s === 'string' && ctx.can(s.startsWith('scope:') ? s : 'scope:' + s, author)) return { ok: true };
    }
  }
  const owner = p && p.owner && typeof p.owner === 'object' ? p.owner : null;
  if (owner && owner.publicKey === author) return { ok: true };
  if (owner && typeof owner.accountId === 'string' && write.allowOwnerAccount !== false && branchAttestedAccount(ctx, author) === owner.accountId) return { ok: true };
  return { ok: false, code: 'branch_write_forbidden' };
}
`
