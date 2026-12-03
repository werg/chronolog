import { isSigningPublicKeyHex, MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'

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
  if (typeof author !== 'string' || !/^[0-9a-f]{${MLDSA65_PUBLIC_KEY_BYTES * 2}}$/.test(author)) return null;
  const adm = ctx.topic('$admission');
  const members = adm && typeof adm === 'object' ? adm.members : null;
  if (!members || typeof members !== 'object') return null;
  const node = Array.isArray(members) ? null : members[author[0]];
  const leaf = node && typeof node === 'object' ? node[author[1]] : null;
  const bucket = members[author.slice(0, 2)];
  const rec = (leaf && typeof leaf === 'object' && leaf[author]) || (bucket && typeof bucket === 'object' && bucket[author]) || members[author] || null;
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

/**
 * Deterministic branch read and participant-routing rules spliced into `chronolog/publications`
 * (`query('$publications', { kind: 'canRead' | 'resolveBranch', ... })`). Mirrors
 * `evaluateBranchRead` and `resolveBranchForPrincipal` below so the blind host and every replica
 * apply one identical reducer-owned policy.
 */
export const BRANCH_READ_AND_ROUTING_JS = String.raw`
function branchOwn(obj, key) {
  return obj !== null && obj !== undefined && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}

/**
 * The org groups the host attested for a principal: \`attested.attestation.payload.groups\` of the
 * \`$admission\` records of its admitted keys (or of its account), which the admission reducer
 * verified against the host key when it recorded them (at admission or \`refreshAttestation\`).
 * Nothing else names a group: no input, query or caller field is read.
 */
function branchAttestedGroups(ctx, principal) {
  const out = new Set();
  const adm = ctx && typeof ctx.topic === 'function' ? ctx.topic('$admission') : null;
  const members = adm && typeof adm === 'object' ? adm.members : null;
  if (!members || typeof members !== 'object') return out;
  const keys = Array.isArray(principal.keys) ? principal.keys : [];
  const accountId = typeof principal.accountId === 'string' && principal.accountId ? principal.accountId : null;
  const visit = (pk, rec) => {
    if (typeof pk !== 'string' || !/^[0-9a-f]{${MLDSA65_PUBLIC_KEY_BYTES * 2}}$/.test(pk)) return;
    const att = rec && typeof rec === 'object' ? rec.attested : null;
    const payload = att && att.attestation && att.attestation.payload;
    if (!payload || !Array.isArray(payload.groups) || payload.publicKey !== pk) return;
    if (keys.includes(pk) || (accountId && att.accountId === accountId)) {
      for (const g of payload.groups) if (typeof g === 'string' && g) out.add(g.toLowerCase());
    }
  };
  for (const k of Object.keys(members)) {
    const v = members[k];
    if (/^[0-9a-f]{${MLDSA65_PUBLIC_KEY_BYTES * 2}}$/.test(k)) visit(k, v);
    else if (/^[0-9a-f]{2}$/.test(k) && v && typeof v === 'object') {
      for (const pk of Object.keys(v)) if (pk.slice(0, 2) === k) visit(pk, v[pk]);
    } else if (!Array.isArray(members) && /^[0-9a-f]$/.test(k) && v && typeof v === 'object') {
      for (const k2 of Object.keys(v)) {
        const leaf = v[k2];
        if (/^[0-9a-f]$/.test(k2) && leaf && typeof leaf === 'object') for (const pk of Object.keys(leaf)) if (pk.slice(0, 2) === k + k2) visit(pk, leaf[pk]);
      }
    }
  }
  return out;
}

function branchReadAllowed(ctx, branches, branch, rawPrincipal) {
  const entry = branchOwn(branches, branch);
  if (!entry || typeof entry !== 'object') return { allowed: false, hidden: true };
  const policy = entry.policy && typeof entry.policy === 'object' ? entry.policy : { kind: 'shared', read: { mode: 'all' } };
  const read = policy.read && typeof policy.read === 'object' ? policy.read : { mode: 'all' };
  const hidden = read.hidden === true;
  const p = rawPrincipal && typeof rawPrincipal === 'object' ? rawPrincipal : {};
  const keys = Array.isArray(p.keys) ? p.keys.filter(k => typeof k === 'string') : [];
  if (p.isOwner === true || (ctx && typeof ctx.can === 'function' && keys.some(k => ctx.can('administrator', k)))) {
    return { allowed: true, hidden };
  }
  if (read.mode === 'all') return { allowed: true, hidden };
  if (read.mode === 'members') return { allowed: p.isAnonymous !== true, hidden };
  const accountId = typeof p.accountId === 'string' && p.accountId ? p.accountId : null;
  const owner = policy.owner && typeof policy.owner === 'object' ? policy.owner : null;
  if (accountId && ((owner && owner.accountId === accountId) || (Array.isArray(read.accounts) && read.accounts.includes(accountId)))) {
    return { allowed: true, hidden };
  }
  if (Array.isArray(read.links) && read.links.length > 0) {
    if (typeof p.linkId === 'string' && p.linkId && read.links.includes(p.linkId)) return { allowed: true, hidden };
    if (Array.isArray(p.inviteIds)) {
      for (const inv of p.inviteIds) {
        if (typeof inv === 'string' && inv && read.links.includes('invite:' + inv)) return { allowed: true, hidden };
      }
    }
  }
  if (keys.some(k => (owner && owner.publicKey === k) || (Array.isArray(read.keys) && read.keys.includes(k)))) {
    return { allowed: true, hidden };
  }
  if (Array.isArray(read.groups) && read.groups.length > 0) {
    const held = branchAttestedGroups(ctx, p);
    if (read.groups.some(g => typeof g === 'string' && held.has(g.toLowerCase()))) return { allowed: true, hidden };
  }
  return { allowed: false, hidden };
}

function branchResolveForPrincipal(ctx, cur, rawPrincipal, availableBranches) {
  const defaultBranch = cur.defaultBranch || 'main';
  const branches = cur.branches && typeof cur.branches === 'object' ? cur.branches : {};
  const routes = cur.routes && typeof cur.routes === 'object' ? cur.routes : {};
  const p = rawPrincipal && typeof rawPrincipal === 'object' ? rawPrincipal : {};
  const avail = Array.isArray(availableBranches) ? new Set(availableBranches) : null;
  const readable = Object.keys(branches)
    .filter(name => branchReadAllowed(ctx, branches, name, p).allowed)
    .sort((a, b) => (a === defaultBranch ? -1 : b === defaultBranch ? 1 : (a < b ? -1 : a > b ? 1 : 0)));
  const tryBranch = candidate => {
    if (typeof candidate !== 'string' || !candidate || !branchOwn(branches, candidate)) return null;
    if (!branchReadAllowed(ctx, branches, candidate, p).allowed) return null;
    if (avail !== null && !avail.has(candidate)) return null;
    return candidate;
  };
  const accountId = typeof p.accountId === 'string' && p.accountId ? p.accountId : null;
  const keys = Array.isArray(p.keys) ? p.keys.filter(k => typeof k === 'string') : [];
  const inviteIds = Array.isArray(p.inviteIds) ? p.inviteIds.filter(id => typeof id === 'string') : [];
  const linkId = typeof p.linkId === 'string' && p.linkId ? p.linkId : null;
  if (accountId) {
    const byAcc = tryBranch(branchOwn(routes, 'account:' + accountId));
    if (byAcc) return { branch: byAcc, defaultBranch, personalized: byAcc !== defaultBranch, readable };
  }
  for (const pk of keys) {
    const byPk = tryBranch(branchOwn(routes, 'pk:' + pk));
    if (byPk) return { branch: byPk, defaultBranch, personalized: byPk !== defaultBranch, readable };
  }
  for (const inv of inviteIds) {
    const byInv = tryBranch(branchOwn(routes, 'invite:' + inv));
    if (byInv) return { branch: byInv, defaultBranch, personalized: byInv !== defaultBranch, readable };
  }
  if (linkId) {
    const byLink = tryBranch(branchOwn(routes, 'link:' + linkId));
    if (byLink) return { branch: byLink, defaultBranch, personalized: byLink !== defaultBranch, readable };
  }
  if (accountId) {
    for (const name of Object.keys(branches).sort()) {
      const entry = branchOwn(branches, name);
      if (entry && entry.policy && entry.policy.kind === 'personal' && entry.policy.owner && entry.policy.owner.accountId === accountId) {
        const personal = tryBranch(name);
        if (personal) return { branch: personal, defaultBranch, personalized: personal !== defaultBranch, readable };
      }
    }
  }
  if (branchOwn(branches, defaultBranch)) {
    const defRead = branchReadAllowed(ctx, branches, defaultBranch, p);
    if (!defRead.allowed) return { branch: null, defaultBranch, personalized: false, readable };
  }
  return { branch: defaultBranch, defaultBranch, personalized: false, readable };
}
`

export interface BranchReadPrincipal {
  readonly accountId?: string | null
  readonly keys?: readonly string[]
  readonly linkId?: string | null
  readonly inviteIds?: readonly string[]
  readonly isOwner?: boolean
  readonly isAnonymous?: boolean
}

export interface BranchPolicyRead {
  readonly mode: 'all' | 'members' | 'restricted'
  readonly keys?: readonly string[]
  readonly accounts?: readonly string[]
  readonly links?: readonly string[]
  readonly groups?: readonly string[]
  readonly hidden?: boolean
}

export interface BranchPolicyLike {
  readonly kind?: 'shared' | 'personal'
  readonly owner?: { readonly accountId?: string; readonly publicKey?: string }
  readonly read?: BranchPolicyRead
}

export interface BranchStateLike {
  readonly defaultBranch: string
  readonly branches: Readonly<Record<string, { readonly policy?: BranchPolicyLike } | undefined>>
  readonly routes: Readonly<Record<string, string | undefined>>
}

export interface BranchAdmissionMemberLike {
  readonly publicKey: string
  readonly administrator?: boolean
  readonly attested?: {
    readonly accountId?: string
    readonly attestation?: { readonly payload?: { readonly publicKey?: string; readonly groups?: readonly unknown[] } }
  }
}

/**
 * The org groups the host attested for \`principal\` (mirror of \`branchAttestedGroups\` above): the
 * \`attested.attestation.payload.groups\` of its admitted keys' (or its account's) \`$admission\`
 * records, which admission verified against the host key. A principal never names its own groups.
 */
export function attestedBranchGroups(
  principal: BranchReadPrincipal,
  members: readonly BranchAdmissionMemberLike[],
): ReadonlySet<string> {
  const held = new Set<string>()
  const keys = principal.keys ?? []
  const accountId = principal.accountId || null
  for (const m of members) {
    if (!isSigningPublicKeyHex(m.publicKey)) continue
    const payload = m.attested?.attestation?.payload
    if (!payload || !Array.isArray(payload.groups) || payload.publicKey !== m.publicKey) continue
    if (keys.includes(m.publicKey) || (accountId !== null && m.attested?.accountId === accountId)) {
      for (const g of payload.groups) if (typeof g === 'string' && g) held.add(g.toLowerCase())
    }
  }
  return held
}

/**
 * Pure TypeScript equivalent of `chronolog/publications` `query({ kind: 'canRead' })`,
 * allowing a blind host to evaluate the reducer's exact read policy without spinning up QuickJS
 * on hot HTTP asset reads.
 */
export function evaluateBranchRead(
  state: BranchStateLike,
  branch: string,
  principal: BranchReadPrincipal,
  members: readonly BranchAdmissionMemberLike[] = [],
): { readonly allowed: boolean; readonly hidden: boolean } {
  const entry = Object.hasOwn(state.branches, branch) ? state.branches[branch] : undefined
  if (!entry || typeof entry !== 'object') return { allowed: false, hidden: true }
  const policy = entry.policy ?? { kind: 'shared', read: { mode: 'all' } }
  const read = policy.read ?? { mode: 'all' }
  const hidden = read.hidden === true
  const keys = principal.keys ?? []
  const isAdmin = (pk: string) => members.some(m => m.publicKey === pk && m.administrator === true)
  if (principal.isOwner === true || keys.some(isAdmin)) return { allowed: true, hidden }
  if (read.mode === 'all') return { allowed: true, hidden }
  if (read.mode === 'members') return { allowed: principal.isAnonymous !== true, hidden }
  const accountId = principal.accountId || null
  if (accountId && (policy.owner?.accountId === accountId || read.accounts?.includes(accountId))) {
    return { allowed: true, hidden }
  }
  if (read.links?.length) {
    if (principal.linkId && read.links.includes(principal.linkId)) return { allowed: true, hidden }
    for (const inv of principal.inviteIds ?? []) {
      if (inv && read.links.includes(`invite:${inv}`)) return { allowed: true, hidden }
    }
  }
  if (keys.some(k => policy.owner?.publicKey === k || read.keys?.includes(k))) {
    return { allowed: true, hidden }
  }
  if (read.groups?.length) {
    const held = attestedBranchGroups(principal, members)
    if (read.groups.some(g => held.has(g.toLowerCase()))) return { allowed: true, hidden }
  }
  return { allowed: false, hidden }
}

/**
 * Pure TypeScript equivalent of `chronolog/publications` `query({ kind: 'resolveBranch' })`.
 * Priority: `account:<id>` -> `pk:<hex>` -> `invite:<inviteId>` -> `link:<linkId>` -> personal branch -> `defaultBranch`.
 */
export function resolveBranchForPrincipal(
  state: BranchStateLike,
  principal: BranchReadPrincipal,
  options: { readonly members?: readonly BranchAdmissionMemberLike[]; readonly availableBranches?: ReadonlySet<string> | readonly string[] } = {},
): { readonly branch: string | null; readonly defaultBranch: string; readonly personalized: boolean; readonly readable: readonly string[] } {
  const defaultBranch = state.defaultBranch || 'main'
  const members = options.members ?? []
  const avail = options.availableBranches
    ? (options.availableBranches instanceof Set ? options.availableBranches : new Set(options.availableBranches))
    : null
  const readable = Object.keys(state.branches)
    .filter(name => evaluateBranchRead(state, name, principal, members).allowed)
    .sort((a, b) => (a === defaultBranch ? -1 : b === defaultBranch ? 1 : (a < b ? -1 : a > b ? 1 : 0)))
  const tryBranch = (candidate: string | undefined): string | null => {
    if (!candidate || !Object.hasOwn(state.branches, candidate) || !state.branches[candidate]) return null
    if (!evaluateBranchRead(state, candidate, principal, members).allowed) return null
    if (avail !== null && !avail.has(candidate)) return null
    return candidate
  }
  const routeOf = (key: string): string | undefined => Object.hasOwn(state.routes, key) ? state.routes[key] : undefined
  const accountId = principal.accountId || null
  if (accountId) {
    const byAcc = tryBranch(routeOf(`account:${accountId}`))
    if (byAcc) return { branch: byAcc, defaultBranch, personalized: byAcc !== defaultBranch, readable }
  }
  for (const pk of principal.keys ?? []) {
    const byPk = tryBranch(routeOf(`pk:${pk}`))
    if (byPk) return { branch: byPk, defaultBranch, personalized: byPk !== defaultBranch, readable }
  }
  for (const inv of principal.inviteIds ?? []) {
    const byInv = tryBranch(routeOf(`invite:${inv}`))
    if (byInv) return { branch: byInv, defaultBranch, personalized: byInv !== defaultBranch, readable }
  }
  if (principal.linkId) {
    const byLink = tryBranch(routeOf(`link:${principal.linkId}`))
    if (byLink) return { branch: byLink, defaultBranch, personalized: byLink !== defaultBranch, readable }
  }
  if (accountId) {
    for (const name of Object.keys(state.branches).sort()) {
      const entry = state.branches[name]
      if (entry?.policy?.kind === 'personal' && entry.policy.owner?.accountId === accountId) {
        const personal = tryBranch(name)
        if (personal) return { branch: personal, defaultBranch, personalized: personal !== defaultBranch, readable }
      }
    }
  }
  if (Object.hasOwn(state.branches, defaultBranch) && state.branches[defaultBranch]) {
    if (!evaluateBranchRead(state, defaultBranch, principal, members).allowed) {
      return { branch: null, defaultBranch, personalized: false, readable }
    }
  }
  return { branch: defaultBranch, defaultBranch, personalized: false, readable }
}
