import { SIGNING_PUBLIC_KEY_HEX as SIGNER_KEY, SIGNATURE_HEX as SIGNATURE } from '../../../../protocol/src/standard-constants.ts';
import { derivationVerifiable } from './shared/drv-node.mjs';
import { branchAdmissionOf, branchWriteAllowed, evaluateBranchRead, resolveBranchForPrincipal } from '../../../../protocol/src/branch-policy.ts';

const branchOwn = (obj, key) => obj !== null && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
import { verifyMLDSA65, canonicalJson } from 'chronolog:crypto';
const HEX32 = /^[0-9a-f]{64}$/;
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
const BRANCH_NAME = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const ROUTE_TARGET = /^(?:account:[A-Za-z0-9_.:-]{1,128}|pk:[0-9a-f]{3904}|invite:[0-9a-f]{32}|link:[A-Za-z0-9_.:-]{1,128})$/;
const SCOPE_NAME = /^[a-zA-Z0-9_.:-]{1,128}$/;
const OPAQUE_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
// An org group a host attests (e.g. `github-team:acme/infra`, `google-domain:acme.com`); lowercase.
const GROUP_ID = /^[a-z0-9][a-z0-9_.:/-]{0,191}$/;
const FORMAT_V2 = 'chronolog-publications/v2';
const MAX_BRANCHES = 64;
const MAX_ROUTES = 512;
const MAX_HISTORY_DEFAULT = 128;
const MAX_HISTORY_BRANCH = 32;
const RETAIN_KEYS = 32;
const RETAIN_ROOTS = 1024;
const RETAIN_SETS = 3;
const CONTENT_REF_KEYS = new Set(['profile', 'applicationId', 'id', 'epoch', 'bytes', 'mediaType', 'group', 'releaseKey']);

function buildersPolicy(ctx) {
  const b = ctx.topic('$builders');
  return b && typeof b === 'object' && !Array.isArray(b) ? b : {};
}




/**
 * A release built from source names its derivation (source commit tree -> published tree) and
 * carries the publication claim: a chronolog-attestation/v1 `publication` claim binding
 * derivation -> treeRoot, signed by the publisher or a `$builders` builder. Anyone who re-derives
 * can challenge it in `$builders`.
 */
function checkProvenance(input, tx, builders) {
  if (input.derivation === undefined) return null;
  if (typeof input.derivation !== 'string' || !CAS_REF.test(input.derivation) || typeof input.treeRoot !== 'string') {
    return { ok: false, code: 'invalid_publication_derivation' };
  }
  const c = input.claim;
  if (!c || typeof c !== 'object' || !c.payload || typeof c.payload !== 'object') return { ok: false, code: 'publication_claim_required' };
  const p = c.payload;
  if (p.format !== 'chronolog-attestation/v1' || p.kind !== 'publication' || p.drvRef !== input.derivation || p.outputRef !== input.treeRoot ||
      typeof p.runtime !== 'string' || Object.keys(p).some(k => !['format', 'kind', 'drvRef', 'outputRef', 'runtime', 'context'].includes(k))) {
    return { ok: false, code: 'publication_claim_mismatch' };
  }
  if (typeof c.signer !== 'string' || !SIGNER_KEY.test(c.signer) || typeof c.signature !== 'string' || !SIGNATURE.test(c.signature) ||
      !verifyMLDSA65(c.signer, 'chronolog/attestation/v1:' + canonicalJson(p), c.signature)) {
    return { ok: false, code: 'publication_claim_signature' };
  }
  const listed = Array.isArray(builders.builders) ? builders.builders : [];
  if (c.signer !== tx.author && !listed.includes(c.signer)) return { ok: false, code: 'publication_claim_signer' };
  if (builders.distrusted && typeof builders.distrusted === 'object' && Object.prototype.hasOwnProperty.call(builders.distrusted, c.signer)) {
    return { ok: false, code: 'publication_claim_signer_distrusted' };
  }
  return null;
}

function defaultBranchPolicy(kind) {
  return kind === 'personal'
    ? { kind: 'personal', write: { mode: 'restricted' }, read: { mode: 'restricted' } }
    : { kind: 'shared', write: { mode: 'publishers' }, read: { mode: 'all' } };
}

function cleanStringList(raw, re, max) {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw) || raw.length > max) return null;
  const out = [];
  for (const item of raw) {
    if (typeof item !== 'string' || !re.test(item)) return null;
    if (!out.includes(item)) out.push(item);
  }
  out.sort();
  return out;
}

function cleanBranchPolicy(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const kind = raw.kind === undefined ? 'shared' : raw.kind;
  if (kind !== 'shared' && kind !== 'personal') return null;
  const out = { kind };
  if (raw.owner !== undefined && raw.owner !== null) {
    if (typeof raw.owner !== 'object' || Array.isArray(raw.owner)) return null;
    const owner = {};
    if (raw.owner.accountId !== undefined) {
      if (typeof raw.owner.accountId !== 'string' || !OPAQUE_ID.test(raw.owner.accountId)) return null;
      owner.accountId = raw.owner.accountId;
    }
    if (raw.owner.publicKey !== undefined) {
      if (typeof raw.owner.publicKey !== 'string' || !SIGNER_KEY.test(raw.owner.publicKey)) return null;
      owner.publicKey = raw.owner.publicKey;
    }
    if (Object.keys(owner).length > 0) out.owner = owner;
  }
  if (raw.label !== undefined && raw.label !== null) {
    if (typeof raw.label !== 'string' || raw.label.length > 128) return null;
    if (raw.label.trim()) out.label = raw.label.trim();
  }
  if (raw.description !== undefined && raw.description !== null) {
    if (typeof raw.description !== 'string' || raw.description.length > 512) return null;
    if (raw.description.trim()) out.description = raw.description.trim();
  }
  const wIn = raw.write && typeof raw.write === 'object' && !Array.isArray(raw.write) ? raw.write : defaultBranchPolicy(kind).write;
  if (!['admins', 'publishers', 'restricted'].includes(wIn.mode)) return null;
  const write = { mode: wIn.mode };
  const wKeys = cleanStringList(wIn.keys, SIGNER_KEY, 64);
  if (wKeys === null) return null;
  if (wKeys && wKeys.length) write.keys = wKeys;
  const wScopes = cleanStringList(wIn.scopes, SCOPE_NAME, 32);
  if (wScopes === null) return null;
  if (wScopes && wScopes.length) write.scopes = wScopes;
  if (wIn.allowOwnerAccount === false) write.allowOwnerAccount = false;
  out.write = write;

  const rIn = raw.read && typeof raw.read === 'object' && !Array.isArray(raw.read) ? raw.read : defaultBranchPolicy(kind).read;
  if (!['all', 'members', 'restricted'].includes(rIn.mode)) return null;
  const read = { mode: rIn.mode };
  const rKeys = cleanStringList(rIn.keys, SIGNER_KEY, 128);
  if (rKeys === null) return null;
  if (rKeys && rKeys.length) read.keys = rKeys;
  const rAccounts = cleanStringList(rIn.accounts, OPAQUE_ID, 128);
  if (rAccounts === null) return null;
  if (rAccounts && rAccounts.length) read.accounts = rAccounts;
  const rLinks = cleanStringList(rIn.links, OPAQUE_ID, 128);
  if (rLinks === null) return null;
  if (rLinks && rLinks.length) read.links = rLinks;
  const rGroups = cleanStringList(Array.isArray(rIn.groups) ? rIn.groups.map(g => (typeof g === 'string' ? g.toLowerCase() : g)) : rIn.groups, GROUP_ID, 64);
  if (rGroups === null) return null;
  if (rGroups && rGroups.length) read.groups = rGroups;
  if (rIn.hidden === true) read.hidden = true;
  out.read = read;
  return out;
}





function canWriteBranch(ctx, author, policy) {
  return branchWriteAllowed(ctx, branchAdmissionOf(ctx), author, policy || defaultBranchPolicy('shared'), a => ctx.can('publisher', a));
}

/**
 * The stored state: `{ format, defaultBranch, branches: { [name]: { name, revision, current,
 * history, policy } }, routes }`. Each release lives once, under its branch; `query` derives the
 * default branch's `revision` / `current` / `history` view from it.
 */
function normalizeState(state) {
  if (state && typeof state === 'object' && state.format === FORMAT_V2 && state.branches && typeof state.branches === 'object' && !Array.isArray(state.branches)) {
    const defaultBranch = typeof state.defaultBranch === 'string' && BRANCH_NAME.test(state.defaultBranch) ? state.defaultBranch : 'main';
    const routes = state.routes && typeof state.routes === 'object' && !Array.isArray(state.routes) ? state.routes : {};
    const retained = state.retained && typeof state.retained === 'object' && !Array.isArray(state.retained) ? state.retained : {};
    return { defaultBranch, branches: state.branches, routes, retained };
  }
  return { defaultBranch: 'main', branches: {}, routes: {}, retained: {} };
}

function buildState(defaultBranch, branches, routes, retained) {
  return { format: FORMAT_V2, defaultBranch, branches, routes, ...(retained && Object.keys(retained).length > 0 ? { retained } : {}) };
}

/** The default branch's release view over the whole state (what `query()` answers). */
function stateView(cur) {
  const def = branchOwn(cur.branches, cur.defaultBranch) || null;
  return {
    format: FORMAT_V2,
    defaultBranch: cur.defaultBranch,
    revision: def ? def.revision : 0,
    current: def ? def.current : null,
    history: def && Array.isArray(def.history) ? def.history : [],
    branches: cur.branches,
    routes: cur.routes,
    ...(Object.keys(cur.retained).length > 0 ? { retained: cur.retained } : {}),
  };
}

function validPublicationPath(path, reservedRoots) {
  if (typeof path !== 'string' || path.length === 0 || path.length > 512 || path.startsWith('/')) return false;
  for (let i = 0; i < path.length; i++) {
    const code = path.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || code === 0x5c) return false;
  }
  const parts = path.split('/');
  if (reservedRoots.some(rule => rule.endsWith('*') ? parts[0].startsWith(rule.slice(0, -1)) : parts[0] === rule)) return false;
  return !parts.some(p => p.length === 0 || p === '.' || p === '..');
}

export const signedReleases = {
  reduce(state, tx, ctx) {
    const builders = buildersPolicy(ctx);
    if (builders.distrusted && typeof builders.distrusted === 'object' && Object.prototype.hasOwnProperty.call(builders.distrusted, tx.author)) {
      return { ok: false, code: 'publisher_distrusted' };
    }
    const cur = normalizeState(state);
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, code: 'invalid_publication' };
    // Bound on a group's encrypted `chronolog.publications.<group>` (config.contentGroup): every
    // file is that group's private content, named by its authored-content-v1 reference.
    const contentGroup = ctx.config && typeof ctx.config === 'object' && typeof ctx.config.contentGroup === 'string' ? ctx.config.contentGroup : null;

    if (input.action === 'configureBranch') {
      if (typeof input.branch !== 'string' || !BRANCH_NAME.test(input.branch)) return { ok: false, code: 'invalid_branch' };
      const existing = branchOwn(cur.branches, input.branch) || null;
      const isAdmin = ctx.can('administrator', tx.author);
      if (!isAdmin) {
        // A branch owner may update label/description only on an existing branch they own.
        if (!existing || !canWriteBranch(ctx, tx.author, existing.policy).ok) return { ok: false, code: 'admin_required' };
        const p = input.policy && typeof input.policy === 'object' ? input.policy : null;
        if (!p || Object.keys(p).some(k => k !== 'label' && k !== 'description')) return { ok: false, code: 'admin_required' };
        const merged = cleanBranchPolicy({ ...existing.policy, ...p });
        if (!merged) return { ok: false, code: 'invalid_branch_policy' };
        const branches = { ...cur.branches, [input.branch]: { ...existing, policy: merged } };
        return {
          ok: true,
          state: buildState(cur.defaultBranch, branches, cur.routes, cur.retained),
          events: [{ topic: '$publications.branch_configured', payload: { branch: input.branch } }],
        };
      }
      if (!existing && Object.keys(cur.branches).length >= MAX_BRANCHES) return { ok: false, code: 'too_many_branches' };
      const policy = cleanBranchPolicy(input.policy);
      if (!policy) return { ok: false, code: 'invalid_branch_policy' };
      const nextEntry = existing
        ? { ...existing, policy }
        : { name: input.branch, revision: 0, current: null, history: [], policy };
      const branches = { ...cur.branches, [input.branch]: nextEntry };
      return {
        ok: true,
        state: buildState(cur.defaultBranch, branches, cur.routes, cur.retained),
        events: [{ topic: '$publications.branch_configured', payload: { branch: input.branch } }],
      };
    }

    if (input.action === 'deleteBranch') {
      if (!ctx.can('administrator', tx.author)) return { ok: false, code: 'admin_required' };
      if (typeof input.branch !== 'string' || !BRANCH_NAME.test(input.branch)) return { ok: false, code: 'invalid_branch' };
      if (input.branch === cur.defaultBranch) return { ok: false, code: 'cannot_delete_default_branch' };
      if (!Object.prototype.hasOwnProperty.call(cur.branches, input.branch)) return { ok: false, code: 'branch_not_found' };
      const branches = {};
      for (const k of Object.keys(cur.branches)) if (k !== input.branch) branches[k] = cur.branches[k];
      const routes = {};
      for (const k of Object.keys(cur.routes)) if (cur.routes[k] !== input.branch) routes[k] = cur.routes[k];
      return {
        ok: true,
        state: buildState(cur.defaultBranch, branches, routes, cur.retained),
        events: [{ topic: '$publications.branch_deleted', payload: { branch: input.branch } }],
      };
    }

    if (input.action === 'setDefaultBranch') {
      if (!ctx.can('administrator', tx.author)) return { ok: false, code: 'admin_required' };
      if (typeof input.branch !== 'string' || !BRANCH_NAME.test(input.branch)) return { ok: false, code: 'invalid_branch' };
      if (!Object.prototype.hasOwnProperty.call(cur.branches, input.branch)) return { ok: false, code: 'branch_not_found' };
      return {
        ok: true,
        state: buildState(input.branch, cur.branches, cur.routes, cur.retained),
        events: [{ topic: '$publications.default_branch', payload: { branch: input.branch } }],
      };
    }

    if (input.action === 'setRoute' || input.action === 'deleteRoute') {
      if (!ctx.can('administrator', tx.author)) return { ok: false, code: 'admin_required' };
      if (typeof input.target !== 'string' || !ROUTE_TARGET.test(input.target)) return { ok: false, code: 'invalid_route_target' };
      if (input.action === 'deleteRoute') {
        const routes = {};
        for (const k of Object.keys(cur.routes)) if (k !== input.target) routes[k] = cur.routes[k];
        return {
          ok: true,
          state: buildState(cur.defaultBranch, cur.branches, routes, cur.retained),
          events: [{ topic: '$publications.route_updated', payload: { target: input.target, branch: null } }],
        };
      }
      if (typeof input.branch !== 'string' || !BRANCH_NAME.test(input.branch)) return { ok: false, code: 'invalid_branch' };
      if (!Object.prototype.hasOwnProperty.call(cur.branches, input.branch)) return { ok: false, code: 'branch_not_found' };
      if (!Object.prototype.hasOwnProperty.call(cur.routes, input.target) && Object.keys(cur.routes).length >= MAX_ROUTES) {
        return { ok: false, code: 'too_many_routes' };
      }
      const routes = { ...cur.routes, [input.target]: input.branch };
      return {
        ok: true,
        state: buildState(cur.defaultBranch, cur.branches, routes, cur.retained),
        events: [{ topic: '$publications.route_updated', payload: { target: input.target, branch: input.branch } }],
      };
    }

    if (input.action === 'retain') {
      // Opaque retention: a publisher names CAS roots (e.g. the ciphertext of a group's private
      // release) the host keeps with their closure. Bounded: RETAIN_KEYS keys, RETAIN_ROOTS roots
      // per set, the current set and RETAIN_SETS - 1 earlier ones per key; roots: null drops a key.
      if (contentGroup !== null) return { ok: false, code: 'retain_public_only' };
      if (!ctx.can('publisher', tx.author) && !ctx.can('administrator', tx.author)) return { ok: false, code: 'publisher_required' };
      if (typeof input.key !== 'string' || !HEX32.test(input.key)) return { ok: false, code: 'invalid_retain_key' };
      const retained = { ...cur.retained };
      if (input.roots === null) {
        delete retained[input.key];
      } else {
        if (!Array.isArray(input.roots) || input.roots.length > RETAIN_ROOTS) return { ok: false, code: 'invalid_retain_roots' };
        const roots = [];
        const seen = new Set();
        for (const r of input.roots) {
          if (typeof r !== 'string' || !HEX32.test(r)) return { ok: false, code: 'invalid_retain_roots' };
          if (!seen.has(r)) { seen.add(r); roots.push(r); }
        }
        roots.sort();
        const prev = Object.prototype.hasOwnProperty.call(retained, input.key) ? retained[input.key] : null;
        if (!prev && Object.keys(retained).length >= RETAIN_KEYS) return { ok: false, code: 'too_many_retain_keys' };
        const sets = (prev && Array.isArray(prev.sets) ? prev.sets : []).concat([roots]).slice(-RETAIN_SETS);
        const release = input.release;
        if (release !== undefined && (!release || typeof release !== 'object' || Object.keys(release).sort().join(',') !== 'epoch,group,id' ||
            !HEX32.test(release.id || '') || !Number.isSafeInteger(release.epoch) || release.epoch < 0 ||
            (release.group !== 'default' && !HEX32.test(release.group || '')) ||
            !ctx.query('$keys', {kind:'releaseKeyAvailable', ...release}))) return {ok:false, code:'release_epoch_changed'};
        retained[input.key] = { sets, ...(release ? {release} : {}) };
      }
      return {
        ok: true,
        state: buildState(cur.defaultBranch, cur.branches, cur.routes, retained),
        events: [{ topic: '$publications.retained', payload: { key: input.key, roots: input.roots === null ? 0 : input.roots.length } }],
      };
    }

    const branch = input.branch === undefined ? cur.defaultBranch : input.branch;
    if (typeof branch !== 'string' || !BRANCH_NAME.test(branch)) return { ok: false, code: 'invalid_branch' };
    const existing = branchOwn(cur.branches, branch) || null;
    if (!existing && Object.keys(cur.branches).length >= MAX_BRANCHES) return { ok: false, code: 'too_many_branches' };
    const branchEntry = existing || { name: branch, revision: 0, current: null, history: [], policy: defaultBranchPolicy('shared') };
    const auth = canWriteBranch(ctx, tx.author, branchEntry.policy);
    if (!auth.ok) return auth;
    const maxHistory = branch === cur.defaultBranch ? MAX_HISTORY_DEFAULT : MAX_HISTORY_BRANCH;

    if (input.action === 'rollback') {
      const hist = Array.isArray(branchEntry.history) ? branchEntry.history : [];
      const target = input.opId !== undefined
        ? hist.find(r => r.opId === input.opId)
        : Number.isSafeInteger(input.revision)
          ? hist.find(r => r.revision === input.revision)
          : null;
      if (!target || !Array.isArray(target.files)) return { ok: false, code: 'publication_not_found' };
      const revision = branchEntry.revision + 1;
      const release = {
        revision,
        branch,
        opId: tx.opId,
        author: tx.author,
        timestampMs: tx.authorTimestampMs,
        entry: target.entry,
        files: target.files,
        ...(typeof target.treeRoot === 'string' ? { treeRoot: target.treeRoot } : {}),
        ...(typeof target.derivation === 'string' ? { derivation: target.derivation, claim: target.claim } : {}),
        rollbackOf: target.revision,
      };
      const history = hist.concat([release]).slice(-maxHistory);
      const branches = { ...cur.branches, [branch]: { ...branchEntry, revision, current: release, history } };
      return {
        ok: true,
        state: buildState(cur.defaultBranch, branches, cur.routes, cur.retained),
        events: [{ topic: '$publications.published', payload: { branch, revision, opId: tx.opId, rollbackOf: target.revision } }],
      };
    }

    if (input.action !== 'publish' || typeof input.entry !== 'string' || !Array.isArray(input.files) || input.files.length === 0) {
      return { ok: false, code: 'invalid_publication' };
    }
    if (input.expectedRevision !== undefined && input.expectedRevision !== branchEntry.revision) {
      return { ok: false, code: 'publication_revision_conflict' };
    }
    // Every release names its files' chronolog-tree/v1: peers address, retain and recover the
    // files through it, so a release without one could never be recovered once a host drops it.
    if (input.treeRoot === undefined) return { ok: false, code: 'publication_tree_root_required' };
    if (typeof input.treeRoot !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/.test(input.treeRoot)) {
      return { ok: false, code: 'invalid_publication_tree_root' };
    }
    const provenance = checkProvenance(input, tx, builders);
    if (provenance !== null) return provenance;
    const rv = builders.requireVerifiable && typeof builders.requireVerifiable === 'object' ? builders.requireVerifiable : {};
    if (rv.publications === true) {
      if (input.derivation === undefined) return { ok: false, code: 'publication_derivation_required' };
      if (!derivationVerifiable(input.derivation)) return { ok: false, code: 'publication_derivation_not_verifiable' };
    }
    // A group-private release follows the same host routing policy as a public release.
    const publicBinding = contentGroup === null ? null : ctx.topic('$reducers')?.topics?.$publications;
    const reservedRoots = (contentGroup === null ? ctx.config : publicBinding?.config)?.reservedPathRoots ?? [];
    if (!Array.isArray(reservedRoots) || reservedRoots.some(rule => typeof rule !== 'string' || !rule.length || rule.includes('/') || rule.slice(0, -1).includes('*'))) {
      return { ok: false, code: 'invalid_publication_path_policy' };
    }
    const files = [];
    const seenPaths = new Set();
    for (const f of input.files) {
      if (!f || !validPublicationPath(f.path, reservedRoots) || seenPaths.has(f.path) || !HEX32.test(f.hash || '') || !Number.isSafeInteger(f.size) || f.size < 0 || typeof f.type !== 'string' || f.type.length === 0) {
        return { ok: false, code: 'invalid_publication_file' };
      }
      seenPaths.add(f.path);
      if (contentGroup === null) {
        if (f.content !== undefined) return { ok: false, code: 'invalid_publication_file' };
        files.push({ path: f.path, hash: f.hash, size: f.size, type: f.type });
        continue;
      }
      const c = f.content;
      if (!c || typeof c !== 'object' || Array.isArray(c) || c.profile !== 'authored-content-v1' || !HEX32.test(c.applicationId || '') ||
          !HEX32.test(c.releaseKey || '') || !HEX32.test(c.id || '') || !Number.isSafeInteger(c.epoch) || c.epoch < 0 || c.bytes !== f.size ||
          typeof c.mediaType !== 'string' || c.mediaType.length === 0 || c.mediaType.length > 256 ||
          (c.group !== undefined && !HEX32.test(c.group || '')) ||
          Object.keys(c).some(k => !CONTENT_REF_KEYS.has(k))) {
        return { ok: false, code: 'invalid_publication_file' };
      }
      if ((c.group === undefined ? 'default' : c.group) !== contentGroup) return { ok: false, code: 'publication_content_group_mismatch' };
      files.push({ path: f.path, hash: f.hash, size: f.size, type: f.type, content: { ...c } });
    }
    if (!files.some(f => f.path === input.entry)) return { ok: false, code: 'publication_entry_missing' };
    const revision = branchEntry.revision + 1;
    const release = {
      revision,
      branch,
      opId: tx.opId,
      author: tx.author,
      timestampMs: tx.authorTimestampMs,
      entry: input.entry,
      files,
      treeRoot: input.treeRoot,
      ...(typeof input.derivation === 'string' ? { derivation: input.derivation, claim: input.claim } : {}),
    };
    const history = (Array.isArray(branchEntry.history) ? branchEntry.history : []).concat([release]).slice(-maxHistory);
    const branches = { ...cur.branches, [branch]: { ...branchEntry, revision, current: release, history } };
    return {
      ok: true,
      state: buildState(cur.defaultBranch, branches, cur.routes, cur.retained),
      events: [{ topic: '$publications.published', payload: { branch, revision, opId: tx.opId } }],
    };
  },
  query(state, input, ctx) {
    const cur = normalizeState(state);
    if (input && typeof input === 'object') {
      if (input.kind === 'retainedReleaseKeys') {
        return Object.values(cur.retained).map(r => r.release).filter(r => r && r.group === input.group);
      }
      if (input.kind === 'canRead') {
        if (typeof input.branch !== 'string') return { allowed: false, hidden: true };
        return evaluateBranchRead(cur, input.branch, input.principal, branchAdmissionOf(ctx));
      }
      if (input.kind === 'resolveBranch') {
        return resolveBranchForPrincipal(cur, input.principal, branchAdmissionOf(ctx), Array.isArray(input.availableBranches) ? input.availableBranches : null);
      }
      if (input.kind === 'branches') {
        const list = Object.keys(cur.branches).sort().map(name => {
          const b = cur.branches[name];
          return { name: b.name, revision: b.revision, current: b.current, policy: b.policy };
        });
        return { defaultBranch: cur.defaultBranch, branches: list, routes: cur.routes };
      }
      if (typeof input.opId === 'string') {
        const branchNames = typeof input.branch === 'string' ? [input.branch] : [cur.defaultBranch, ...Object.keys(cur.branches).filter(n => n !== cur.defaultBranch)];
        for (const name of branchNames) {
          const b = branchOwn(cur.branches, name);
          if (!b) continue;
          if (b.current && b.current.opId === input.opId) return b.current;
          const found = (Array.isArray(b.history) ? b.history : []).find(r => r.opId === input.opId);
          if (found) return found;
        }
        return null;
      }
      const targetName = typeof input.branch === 'string' ? input.branch : cur.defaultBranch;
      const entry = branchOwn(cur.branches, targetName) || null;
      const hist = entry && Array.isArray(entry.history) ? entry.history : [];
      if (Number.isSafeInteger(input.revision)) {
        if (entry && entry.current && entry.current.revision === input.revision) return entry.current;
        return hist.find(r => r.revision === input.revision) || null;
      }
      if (input.history === true) return hist;
      if (typeof input.branch === 'string') {
        return entry
          ? { defaultBranch: cur.defaultBranch, branch: targetName, revision: entry.revision, current: entry.current, history: hist, policy: entry.policy }
          : { defaultBranch: cur.defaultBranch, branch: targetName, revision: 0, current: null, history: [], policy: null };
      }
    }
    return stateView(cur);
  },
};

