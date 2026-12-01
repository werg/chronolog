import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import {
  computeCasHash,
  putPackageDag,
  type ChronologBuiltinName,
  type ContentAddressedStore,
} from '@chronolog/records'
import { STD_CRDT_SOURCE } from './std/crdt.js'
import { STD_TEXT_SOURCE } from './std/text.js'
import { STD_LEDGER_SOURCE } from './std/ledger.js'
import { STD_WORKFLOW_SOURCE } from './std/workflow.js'
import { STD_FS_SOURCE } from './std/fs.js'
import { STD_SOURCE_SOURCE } from './std/source.js'
import { BRANCH_POLICY_JS, BRANCH_READ_AND_ROUTING_JS } from './std/branch-policy.js'
import { STD_MOUNTS_SOURCE } from './std/mounts.js'
import { STD_BUILDERS_SOURCE } from './std/builders.js'
import { DRV_NODE_JS } from './std/drv-node.js'
import { STD_REGISTRY_SOURCE } from './std/registry.js'
import { STD_ADMISSION_SOURCE } from './std/admission.js'
import { STD_BRANCHES_SOURCE } from './std/branches.js'
import { STD_SEALS_SOURCE } from './std/seals.js'
import { STD_REDUCER_SOURCE } from './std/reducer.js'
import { STD_KEYBOX_SOURCE } from './std/keybox.js'
import { STD_GROUPS_SOURCE } from './std/groups.js'
import {
  STD_GUARDS_SOURCE,
  STD_QUOTAS_SOURCE,
  STD_QUEUE_SOURCE,
  STD_VOTES_SOURCE,
  STD_SCHEMA_SOURCE,
  STD_AUDIT_SOURCE,
} from './std-stdlib-extra.js'

export {
  STD_CRDT_SOURCE,
  STD_TEXT_SOURCE,
  STD_LEDGER_SOURCE,
  STD_WORKFLOW_SOURCE,
  STD_FS_SOURCE,
  STD_SOURCE_SOURCE,
  STD_MOUNTS_SOURCE,
  STD_BUILDERS_SOURCE,
  STD_REGISTRY_SOURCE,
  STD_ADMISSION_SOURCE,
  STD_BRANCHES_SOURCE,
  STD_SEALS_SOURCE,
  STD_REDUCER_SOURCE,
  STD_GROUPS_SOURCE,
  STD_KEYBOX_SOURCE,
  STD_GUARDS_SOURCE,
  STD_QUOTAS_SOURCE,
  STD_QUEUE_SOURCE,
  STD_VOTES_SOURCE,
  STD_SCHEMA_SOURCE,
  STD_AUDIT_SOURCE,
}

export const STD_PUBLICATIONS_SOURCE = `
import { verifyEd25519, canonicalJson } from 'chronolog:crypto';
import { get as casGet } from 'chronolog:cas';
const HEX32 = /^[0-9a-f]{64}$/;
const HEX64 = /^[0-9a-f]{128}$/;
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
const BRANCH_NAME = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const ROUTE_TARGET = /^(?:account:[A-Za-z0-9_.:-]{1,128}|pk:[0-9a-f]{64}|invite:[0-9a-f]{32}|link:[A-Za-z0-9_.:-]{1,128})$/;
const SCOPE_NAME = /^[a-zA-Z0-9_.:-]{1,128}$/;
const OPAQUE_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
// An org group a host attests (e.g. \`github-team:acme/infra\`, \`google-domain:acme.com\`); lowercase.
const GROUP_ID = /^[a-z0-9][a-z0-9_.:/-]{0,191}$/;
const FORMAT_V2 = 'chronolog-publications/v2';
const MAX_BRANCHES = 64;
const MAX_ROUTES = 512;
const MAX_HISTORY_DEFAULT = 128;
const MAX_HISTORY_BRANCH = 32;

function buildersPolicy(ctx) {
  const b = ctx.topic('$builders');
  return b && typeof b === 'object' && !Array.isArray(b) ? b : {};
}

${DRV_NODE_JS}

/**
 * A release built from source names its derivation (source commit tree -> published tree) and
 * carries the publication claim: a chronolog-attestation/v1 \`publication\` claim binding
 * derivation -> treeRoot, signed by the publisher or a \`$builders\` builder. Anyone who re-derives
 * can challenge it in \`$builders\`.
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
  if (typeof c.signer !== 'string' || !HEX32.test(c.signer) || typeof c.signature !== 'string' || !HEX64.test(c.signature) ||
      !verifyEd25519(c.signer, 'chronolog/attestation/v1:' + canonicalJson(p), c.signature)) {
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
      if (typeof raw.owner.publicKey !== 'string' || !HEX32.test(raw.owner.publicKey)) return null;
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
  const wKeys = cleanStringList(wIn.keys, HEX32, 64);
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
  const rKeys = cleanStringList(rIn.keys, HEX32, 128);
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

${BRANCH_POLICY_JS}
${BRANCH_READ_AND_ROUTING_JS}
const isPublisher = (ctx, author) => ctx.can('publisher', author);
function canWriteBranch(ctx, author, policy) {
  return branchWriteAllowed(ctx, author, policy || defaultBranchPolicy('shared'), isPublisher);
}

/**
 * The stored state: \`{ format, defaultBranch, branches: { [name]: { name, revision, current,
 * history, policy } }, routes }\`. Each release lives once, under its branch; \`query\` derives the
 * default branch's \`revision\` / \`current\` / \`history\` view from it.
 */
function normalizeState(state) {
  if (state && typeof state === 'object' && state.format === FORMAT_V2 && state.branches && typeof state.branches === 'object' && !Array.isArray(state.branches)) {
    const defaultBranch = typeof state.defaultBranch === 'string' && BRANCH_NAME.test(state.defaultBranch) ? state.defaultBranch : 'main';
    const routes = state.routes && typeof state.routes === 'object' && !Array.isArray(state.routes) ? state.routes : {};
    return { defaultBranch, branches: state.branches, routes };
  }
  return { defaultBranch: 'main', branches: {}, routes: {} };
}

function buildState(defaultBranch, branches, routes) {
  return { format: FORMAT_V2, defaultBranch, branches, routes };
}

/** The default branch's release view over the whole state (what \`query()\` answers). */
function stateView(cur) {
  const def = cur.branches[cur.defaultBranch] || null;
  return {
    format: FORMAT_V2,
    defaultBranch: cur.defaultBranch,
    revision: def ? def.revision : 0,
    current: def ? def.current : null,
    history: def && Array.isArray(def.history) ? def.history : [],
    branches: cur.branches,
    routes: cur.routes,
  };
}

function validPublicationPath(path) {
  if (typeof path !== 'string' || path.length === 0 || path.length > 512 || path.startsWith('/')) return false;
  for (let i = 0; i < path.length; i++) {
    const code = path.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || code === 0x5c) return false;
  }
  const parts = path.split('/');
  if (parts[0] === '_tendril' || parts[0] === '_publications' || parts[0].startsWith('~')) return false;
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

    if (input.action === 'configureBranch') {
      if (typeof input.branch !== 'string' || !BRANCH_NAME.test(input.branch)) return { ok: false, code: 'invalid_branch' };
      const existing = cur.branches[input.branch] || null;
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
          state: buildState(cur.defaultBranch, branches, cur.routes),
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
        state: buildState(cur.defaultBranch, branches, cur.routes),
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
        state: buildState(cur.defaultBranch, branches, routes),
        events: [{ topic: '$publications.branch_deleted', payload: { branch: input.branch } }],
      };
    }

    if (input.action === 'setDefaultBranch') {
      if (!ctx.can('administrator', tx.author)) return { ok: false, code: 'admin_required' };
      if (typeof input.branch !== 'string' || !BRANCH_NAME.test(input.branch)) return { ok: false, code: 'invalid_branch' };
      if (!Object.prototype.hasOwnProperty.call(cur.branches, input.branch)) return { ok: false, code: 'branch_not_found' };
      return {
        ok: true,
        state: buildState(input.branch, cur.branches, cur.routes),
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
          state: buildState(cur.defaultBranch, cur.branches, routes),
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
        state: buildState(cur.defaultBranch, cur.branches, routes),
        events: [{ topic: '$publications.route_updated', payload: { target: input.target, branch: input.branch } }],
      };
    }

    const branch = input.branch === undefined ? cur.defaultBranch : input.branch;
    if (typeof branch !== 'string' || !BRANCH_NAME.test(branch)) return { ok: false, code: 'invalid_branch' };
    const existing = cur.branches[branch] || null;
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
        state: buildState(cur.defaultBranch, branches, cur.routes),
        events: [{ topic: '$publications.published', payload: { branch, revision, opId: tx.opId, rollbackOf: target.revision } }],
      };
    }

    if (input.action !== 'publish' || typeof input.entry !== 'string' || !Array.isArray(input.files) || input.files.length === 0) {
      return { ok: false, code: 'invalid_publication' };
    }
    if (input.expectedRevision !== undefined && input.expectedRevision !== branchEntry.revision) {
      return { ok: false, code: 'publication_revision_conflict' };
    }
    if (input.treeRoot !== undefined && (typeof input.treeRoot !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/.test(input.treeRoot))) {
      return { ok: false, code: 'invalid_publication_tree_root' };
    }
    const provenance = checkProvenance(input, tx, builders);
    if (provenance !== null) return provenance;
    const rv = builders.requireVerifiable && typeof builders.requireVerifiable === 'object' ? builders.requireVerifiable : {};
    if (rv.publications === true) {
      if (input.derivation === undefined) return { ok: false, code: 'publication_derivation_required' };
      if (!derivationVerifiable(input.derivation)) return { ok: false, code: 'publication_derivation_not_verifiable' };
    }
    const files = [];
    const seenPaths = new Set();
    for (const f of input.files) {
      if (!f || !validPublicationPath(f.path) || seenPaths.has(f.path) || !HEX32.test(f.hash || '') || !Number.isSafeInteger(f.size) || f.size < 0 || typeof f.type !== 'string' || f.type.length === 0) {
        return { ok: false, code: 'invalid_publication_file' };
      }
      seenPaths.add(f.path);
      files.push({ path: f.path, hash: f.hash, size: f.size, type: f.type });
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
      ...(typeof input.treeRoot === 'string' ? { treeRoot: input.treeRoot } : {}),
      ...(typeof input.derivation === 'string' ? { derivation: input.derivation, claim: input.claim } : {}),
    };
    const history = (Array.isArray(branchEntry.history) ? branchEntry.history : []).concat([release]).slice(-maxHistory);
    const branches = { ...cur.branches, [branch]: { ...branchEntry, revision, current: release, history } };
    return {
      ok: true,
      state: buildState(cur.defaultBranch, branches, cur.routes),
      events: [{ topic: '$publications.published', payload: { branch, revision, opId: tx.opId } }],
    };
  },
  query(state, input, ctx) {
    const cur = normalizeState(state);
    if (input && typeof input === 'object') {
      if (input.kind === 'canRead') {
        if (typeof input.branch !== 'string') return { allowed: false, hidden: true };
        return branchReadAllowed(ctx, cur.branches, input.branch, input.principal);
      }
      if (input.kind === 'resolveBranch') {
        return branchResolveForPrincipal(ctx, cur, input.principal, input.availableBranches);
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

const PRIV_PUB_HEX32 = /^[0-9a-f]{64}$/;
const PRIV_PUB_NONCE = /^[0-9a-f]{24}$/;
const PRIV_PUB_BRANCH = /^[a-z0-9][a-z0-9_-]{0,47}$/;

function normalizePrivPubState(state) {
  const s = state && typeof state === 'object' && !Array.isArray(state) ? state : {};
  const defaultBranch = typeof s.defaultBranch === 'string' && PRIV_PUB_BRANCH.test(s.defaultBranch) ? s.defaultBranch : 'main';
  const branches = s.branches && typeof s.branches === 'object' && !Array.isArray(s.branches) ? { ...s.branches } : {};
  const routes = s.routes && typeof s.routes === 'object' && !Array.isArray(s.routes) ? { ...s.routes } : {};
  return { format: 'tendriller-private-publications/v1', defaultBranch, branches, routes };
}

function validEncBlobMeta(b) {
  return Boolean(
    b && typeof b === 'object' && !Array.isArray(b)
    && typeof b.cipherHash === 'string' && PRIV_PUB_HEX32.test(b.cipherHash)
    && typeof b.cipherSize === 'number' && Number.isSafeInteger(b.cipherSize) && b.cipherSize > 0
    && typeof b.nonce === 'string' && PRIV_PUB_NONCE.test(b.nonce)
    && typeof b.epoch === 'number' && Number.isSafeInteger(b.epoch) && b.epoch >= 0
    && typeof b.group === 'string' && (b.group === 'default' || PRIV_PUB_HEX32.test(b.group))
  );
}

/**
 * Encrypted publication & branch manifest reducer for chronolog.publications.<group>.
 * Stores encrypted app bundle metadata, per-file plaintext SHA-256 verification digests,
 * encrypted static content blobs, and encrypted per-participant branch routes inside the
 * group's encrypted partition so the host never sees private branch names, UI files, or params.
 */
export const privatePublications = {
  reduce(state, tx, ctx) {
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, code: 'invalid_input' };
    const cur = normalizePrivPubState(state);
    const maxHistory = 16;

    if (input.action === 'setDefaultBranch') {
      if (!ctx.can('administrator')) return { ok: false, code: 'admin_required' };
      if (typeof input.branch !== 'string' || !PRIV_PUB_BRANCH.test(input.branch)) return { ok: false, code: 'invalid_branch' };
      return {
        ok: true,
        state: { ...cur, defaultBranch: input.branch },
        events: [{ topic: 'private_publications.default_branch', payload: { branch: input.branch } }],
      };
    }

    if (input.action === 'setRoute' || input.action === 'clearRoute') {
      if (!ctx.can('administrator')) return { ok: false, code: 'admin_required' };
      if (typeof input.subject !== 'string' || input.subject.length === 0 || input.subject.length > 160) return { ok: false, code: 'invalid_route' };
      const routes = { ...cur.routes };
      if (input.action === 'clearRoute') {
        delete routes[input.subject];
      } else {
        if (typeof input.branch !== 'string' || !PRIV_PUB_BRANCH.test(input.branch)) return { ok: false, code: 'invalid_branch' };
        routes[input.subject] = input.branch;
      }
      return {
        ok: true,
        state: { ...cur, routes },
        events: [{ topic: 'private_publications.route', payload: { subject: input.subject, branch: input.action === 'clearRoute' ? null : input.branch } }],
      };
    }

    if (input.action === 'deleteBranch') {
      if (!ctx.can('administrator')) return { ok: false, code: 'admin_required' };
      if (typeof input.branch !== 'string' || !PRIV_PUB_BRANCH.test(input.branch)) return { ok: false, code: 'invalid_branch' };
      if (input.branch === cur.defaultBranch) return { ok: false, code: 'cannot_delete_default_branch' };
      const branches = { ...cur.branches };
      delete branches[input.branch];
      return {
        ok: true,
        state: { ...cur, branches },
        events: [{ topic: 'private_publications.branch_deleted', payload: { branch: input.branch } }],
      };
    }

    if (input.action !== 'publish') return { ok: false, code: 'unknown_action' };
    if (!ctx.can('publisher') && !ctx.can('administrator')) return { ok: false, code: 'publisher_required' };

    const branch = input.branch === undefined ? cur.defaultBranch : input.branch;
    if (typeof branch !== 'string' || !PRIV_PUB_BRANCH.test(branch)) return { ok: false, code: 'invalid_branch' };
    const prev = Object.prototype.hasOwnProperty.call(cur.branches, branch) ? cur.branches[branch] : null;
    const prevRev = prev && Number.isSafeInteger(prev.revision) ? prev.revision : 0;
    if (input.expectedRevision !== undefined && input.expectedRevision !== prevRev) {
      return { ok: false, code: 'revision_conflict' };
    }

    const rel = input.release;
    if (!rel || typeof rel !== 'object' || Array.isArray(rel)) return { ok: false, code: 'invalid_release' };
    if (rel.format !== 'tendriller-encrypted-release/v1') return { ok: false, code: 'invalid_release' };
    if (typeof rel.entry !== 'string' || rel.entry.length === 0 || rel.entry.length > 256) return { ok: false, code: 'invalid_release' };
    if (!validEncBlobMeta(rel.bundle) || typeof rel.bundle.plainRootHash !== 'string' || !PRIV_PUB_HEX32.test(rel.bundle.plainRootHash)) {
      return { ok: false, code: 'invalid_release' };
    }
    if (!Array.isArray(rel.files) || rel.files.length === 0 || rel.files.length > 512) return { ok: false, code: 'invalid_release' };
    const cleanFiles = [];
    for (const f of rel.files) {
      if (!f || typeof f !== 'object' || typeof f.path !== 'string' || f.path.length === 0 || f.path.length > 256
        || typeof f.sha256 !== 'string' || !PRIV_PUB_HEX32.test(f.sha256)
        || typeof f.size !== 'number' || !Number.isSafeInteger(f.size) || f.size < 0
        || typeof f.type !== 'string' || f.type.length === 0) {
        return { ok: false, code: 'invalid_release' };
      }
      cleanFiles.push({ path: f.path, sha256: f.sha256, size: f.size, type: f.type });
    }
    const cleanBlobs = {};
    if (rel.blobs !== undefined) {
      if (!rel.blobs || typeof rel.blobs !== 'object' || Array.isArray(rel.blobs)) return { ok: false, code: 'invalid_release' };
      for (const [bp, bm] of Object.entries(rel.blobs)) {
        if (typeof bp !== 'string' || bp.length === 0 || bp.length > 256 || !validEncBlobMeta(bm)
          || typeof bm.plainHash !== 'string' || !PRIV_PUB_HEX32.test(bm.plainHash)
          || typeof bm.plainSize !== 'number' || !Number.isSafeInteger(bm.plainSize) || bm.plainSize < 0
          || typeof bm.type !== 'string' || bm.type.length === 0) {
          return { ok: false, code: 'invalid_release' };
        }
        cleanBlobs[bp] = {
          cipherHash: bm.cipherHash,
          cipherSize: bm.cipherSize,
          plainHash: bm.plainHash,
          plainSize: bm.plainSize,
          type: bm.type,
          nonce: bm.nonce,
          epoch: bm.epoch,
          group: bm.group,
        };
      }
    }
    const cleanCss = Array.isArray(rel.css) ? rel.css.filter(c => typeof c === 'string' && c.length > 0 && c.length <= 256) : [];
    const normalizedRelease = {
      format: 'tendriller-encrypted-release/v1',
      entry: rel.entry,
      ...(cleanCss.length > 0 ? { css: cleanCss } : {}),
      ...(rel.params !== undefined && rel.params !== null && typeof rel.params === 'object' && !Array.isArray(rel.params) ? { params: rel.params } : {}),
      bundle: {
        cipherHash: rel.bundle.cipherHash,
        cipherSize: rel.bundle.cipherSize,
        plainRootHash: rel.bundle.plainRootHash,
        nonce: rel.bundle.nonce,
        epoch: rel.bundle.epoch,
        group: rel.bundle.group,
      },
      files: cleanFiles,
      ...(Object.keys(cleanBlobs).length > 0 ? { blobs: cleanBlobs } : {}),
      ...(typeof rel.commitSha === 'string' ? { commitSha: rel.commitSha } : {}),
      ...(typeof rel.message === 'string' ? { message: rel.message } : {}),
    };
    const revision = prevRev + 1;
    const record = {
      opId: tx.opId,
      author: tx.author,
      authorTimestampMs: tx.authorTimestampMs,
      branch,
      revision,
      release: normalizedRelease,
    };
    const history = (prev && Array.isArray(prev.history) ? prev.history : []).concat([record]).slice(-maxHistory);
    const branches = { ...cur.branches, [branch]: { name: branch, revision, current: record, history } };
    return {
      ok: true,
      state: { ...cur, branches },
      events: [{ topic: 'private_publications.published', payload: { branch, revision, opId: tx.opId } }],
    };
  },
  query(state, input) {
    const cur = normalizePrivPubState(state);
    if (input && typeof input === 'object') {
      if (input.kind === 'branches') {
        const list = Object.keys(cur.branches).sort().map(name => {
          const b = cur.branches[name];
          return { name: b.name, revision: b.revision, current: b.current };
        });
        return { defaultBranch: cur.defaultBranch, branches: list, routes: cur.routes };
      }
      if (typeof input.opId === 'string') {
        for (const name of Object.keys(cur.branches)) {
          const b = cur.branches[name];
          if (b && b.current && b.current.opId === input.opId) return b.current;
          const found = (b && Array.isArray(b.history) ? b.history : []).find(r => r.opId === input.opId);
          if (found) return found;
        }
        return null;
      }
      const target = typeof input.branch === 'string' ? input.branch : cur.defaultBranch;
      const b = Object.prototype.hasOwnProperty.call(cur.branches, target) ? cur.branches[target] : null;
      if (input.history === true) return b && Array.isArray(b.history) ? b.history : [];
      if (typeof input.branch === 'string') {
        return b
          ? { defaultBranch: cur.defaultBranch, branch: target, revision: b.revision, current: b.current, history: b.history }
          : { defaultBranch: cur.defaultBranch, branch: target, revision: 0, current: null, history: [] };
      }
    }
    const def = Object.prototype.hasOwnProperty.call(cur.branches, cur.defaultBranch) ? cur.branches[cur.defaultBranch] : null;
    return {
      format: cur.format,
      defaultBranch: cur.defaultBranch,
      revision: def ? def.revision : 0,
      current: def ? def.current : null,
      branches: cur.branches,
      routes: cur.routes,
    };
  },
};
`.trimStart()

export const STD_RLS_SOURCE = `
function quoteIdent(name) {
  if (typeof name !== 'string' || !/^[A-Za-z][A-Za-z0-9_]*$/.test(name) || name.startsWith('_rls_') || name.startsWith('sqlite_')) {
    throw new Error('RLS_INVALID_IDENTIFIER:' + String(name));
  }
  return '"' + name + '"';
}

/**
 * Install Postgres-style write RLS triggers on tables inside a chronolog:sqlite database.
 * Each predicate is validated via db.validateExpr() (SQLite mode:'readonly', zero trailing tokens)
 * before wrapping in a BEFORE INSERT/UPDATE/DELETE trigger with RAISE(ABORT, ...).
 */
export function applyRls(db, policies) {
  if (!policies || typeof policies !== 'object') throw new Error('RLS_POLICIES_INVALID');
  const ops = [
    ['insert', 'INSERT'],
    ['update', 'UPDATE'],
    ['delete', 'DELETE'],
  ];
  for (const [table, rule] of Object.entries(policies)) {
    const qTable = quoteIdent(table);
    for (const [key, sqlOp] of ops) {
      const trigName = '_rls_' + table + '_' + key;
      db.exec('DROP TRIGGER IF EXISTS ' + '"' + trigName + '"', [], { mode: 'admin' });
      const expr = rule && rule[key];
      if (expr === undefined || expr === null) continue;
      if (typeof expr !== 'string' || expr.trim().length === 0) throw new Error('RLS_EXPR_INVALID');
      // Validate pure single read-only SQL expression using SQLite's own parser in mode:'readonly'
      db.validateExpr(table, sqlOp, expr);
      const triggerSql =
        'CREATE TRIGGER "' + trigName + '" BEFORE ' + sqlOp + ' ON ' + qTable +
        " BEGIN SELECT CASE WHEN NOT (" + expr + ") THEN RAISE(ABORT, 'rls_denied:" + table + ":" + key + "') END; END";
      db.exec(triggerSql, [], { mode: 'admin' });
    }
  }
}

export function ensureTableOwners(db) {
  db.exec(
    'CREATE TABLE IF NOT EXISTS _rls_table_owners (name TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL)',
    [],
    { mode: 'admin' },
  );
}

export function getOwnedTables(db, owner) {
  ensureTableOwners(db);
  const res = db.query('SELECT name FROM _rls_table_owners WHERE owner = ? ORDER BY name', [owner]);
  return res.rows.map(r => r[0]);
}

export function recordTableOwners(db, createdTables, droppedTables, owner) {
  ensureTableOwners(db);
  for (const name of createdTables || []) {
    db.exec('INSERT OR IGNORE INTO _rls_table_owners (name, owner) VALUES (?, ?)', [name, owner], { mode: 'admin' });
  }
  for (const name of droppedTables || []) {
    db.exec('DELETE FROM _rls_table_owners WHERE name = ?', [name], { mode: 'admin' });
  }
}

/**
 * Install automatic row-version stamping triggers on tables that have '_last_op_id TEXT'
 * (and optional '_updated_at INTEGER') columns. Powers 1-line 'based_on_row' optimistic concurrency.
 */
export function stampRowOp(db, tables, options = {}) {
  const list = Array.isArray(tables) ? tables : [tables];
  const withUpdatedAt = options && options.updatedAt === true;
  for (const table of list) {
    const qTable = quoteIdent(table);
    const insName = '_rls_stamp_' + table + '_ins';
    const updName = '_rls_stamp_' + table + '_upd';
    db.exec('DROP TRIGGER IF EXISTS "' + insName + '"', [], { mode: 'admin' });
    db.exec('DROP TRIGGER IF EXISTS "' + updName + '"', [], { mode: 'admin' });
    const setClause = withUpdatedAt
      ? '_last_op_id = op_id(), _updated_at = op_time()'
      : '_last_op_id = op_id()';
    db.exec(
      'CREATE TRIGGER "' + insName + '" AFTER INSERT ON ' + qTable +
      ' WHEN NEW._last_op_id IS NOT op_id() BEGIN UPDATE ' + qTable +
      ' SET ' + setClause + ' WHERE rowid = NEW.rowid; END',
      [],
      { mode: 'admin' },
    );
    db.exec(
      'CREATE TRIGGER "' + updName + '" AFTER UPDATE ON ' + qTable +
      ' WHEN NEW._last_op_id IS NOT op_id() BEGIN UPDATE ' + qTable +
      ' SET ' + setClause + ' WHERE rowid = NEW.rowid; END',
      [],
      { mode: 'admin' },
    );
    db.exec(
      'UPDATE ' + qTable + ' SET ' + setClause + ' WHERE _last_op_id IS NULL',
      [],
      { mode: 'admin' },
    );
  }
}

export function ensureConflictsTable(db) {
  db.exec(
    'CREATE TABLE IF NOT EXISTS _chronolog_conflicts (' +
    'op_id TEXT PRIMARY KEY NOT NULL, ' +
    'author TEXT NOT NULL, ' +
    'author_time INTEGER NOT NULL, ' +
    'code TEXT NOT NULL, ' +
    'detail TEXT, ' +
    'payload_json TEXT NOT NULL, ' +
    'resolved INTEGER NOT NULL DEFAULT 0, ' +
    'resolution TEXT' +
    ')',
    [],
    { mode: 'admin' },
  );
}

export function recordConflict(db, tx, failure) {
  ensureConflictsTable(db);
  db.exec(
    'INSERT OR REPLACE INTO _chronolog_conflicts (op_id, author, author_time, code, detail, payload_json, resolved, resolution) VALUES (?, ?, ?, ?, ?, ?, 0, NULL)',
    [
      String(tx.opId),
      String(tx.author),
      Number(tx.authorTimestampMs || 0),
      String((failure && failure.code) || 'assumption:failed'),
      failure && failure.detail ? String(failure.detail) : null,
      JSON.stringify(tx.payload === undefined ? null : tx.payload),
    ],
    { mode: 'admin' },
  );
}

export function ensureAuditTable(db) {
  db.exec(
    'CREATE TABLE IF NOT EXISTS _chronolog_audit (' +
    'seq INTEGER PRIMARY KEY AUTOINCREMENT, ' +
    'table_name TEXT NOT NULL, ' +
    'row_rowid INTEGER NOT NULL, ' +
    'action TEXT NOT NULL, ' +
    'actor TEXT NOT NULL, ' +
    'op_id TEXT NOT NULL, ' +
    'op_time INTEGER NOT NULL, ' +
    'before_json TEXT, ' +
    'after_json TEXT' +
    ')',
    [],
    { mode: 'admin' },
  );
}

/**
 * Install deterministic AFTER INSERT/UPDATE/DELETE audit triggers on tables, recording
 * actor(), op_id(), op_time(), and JSON row snapshots into _chronolog_audit.
 */
export function enableAuditLog(db, tables) {
  ensureAuditTable(db);
  const list = Array.isArray(tables) ? tables : [tables];
  for (const table of list) {
    const qTable = quoteIdent(table);
    const info = db.query('SELECT * FROM ' + qTable + ' LIMIT 0', []);
    const cols = Array.isArray(info.columns) ? info.columns : [];
    const quoteCol = c => {
      if (typeof c !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(c)) {
        throw new Error('RLS_INVALID_COLUMN:' + String(c));
      }
      return '"' + c + '"';
    };
    const buildJsonObj = prefix => {
      if (cols.length === 0) return "'{}'";
      const pairs = cols.map(c => "'" + String(c).replace(/'/g, "''") + "', " + prefix + '.' + quoteCol(c));
      return 'json_object(' + pairs.join(', ') + ')';
    };
    const insTrig = '_rls_audit_' + table + '_ins';
    const updTrig = '_rls_audit_' + table + '_upd';
    const delTrig = '_rls_audit_' + table + '_del';
    db.exec('DROP TRIGGER IF EXISTS "' + insTrig + '"', [], { mode: 'admin' });
    db.exec('DROP TRIGGER IF EXISTS "' + updTrig + '"', [], { mode: 'admin' });
    db.exec('DROP TRIGGER IF EXISTS "' + delTrig + '"', [], { mode: 'admin' });
    db.exec(
      'CREATE TRIGGER "' + insTrig + '" AFTER INSERT ON ' + qTable +
      " BEGIN INSERT INTO _chronolog_audit (table_name, row_rowid, action, actor, op_id, op_time, before_json, after_json) VALUES ('" +
      table + "', NEW.rowid, 'insert', actor(), op_id(), op_time(), NULL, " + buildJsonObj('NEW') + '); END',
      [],
      { mode: 'admin' },
    );
    db.exec(
      'CREATE TRIGGER "' + updTrig + '" AFTER UPDATE ON ' + qTable +
      " BEGIN INSERT INTO _chronolog_audit (table_name, row_rowid, action, actor, op_id, op_time, before_json, after_json) VALUES ('" +
      table + "', NEW.rowid, 'update', actor(), op_id(), op_time(), " + buildJsonObj('OLD') + ', ' + buildJsonObj('NEW') + '); END',
      [],
      { mode: 'admin' },
    );
    db.exec(
      'CREATE TRIGGER "' + delTrig + '" AFTER DELETE ON ' + qTable +
      " BEGIN INSERT INTO _chronolog_audit (table_name, row_rowid, action, actor, op_id, op_time, before_json, after_json) VALUES ('" +
      table + "', OLD.rowid, 'delete', actor(), op_id(), op_time(), " + buildJsonObj('OLD') + ', NULL); END',
      [],
      { mode: 'admin' },
    );
  }
}

export function queryAuditHistory(db, options = {}) {
  const hasTable = db.query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_chronolog_audit'", []);
  if (hasTable.rows.length === 0) return [];
  const limit = Number.isSafeInteger(options.limit) && options.limit > 0 ? Math.min(options.limit, 500) : 100;
  const where = [];
  const params = [];
  if (typeof options.table === 'string' && options.table.length > 0) {
    where.push('table_name = ?');
    params.push(options.table);
  }
  if (typeof options.opId === 'string' && options.opId.length > 0) {
    where.push('op_id = ?');
    params.push(options.opId);
  }
  const whereSql = where.length > 0 ? ' WHERE ' + where.join(' AND ') : '';
  params.push(limit);
  const res = db.query(
    'SELECT seq, table_name, row_rowid, action, actor, op_id, op_time, before_json, after_json FROM _chronolog_audit' +
    whereSql + ' ORDER BY seq DESC LIMIT ?',
    params,
  );
  return res.rows.map(r => ({
    seq: r[0],
    table: r[1],
    rowid: r[2],
    action: r[3],
    actor: r[4],
    opId: r[5],
    opTimeMs: r[6],
    before: r[7] ? JSON.parse(String(r[7])) : null,
    after: r[8] ? JSON.parse(String(r[8])) : null,
  }));
}

function quoteColIdent(name) {
  if (typeof name !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    throw new Error('RLS_INVALID_COLUMN:' + String(name));
  }
  return '"' + name + '"';
}

/**
 * Build a deterministic SQLite write-RLS expression verifying that a column holds a valid
 * \`chronolog-sealed/v1\` box (\`session.sealFor\`) whose recipient keys are non-empty and
 * strictly a subset of \`allowedSubquerySql\` (e.g. \`"SELECT public_key FROM team_members WHERE team_id = NEW.team_id"\`).
 */
export function sealRecipientsPolicy(column, allowedSubquerySql, options = {}) {
  const col = 'NEW.' + quoteColIdent(column);
  if (typeof allowedSubquerySql !== 'string' || !allowedSubquerySql.trim()) {
    throw new Error('RLS_ALLOWED_SUBQUERY_REQUIRED');
  }
  const allowNull = options && options.allowNull === true;
  const check =
    '(json_valid(' + col + ') = 1' +
    " AND json_extract(" + col + ", '$.format') = 'chronolog-sealed/v1'" +
    " AND json_type(" + col + ", '$.nonce') = 'text'" +
    " AND json_type(" + col + ", '$.ciphertext') = 'text'" +
    " AND json_type(" + col + ", '$.boxes') = 'object'" +
    " AND (SELECT COUNT(*) FROM json_each(" + col + ", '$.boxes')) > 0" +
    " AND NOT EXISTS (SELECT 1 FROM json_each(" + col + ", '$.boxes') WHERE key NOT IN (" + allowedSubquerySql + ')))';
  return allowNull ? '(' + col + ' IS NULL OR ' + check + ')' : check;
}

/**
 * Build a deterministic SQLite write-RLS expression verifying that:
 * 1. \`NEW.<column>\` is a valid \`chronolog-group-box/v1\` payload sealed under the private key group
 *    named by \`NEW.<groupIdColumn>\` in the \`chronolog/groups:privateGroups\` registry \`groupsTopic\`, AND
 * 2. \`actor()\` is a member of that private group.
 */
export function groupBoxPolicy(column, groupIdColumn, groupsTopic = 'groups', options = {}) {
  const col = 'NEW.' + quoteColIdent(column);
  const gCol = 'NEW.' + quoteColIdent(groupIdColumn);
  if (typeof groupsTopic !== 'string' || !/^[A-Za-z0-9_.:/-]{1,64}$/.test(groupsTopic)) {
    throw new Error('RLS_INVALID_GROUPS_TOPIC');
  }
  const safeTopic = "'" + groupsTopic.replace(/'/g, "''") + "'";
  const allowNull = options && options.allowNull === true;
  const check =
    '(json_valid(' + col + ') = 1' +
    " AND json_extract(" + col + ", '$.format') = 'chronolog-group-box/v1'" +
    " AND json_extract(" + col + ", '$.registry') = " + safeTopic +
    " AND json_extract(" + col + ", '$.group') = " + gCol +
    " AND json_type(" + col + ", '$.epoch') = 'integer'" +
    " AND json_type(" + col + ", '$.nonce') = 'text'" +
    " AND json_type(" + col + ", '$.ciphertext') = 'text'" +
    " AND chronolog_topic_query(" + safeTopic + ", json_object('kind', 'canAccess', 'group', " + gCol + ", 'actor', actor())) = 'true')";
  return allowNull ? '(' + col + ' IS NULL OR ' + check + ')' : check;
}
`.trimStart()

export const STD_SQL_SOURCE = `
import { openDb } from 'chronolog:sqlite';
import { applyRls, enableAuditLog, ensureConflictsTable, getOwnedTables, queryAuditHistory, recordConflict, recordTableOwners, stampRowOp } from 'chronolog/rls';

function extractTouchedTables(sql) {
  const out = [];
  const re = /(?:INSERT\\s+(?:OR\\s+\\w+\\s+)?INTO|UPDATE\\s+(?:OR\\s+\\w+\\s+)?|DELETE\\s+FROM|CREATE\\s+(?:VIRTUAL\\s+)?TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?|ALTER\\s+TABLE|DROP\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?)\\s+["']?([A-Za-z_][A-Za-z0-9_]*)["']?/gi;
  let m;
  while ((m = re.exec(String(sql))) !== null) {
    if (m[1] && !out.includes(m[1])) out.push(m[1]);
  }
  return out;
}

function hasCapability(ctx, capability, actor) {
  return ctx.can(capability, actor);
}

function normalizeSqlState(state, config) {
  const cfg = config && typeof config === 'object' ? config : {};
  const s = state && typeof state === 'object' ? state : {};
  return {
    dbRoot: typeof s.dbRoot === 'string' ? s.dbRoot : null,
    schemaVersion: Number.isSafeInteger(s.schemaVersion) ? s.schemaVersion : 0,
    policies: s.policies && typeof s.policies === 'object' && !Array.isArray(s.policies) ? { ...s.policies } : {},
    allowUserDdl: s.allowUserDdl !== undefined ? Boolean(s.allowUserDdl) : cfg.allowUserDdl !== false,
  };
}

function normalizeStatement(stmt) {
  if (typeof stmt === 'string') return { sql: stmt, params: [] };
  if (stmt && typeof stmt === 'object' && typeof stmt.sql === 'string') {
    return { sql: stmt.sql, params: Array.isArray(stmt.params) ? stmt.params : [] };
  }
  return null;
}

function quoteSqlIdent(name) {
  if (typeof name !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    throw new Error('SQL_INVALID_IDENTIFIER:' + String(name));
  }
  return '"' + name + '"';
}

function buildWhereClause(whereObj) {
  if (!whereObj || typeof whereObj !== 'object' || Array.isArray(whereObj)) {
    throw new Error('PRECONDITION_WHERE_INVALID');
  }
  const keys = Object.keys(whereObj).sort();
  if (keys.length === 0) throw new Error('PRECONDITION_WHERE_EMPTY');
  const clauses = [];
  const params = [];
  for (const k of keys) {
    const val = whereObj[k];
    if (val === null) {
      clauses.push(quoteSqlIdent(k) + ' IS NULL');
    } else {
      clauses.push(quoteSqlIdent(k) + ' = ?');
      params.push(val);
    }
  }
  return { clause: clauses.join(' AND '), params };
}

function checkPreconditions(db, preconditions) {
  if (!Array.isArray(preconditions)) return { ok: true };
  for (let i = 0; i < preconditions.length; i++) {
    const pre = preconditions[i];
    if (!pre || typeof pre !== 'object') {
      return { ok: false, code: 'sql:invalid_precondition', detail: 'Precondition ' + i + ' invalid' };
    }
    const failCode = typeof pre.code === 'string' && pre.code.length > 0 ? pre.code : 'sql:precondition_failed';

    if (pre.kind === 'based_on_row') {
      try {
        const qTable = quoteSqlIdent(pre.table);
        const { clause, params } = buildWhereClause(pre.where);
        const res = db.query('SELECT _last_op_id FROM ' + qTable + ' WHERE ' + clause, params);
        if (pre.lastOpId === null) {
          if (res.rows.length > 0) {
            return { ok: false, code: failCode === 'sql:precondition_failed' ? 'sql:row_already_exists' : failCode, detail: 'Expected row to not exist in ' + pre.table };
          }
          continue;
        }
        if (res.rows.length !== 1) {
          return { ok: false, code: failCode === 'sql:precondition_failed' ? 'sql:row_missing' : failCode, detail: 'Expected 1 row in ' + pre.table + ', got ' + res.rows.length };
        }
        if (res.rows[0][0] !== pre.lastOpId) {
          return { ok: false, code: failCode === 'sql:precondition_failed' ? 'sql:row_modified' : failCode, detail: 'Row in ' + pre.table + ' modified (expected op ' + pre.lastOpId + ', got ' + String(res.rows[0][0]) + ')' };
        }
        continue;
      } catch (err) {
        return { ok: false, code: failCode, detail: String(err && err.message ? err.message : err) };
      }
    }

    if (pre.kind === 'row_matches') {
      try {
        const qTable = quoteSqlIdent(pre.table);
        const { clause, params } = buildWhereClause(pre.where);
        const expectObj = pre.expect && typeof pre.expect === 'object' && !Array.isArray(pre.expect) ? pre.expect : null;
        if (!expectObj) return { ok: false, code: 'sql:invalid_precondition', detail: 'row_matches requires expect object' };
        const cols = Object.keys(expectObj).sort();
        if (cols.length === 0) return { ok: false, code: 'sql:invalid_precondition', detail: 'row_matches expect empty' };
        const sel = cols.map(quoteSqlIdent).join(', ');
        const res = db.query('SELECT ' + sel + ' FROM ' + qTable + ' WHERE ' + clause, params);
        if (res.rows.length !== 1) {
          return { ok: false, code: failCode, detail: 'Expected 1 matching row in ' + pre.table + ', got ' + res.rows.length };
        }
        for (let c = 0; c < cols.length; c++) {
          const actual = res.rows[0][c];
          const expected = expectObj[cols[c]];
          if (JSON.stringify(actual) !== JSON.stringify(expected)) {
            return { ok: false, code: failCode, detail: 'Column ' + cols[c] + ' expected ' + JSON.stringify(expected) + ', got ' + JSON.stringify(actual) };
          }
        }
        continue;
      } catch (err) {
        return { ok: false, code: failCode, detail: String(err && err.message ? err.message : err) };
      }
    }

    if (typeof pre.sql !== 'string') {
      return { ok: false, code: 'sql:invalid_precondition', detail: 'Precondition ' + i + ' missing sql' };
    }
    let res;
    try {
      res = db.query(pre.sql, Array.isArray(pre.params) ? pre.params : []);
    } catch (err) {
      return { ok: false, code: failCode, detail: String(err && err.message ? err.message : err) };
    }
    const exp = pre.expect;
    if (exp === undefined || exp === null) {
      const ok = res.rows.length > 0 && Boolean(res.rows[0][0]);
      if (!ok) return { ok: false, code: failCode, detail: 'Precondition ' + i + ' evaluated falsy' };
      continue;
    }
    if (typeof exp !== 'object') {
      return { ok: false, code: 'sql:invalid_precondition', detail: 'Precondition ' + i + ' expect must be an object' };
    }
    if (exp.exists !== undefined) {
      const hasRows = res.rows.length > 0;
      if (hasRows !== Boolean(exp.exists)) {
        return { ok: false, code: failCode, detail: 'Expected exists=' + Boolean(exp.exists) + ', got ' + hasRows };
      }
    }
    if (exp.rowCount !== undefined && res.rows.length !== exp.rowCount) {
      return { ok: false, code: failCode, detail: 'Expected rowCount ' + exp.rowCount + ', got ' + res.rows.length };
    }
    if (exp.minRows !== undefined && res.rows.length < exp.minRows) {
      return { ok: false, code: failCode, detail: 'Expected minRows ' + exp.minRows + ', got ' + res.rows.length };
    }
    if (exp.maxRows !== undefined && res.rows.length > exp.maxRows) {
      return { ok: false, code: failCode, detail: 'Expected maxRows ' + exp.maxRows + ', got ' + res.rows.length };
    }
    if (exp.firstValue !== undefined) {
      const actual = res.rows.length > 0 ? res.rows[0][0] : undefined;
      if (JSON.stringify(actual) !== JSON.stringify(exp.firstValue)) {
        return { ok: false, code: failCode, detail: 'Expected firstValue ' + JSON.stringify(exp.firstValue) + ', got ' + JSON.stringify(actual) };
      }
    }
    if (exp.equals !== undefined) {
      if (JSON.stringify(res.rows) !== JSON.stringify(exp.equals)) {
        return { ok: false, code: failCode, detail: 'Precondition ' + i + ' rows mismatch' };
      }
    }
  }
  return { ok: true };
}

function extractSqlErrorCode(err) {
  const msg = String(err && err.message ? err.message : err);
  const rls = /rls_denied:[A-Za-z0-9_]+:(?:insert|update|delete)/.exec(msg);
  if (rls) return rls[0];
  if (/not authorized|AUTHORIZER/i.test(msg)) return 'sql:not_authorized';
  if (/UNIQUE constraint|PRIMARY KEY/i.test(msg)) return 'sql:constraint_unique';
  if (/FOREIGN KEY constraint/i.test(msg)) return 'sql:constraint_fk';
  if (/CHECK constraint/i.test(msg)) return 'sql:constraint_check';
  if (/NOT NULL constraint/i.test(msg)) return 'sql:constraint_not_null';
  return 'sql:error';
}

function normalizeEvents(events) {
  if (!Array.isArray(events)) return [];
  const out = [];
  for (const ev of events) {
    if (ev && typeof ev === 'object' && typeof ev.topic === 'string' && ev.topic.length > 0) {
      out.push({ topic: ev.topic, payload: ev.payload === undefined ? null : ev.payload });
    }
  }
  return out;
}

function rowsToObjects(res) {
  return res.rows.map(row => {
    const obj = {};
    for (let i = 0; i < res.columns.length; i++) obj[res.columns[i]] = row[i];
    return obj;
  });
}

function mergeRlsPolicies(existing, incoming) {
  const next = { ...existing };
  const toApply = {};
  for (const [table, rule] of Object.entries(incoming)) {
    if (rule === null) {
      delete next[table];
      toApply[table] = { insert: null, update: null, delete: null };
      continue;
    }
    if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
      throw new Error('RLS_POLICIES_INVALID');
    }
    const merged = { ...(existing[table] || {}), ...rule };
    const clean = {};
    for (const op of ['insert', 'update', 'delete']) {
      if (merged[op] !== undefined && merged[op] !== null) clean[op] = merged[op];
    }
    if (Object.keys(clean).length === 0) delete next[table];
    else next[table] = clean;
    toApply[table] = {
      insert: merged.insert ?? null,
      update: merged.update ?? null,
      delete: merged.delete ?? null,
    };
  }
  return { nextPolicies: next, toApply };
}

/**
 * First-class deterministic Merkle-paged SQLite topic reducer.
 * - Declarative SQL transactions with atomic preconditions, postconditions, and automatic rollback on failure
 * - Postgres-style write RLS policies (chronolog/rls) + host-bound actor()/op_id()/op_time()
 * - Admin DDL (mode:'admin') and non-admin user-owned dynamic table & view DDL (mode:'user')
 * - Multiple topics in one chain can each bind chronolog/sql for independent hash-addressed databases
 */
export const sqlDatabase = {
  reduce(state, tx, ctx) {
    const cur = normalizeSqlState(state, ctx.config);
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      return { ok: false, code: 'invalid_input' };
    }

    const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
    const allowPublicWrite = cfg.allowPublicWrite === true;
    const isAdmin = hasCapability(ctx, 'administrator', tx.author);
    const isWriter = allowPublicWrite || isAdmin || hasCapability(ctx, 'writer', tx.author);
    const action = typeof input.action === 'string' ? input.action : 'exec';

    if (action === 'setConfig') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      const next = {
        ...cur,
        ...(input.allowUserDdl === undefined ? {} : { allowUserDdl: Boolean(input.allowUserDdl) }),
      };
      return { ok: true, state: next, events: normalizeEvents(input.events) };
    }

    if (action === 'setRls' || action === 'setPolicies') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      if (!input.policies || typeof input.policies !== 'object' || Array.isArray(input.policies)) {
        return { ok: false, code: 'rls:invalid_policies' };
      }
      const db = openDb(cur.dbRoot);
      try {
        const { nextPolicies, toApply } = mergeRlsPolicies(cur.policies, input.policies);
        applyRls(db, toApply);
        const dbRoot = db.commit();
        return {
          ok: true,
          state: { ...cur, dbRoot, policies: nextPolicies },
          events: normalizeEvents(input.events).concat([{ topic: 'sql.rls_updated', payload: { tables: Object.keys(input.policies) } }]),
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }

    if (action === 'migrate') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      const statements = Array.isArray(input.statements) ? input.statements : [];
      const db = openDb(cur.dbRoot);
      try {
        const preCheck = checkPreconditions(db, input.preconditions);
        if (!preCheck.ok) {
          if (input.onPreconditionFailed === 'record_conflict') {
            recordConflict(db, tx, preCheck);
            const dbRoot = db.commit();
            return {
              ok: true,
              state: { ...cur, dbRoot },
              events: [{ topic: 'sql.conflict_recorded', payload: { opId: tx.opId, code: preCheck.code, detail: preCheck.detail || null } }],
            };
          }
          return preCheck;
        }
        for (const rawStmt of statements) {
          const stmt = normalizeStatement(rawStmt);
          if (!stmt) return { ok: false, code: 'sql:invalid_statement' };
          db.exec(stmt.sql, stmt.params, { mode: 'admin' });
        }
        let nextPolicies = cur.policies;
        if (input.policies && typeof input.policies === 'object' && !Array.isArray(input.policies)) {
          const merged = mergeRlsPolicies(cur.policies, input.policies);
          applyRls(db, merged.toApply);
          nextPolicies = merged.nextPolicies;
        }
        if (Array.isArray(input.stampTables) && input.stampTables.length > 0) {
          stampRowOp(db, input.stampTables, { updatedAt: input.stampUpdatedAt === true });
        }
        if (Array.isArray(input.auditTables) && input.auditTables.length > 0) {
          enableAuditLog(db, input.auditTables);
        }
        const postCheck = checkPreconditions(db, input.postconditions);
        if (!postCheck.ok) return postCheck;
        const dbRoot = db.commit();
        const schemaVersion = Number.isSafeInteger(input.schemaVersion) ? input.schemaVersion : cur.schemaVersion + 1;
        const allowUserDdl = input.allowUserDdl === undefined ? cur.allowUserDdl : Boolean(input.allowUserDdl);
        return {
          ok: true,
          state: { ...cur, dbRoot, schemaVersion, policies: nextPolicies, allowUserDdl },
          events: normalizeEvents(input.events).concat([{ topic: 'sql.migrated', payload: { schemaVersion } }]),
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }

    if (action === 'exec') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      if (!isAdmin && typeof input.requiredScope === 'string' && input.requiredScope.length > 0) {
        if (!hasCapability(ctx, 'scope:' + input.requiredScope, tx.author)) {
          return { ok: false, code: 'scope_required', detail: input.requiredScope };
        }
      }
      const mode = input.mode === 'admin' ? 'admin' : 'user';
      if (mode === 'admin' && !isAdmin) return { ok: false, code: 'admin_required' };
      const statements = Array.isArray(input.statements)
        ? input.statements
        : typeof input.sql === 'string'
          ? [{ sql: input.sql, params: Array.isArray(input.params) ? input.params : [] }]
          : null;
      if (!statements || (statements.length === 0 && !Array.isArray(input.preconditions))) {
        return { ok: false, code: 'sql:statements_required' };
      }

      const db = openDb(cur.dbRoot);
      try {
        const preCheck = checkPreconditions(db, input.preconditions);
        if (!preCheck.ok) {
          if (input.onPreconditionFailed === 'record_conflict') {
            recordConflict(db, tx, preCheck);
            const dbRoot = db.commit();
            return {
              ok: true,
              state: { ...cur, dbRoot },
              events: [{ topic: 'sql.conflict_recorded', payload: { opId: tx.opId, code: preCheck.code, detail: preCheck.detail || null } }],
            };
          }
          return preCheck;
        }

        let owned = mode === 'user' && cur.allowUserDdl ? getOwnedTables(db, tx.author) : null;
        const touchedSet = new Set();
        for (const rawStmt of statements) {
          const stmt = normalizeStatement(rawStmt);
          if (!stmt) return { ok: false, code: 'sql:invalid_statement' };
          for (const tbl of extractTouchedTables(stmt.sql)) touchedSet.add(tbl);
          const execOpts = mode === 'admin'
            ? { mode: 'admin' }
            : cur.allowUserDdl
              ? {
                  mode: 'user',
                  ddl: {
                    createTable: true,
                    alterTable: owned,
                    dropTable: owned,
                    indexOn: owned,
                    createView: true,
                    dropView: owned,
                  },
                }
              : { mode: 'user' };
          const res = db.exec(stmt.sql, stmt.params, execOpts);
          const created = (res.createdTables || []).concat(res.createdViews || []);
          const dropped = (res.droppedTables || []).concat(res.droppedViews || []);
          for (const tbl of created) touchedSet.add(tbl);
          for (const tbl of dropped) touchedSet.add(tbl);
          if (mode === 'user' && cur.allowUserDdl && (created.length > 0 || dropped.length > 0)) {
            recordTableOwners(db, created, dropped, tx.author);
            owned = getOwnedTables(db, tx.author);
          }
        }

        const postCheck = checkPreconditions(db, input.postconditions);
        if (!postCheck.ok) return postCheck;

        const dbRoot = db.commit();
        const touchedTables = Array.from(touchedSet).sort();
        const baseEvents = normalizeEvents(input.events);
        const events = touchedTables.length > 0
          ? baseEvents.concat([{ topic: 'sql.tables_changed', payload: { tables: touchedTables, dbRoot } }])
          : baseEvents;
        return {
          ok: true,
          state: { ...cur, dbRoot },
          events,
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }

    if (action === 'resolveConflict') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      if (typeof input.opId !== 'string' || input.opId.length === 0) return { ok: false, code: 'sql:invalid_conflict_id' };
      const db = openDb(cur.dbRoot);
      try {
        ensureConflictsTable(db);
        const existing = db.query('SELECT author FROM _chronolog_conflicts WHERE op_id = ?', [input.opId]);
        if (existing.rows.length === 0) return { ok: false, code: 'sql:conflict_not_found' };
        if (!isAdmin && existing.rows[0][0] !== tx.author) return { ok: false, code: 'conflict_owner_or_admin_required' };
        db.exec(
          'UPDATE _chronolog_conflicts SET resolved = 1, resolution = ? WHERE op_id = ?',
          [typeof input.resolution === 'string' ? input.resolution : 'resolved', input.opId],
          { mode: 'admin' },
        );
        const dbRoot = db.commit();
        return {
          ok: true,
          state: { ...cur, dbRoot },
          events: normalizeEvents(input.events).concat([{ topic: 'sql.conflict_resolved', payload: { opId: input.opId } }]),
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }

    return { ok: false, code: 'unknown_action' };
  },

  onConflict(state, tx, ctx, failure) {
    const cur = normalizeSqlState(state, ctx.config);
    const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
    const allowPublicWrite = cfg.allowPublicWrite === true;
    const isAdmin = hasCapability(ctx, 'administrator', tx.author);
    const isWriter = allowPublicWrite || isAdmin || hasCapability(ctx, 'writer', tx.author);
    if (!isWriter) return { ok: false, code: 'writer_required' };
    const db = openDb(cur.dbRoot);
    try {
      recordConflict(db, tx, failure);
      const dbRoot = db.commit();
      return {
        ok: true,
        state: { ...cur, dbRoot },
        events: [{ topic: 'sql.conflict_recorded', payload: { opId: tx.opId, code: (failure && failure.code) || 'assumption:failed', detail: (failure && failure.detail) || null } }],
      };
    } catch (err) {
      return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
    } finally {
      db.close();
    }
  },

  query(state, input, ctx) {
    const cur = normalizeSqlState(state, ctx.config);
    if (input === null || input === undefined) {
      return {
        dbRoot: cur.dbRoot,
        schemaVersion: cur.schemaVersion,
        policies: cur.policies,
        allowUserDdl: cur.allowUserDdl,
      };
    }
    const kind = typeof input === 'object' ? (input.query || input.kind || input.action) : null;
    if (typeof input === 'object' && typeof input.sql === 'string') {
      const db = openDb(cur.dbRoot);
      try {
        const res = db.query(input.sql, Array.isArray(input.params) ? input.params : []);
        return input.format === 'objects'
          ? { columns: res.columns, rows: rowsToObjects(res) }
          : res;
      } finally {
        db.close();
      }
    }
    if (kind === 'audit') {
      const db = openDb(cur.dbRoot);
      try {
        return { dbRoot: cur.dbRoot, audit: queryAuditHistory(db, input || {}) };
      } finally {
        db.close();
      }
    }
    if (kind === 'conflicts') {
      const db = openDb(cur.dbRoot);
      try {
        const hasTable = db.query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_chronolog_conflicts'", []);
        if (hasTable.rows.length === 0) return { dbRoot: cur.dbRoot, conflicts: [] };
        const unresolvedOnly = input && input.unresolvedOnly !== false;
        const sql = unresolvedOnly
          ? 'SELECT op_id, author, author_time, code, detail, payload_json, resolved, resolution FROM _chronolog_conflicts WHERE resolved = 0 ORDER BY author_time DESC'
          : 'SELECT op_id, author, author_time, code, detail, payload_json, resolved, resolution FROM _chronolog_conflicts ORDER BY author_time DESC';
        const res = db.query(sql, []);
        return {
          dbRoot: cur.dbRoot,
          conflicts: res.rows.map(r => ({
            opId: r[0],
            author: r[1],
            authorTimeMs: r[2],
            code: r[3],
            detail: r[4],
            payload: JSON.parse(String(r[5] || 'null')),
            resolved: Boolean(r[6]),
            resolution: r[7],
          })),
        };
      } finally {
        db.close();
      }
    }
    if (kind === 'tables') {
      const db = openDb(cur.dbRoot);
      try {
        const res = db.query("SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rls_%' ORDER BY name", []);
        return { dbRoot: cur.dbRoot, tables: res.rows.map(r => ({ name: r[0], type: r[1] })) };
      } finally {
        db.close();
      }
    }
    if (kind === 'schema') {
      const db = openDb(cur.dbRoot);
      try {
        const res = db.query("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name", []);
        const objects = res.rows.map(r => ({ type: r[0], name: r[1], table: r[2], sql: r[3] }));
        const owners = {};
        const hasOwners = objects.some(o => o.type === 'table' && o.name === '_rls_table_owners');
        if (hasOwners) {
          const ownRes = db.query('SELECT name, owner FROM _rls_table_owners ORDER BY name', []);
          for (const row of ownRes.rows) owners[String(row[0])] = String(row[1]);
        }
        const tables = [];
        for (const obj of objects) {
          if ((obj.type !== 'table' && obj.type !== 'view') || String(obj.name).startsWith('_rls_')) continue;
          const quoted = '"' + String(obj.name).replace(/"/g, '""') + '"';
          let columns = [];
          try {
            const info = db.query('SELECT * FROM ' + quoted + ' LIMIT 0', []);
            columns = Array.isArray(info.columns) ? info.columns.slice() : [];
          } catch {}
          tables.push({
            name: obj.name,
            type: obj.type,
            owner: Object.prototype.hasOwnProperty.call(owners, obj.name) ? owners[obj.name] : null,
            columns,
            rls: Object.prototype.hasOwnProperty.call(cur.policies, obj.name) ? cur.policies[obj.name] : null,
          });
        }
        return {
          dbRoot: cur.dbRoot,
          schemaVersion: cur.schemaVersion,
          policies: cur.policies,
          allowUserDdl: cur.allowUserDdl,
          userOwnedObjects: owners,
          tables,
          objects,
        };
      } finally {
        db.close();
      }
    }
    return {
      dbRoot: cur.dbRoot,
      schemaVersion: cur.schemaVersion,
      policies: cur.policies,
      allowUserDdl: cur.allowUserDdl,
    };
  },

  describe() {
    const scalarParam = {
      anyOf: [{ type: 'string' }, { type: 'number' }, { type: 'boolean' }, { type: 'null' }],
    };
    const statementSchema = {
      anyOf: [
        { type: 'string' },
        {
          type: 'object',
          properties: {
            sql: { type: 'string' },
            params: { type: 'array', items: scalarParam },
          },
          required: ['sql'],
        },
      ],
    };
    return {
      commands: [
        {
          name: 'exec',
          description: 'Execute a deterministic SQL transaction with optional atomic preconditions under write RLS.',
          input: {
            type: 'object',
            properties: {
              mode: { type: 'string', enum: ['user', 'admin'] },
              preconditions: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    sql: { type: 'string' },
                    params: { type: 'array', items: scalarParam },
                    code: { type: 'string' },
                  },
                  required: ['sql'],
                },
              },
              postconditions: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    sql: { type: 'string' },
                    params: { type: 'array', items: scalarParam },
                    code: { type: 'string' },
                  },
                  required: ['sql'],
                },
              },
              statements: { type: 'array', items: statementSchema },
              events: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: { topic: { type: 'string' } },
                  required: ['topic'],
                },
              },
            },
          },
        },
        {
          name: 'migrate',
          description: 'Run administrator DDL migrations and optionally install write RLS policies atomically.',
          input: {
            type: 'object',
            properties: {
              statements: { type: 'array', items: statementSchema },
              schemaVersion: { type: 'integer' },
              allowUserDdl: { type: 'boolean' },
            },
          },
        },
        {
          name: 'setRls',
          description: 'Install or update Postgres-style write RLS policies (administrator only).',
          input: {
            type: 'object',
            properties: {
              policies: { type: 'object', properties: {} },
            },
            required: ['policies'],
          },
        },
        {
          name: 'setConfig',
          description: 'Update SQL topic configuration such as allowUserDdl (administrator only).',
          input: {
            type: 'object',
            properties: {
              allowUserDdl: { type: 'boolean' },
            },
          },
        },
      ],
      queries: [
        {
          name: 'sql',
          description: 'Execute a read-only SQL query against the deterministic SQLite-CAS state.',
          input: {
            type: 'object',
            properties: {
              sql: { type: 'string' },
              params: { type: 'array', items: scalarParam },
              format: { type: 'string', enum: ['rows', 'objects'] },
            },
            required: ['sql'],
          },
        },
        {
          name: 'tables',
          description: 'List user tables and views in this SQLite-CAS database.',
          input: { type: 'object', properties: {} },
        },
        {
          name: 'schema',
          description: 'Inspect schema objects, dbRoot, and active write RLS policies.',
          input: { type: 'object', properties: {} },
        },
      ],
    };
  },
};

export default sqlDatabase;
`.trimStart()

export const STD_SQLITE_HELPERS_SOURCE = `
import { openDb } from 'chronolog:sqlite';
import { applyRls } from 'chronolog/rls';

export function rowsToObjects(res) {
  return (res.rows || []).map(row => {
    const obj = {};
    for (let i = 0; i < res.columns.length; i++) obj[res.columns[i]] = row[i];
    return obj;
  });
}

/**
 * Open a deterministic chronolog:sqlite database, invoke fn(db), auto-close in finally,
 * and optionally commit when mutate === true.
 */
export function withDb(dbRoot, fn, options) {
  const db = openDb(dbRoot ?? null);
  try {
    const value = fn(db);
    if (options && options.commit === true) {
      return { value, dbRoot: db.commit() };
    }
    return value;
  } finally {
    db.close();
  }
}

/**
 * Build a concise, self-describing chronolog:sqlite ES Module reducer with automatic
 * schema/tables/read-only SQL query introspection, permission checks, and write RLS.
 */
export function defineSqlReducer(spec) {
  const commands = (spec && spec.commands) || {};
  const queries = (spec && spec.queries) || {};
  const setup = typeof (spec && spec.setup) === 'function' ? spec.setup : null;
  const policies = (spec && spec.policies) || null;
  const allowPublicWrite = Boolean(spec && spec.allowPublicWrite);

  function checkCap(ctx, cap, actor) {
    return ctx.can(cap, actor);
  }

  return {
    reduce(state, tx, ctx) {
      const cur = state && typeof state === 'object' ? state : { dbRoot: null, initialized: false };
      const input = tx.payload;
      if (!input || typeof input !== 'object' || Array.isArray(input)) {
        return { ok: false, code: 'invalid_input' };
      }
      const action = typeof input.action === 'string' ? input.action : null;
      const handler = action && Object.prototype.hasOwnProperty.call(commands, action) ? commands[action] : null;
      if (!handler) return { ok: false, code: 'unknown_action' };
      const reqAdmin = Boolean(handler.adminOnly);
      if (reqAdmin) {
        if (!checkCap(ctx, 'administrator', tx.author)) return { ok: false, code: 'admin_required' };
      } else if (!allowPublicWrite && !checkCap(ctx, 'writer', tx.author)) {
        return { ok: false, code: 'writer_required' };
      }
      const db = openDb(cur.dbRoot ?? null);
      try {
        if (!cur.initialized) {
          if (setup) setup(db);
          if (policies) applyRls(db, policies);
        }
        const run = typeof handler === 'function' ? handler : handler.run;
        const out = run(db, input, tx, ctx);
        if (out && out.ok === false) return out;
        const dbRoot = db.commit();
        return {
          ok: true,
          state: { ...cur, dbRoot, initialized: true },
          ...(out && Array.isArray(out.events) ? { events: out.events } : {}),
        };
      } catch (err) {
        if (err && err.__chronologReject === true) {
          return { ok: false, code: err.code || 'rejected', ...(err.detail !== undefined ? { detail: err.detail } : {}) };
        }
        const msg = String(err && err.message ? err.message : err);
        const rls = /rls_denied:[A-Za-z0-9_]+:(?:insert|update|delete)/.exec(msg);
        return { ok: false, code: rls ? rls[0] : 'sql:error', detail: msg };
      } finally {
        db.close();
      }
    },
    query(state, input, ctx) {
      const cur = state && typeof state === 'object' ? state : { dbRoot: null, initialized: false };
      const qObj = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
      const qName = typeof qObj.query === 'string' ? qObj.query : (typeof qObj.kind === 'string' ? qObj.kind : null);
      if (qName && Object.prototype.hasOwnProperty.call(queries, qName)) {
        const qHandler = queries[qName];
        const run = typeof qHandler === 'function' ? qHandler : qHandler.run;
        return withDb(cur.dbRoot, db => run(db, qObj, ctx));
      }
      if (typeof qObj.sql === 'string') {
        return withDb(cur.dbRoot, db => {
          const res = db.query(qObj.sql, Array.isArray(qObj.params) ? qObj.params : []);
          return qObj.format === 'objects' ? { columns: res.columns, rows: rowsToObjects(res) } : res;
        });
      }
      if (qName === 'tables') {
        return withDb(cur.dbRoot, db => {
          const res = db.query("SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rls_%' ORDER BY name", []);
          return { dbRoot: cur.dbRoot, tables: res.rows.map(r => ({ name: r[0], type: r[1] })) };
        });
      }
      if (qName === 'schema') {
        return withDb(cur.dbRoot, db => {
          const res = db.query("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name", []);
          const objects = res.rows.map(r => ({ type: r[0], name: r[1], table: r[2], sql: r[3] }));
          const tables = [];
          for (const obj of objects) {
            if ((obj.type !== 'table' && obj.type !== 'view') || String(obj.name).startsWith('_rls_')) continue;
            let columns = [];
            try {
              const info = db.query('SELECT * FROM "' + String(obj.name).replace(/"/g, '""') + '" LIMIT 0', []);
              columns = Array.isArray(info.columns) ? info.columns.slice() : [];
            } catch {}
            tables.push({ name: obj.name, type: obj.type, owner: null, columns, rls: policies && policies[obj.name] ? policies[obj.name] : null });
          }
          return { dbRoot: cur.dbRoot, schemaVersion: 1, policies: policies || {}, allowUserDdl: false, userOwnedObjects: {}, tables, objects };
        });
      }
      return { dbRoot: cur.dbRoot, initialized: Boolean(cur.initialized) };
    },
    describe() {
      return {
        commands: Object.entries(commands).map(([name, entry]) => ({
          name,
          description: (entry && entry.description) || '',
          input: (entry && entry.input) || { type: 'object', properties: {} },
        })),
        queries: [
          ...Object.entries(queries).map(([name, entry]) => ({
            name,
            description: (entry && entry.description) || '',
            input: (entry && entry.input) || { type: 'object', properties: {} },
          })),
          { name: 'schema', description: 'Inspect SQLite-CAS schema tables and RLS policies.', input: { type: 'object', properties: {} } },
          { name: 'tables', description: 'List user tables and views.', input: { type: 'object', properties: {} } },
        ],
      };
    },
  };
}
`.trimStart()

export const STANDARD_MODULE_SOURCES: Readonly<Record<string, string>> = Object.freeze({
  'chronolog/admission': STD_ADMISSION_SOURCE,
  'chronolog/branches': STD_BRANCHES_SOURCE,
  'chronolog/reducer': STD_REDUCER_SOURCE,
  'chronolog/groups': STD_GROUPS_SOURCE,
  'chronolog/keybox': STD_KEYBOX_SOURCE,
  'chronolog/publications': STD_PUBLICATIONS_SOURCE,
  'chronolog/seals': STD_SEALS_SOURCE,
  'chronolog/rls': STD_RLS_SOURCE,
  'chronolog/sql': STD_SQL_SOURCE,
  'chronolog/sqlite-helpers': STD_SQLITE_HELPERS_SOURCE,
  'chronolog/crdt': STD_CRDT_SOURCE,
  'chronolog/text': STD_TEXT_SOURCE,
  'chronolog/ledger': STD_LEDGER_SOURCE,
  'chronolog/workflow': STD_WORKFLOW_SOURCE,
  'chronolog/fs': STD_FS_SOURCE,
  'chronolog/source': STD_SOURCE_SOURCE,
  'chronolog/mounts': STD_MOUNTS_SOURCE,
  'chronolog/builders': STD_BUILDERS_SOURCE,
  'chronolog/registry': STD_REGISTRY_SOURCE,
  'chronolog/guards': STD_GUARDS_SOURCE,
  'chronolog/quotas': STD_QUOTAS_SOURCE,
  'chronolog/queue': STD_QUEUE_SOURCE,
  'chronolog/votes': STD_VOTES_SOURCE,
  'chronolog/schema': STD_SCHEMA_SOURCE,
  'chronolog/audit': STD_AUDIT_SOURCE,
})

export const STANDARD_MODULE_BUILTINS: Readonly<Record<string, readonly ChronologBuiltinName[]>> = Object.freeze({
  'chronolog/admission': ['chronolog:crypto'],
  'chronolog/branches': [],
  'chronolog/seals': [],
  'chronolog/reducer': [],
  'chronolog/groups': ['chronolog:cas'],
  'chronolog/keybox': [],
  'chronolog/publications': ['chronolog:crypto', 'chronolog:cas'],
  'chronolog/rls': [],
  'chronolog/sql': ['chronolog:sqlite'],
  'chronolog/sqlite-helpers': ['chronolog:sqlite'],
  'chronolog/crdt': [],
  'chronolog/text': [],
  'chronolog/ledger': [],
  'chronolog/workflow': [],
  'chronolog/fs': ['chronolog:cas'],
  'chronolog/source': [],
  'chronolog/mounts': ['chronolog:crypto'],
  'chronolog/builders': ['chronolog:crypto', 'chronolog:cas'],
  'chronolog/registry': ['chronolog:sqlite', 'chronolog:crypto'],
  'chronolog/guards': [],
  'chronolog/quotas': [],
  'chronolog/queue': [],
  'chronolog/votes': [],
  'chronolog/schema': [],
  'chronolog/audit': ['chronolog:crypto'],
})

export const STANDARD_MODULE_IMPORTS: Readonly<Record<string, string>> = Object.freeze(
  Object.fromEntries(
    Object.entries(STANDARD_MODULE_SOURCES).map(([spec, src]) => [spec, `cas:sha256-${computeCasHash(utf8(src))}`]),
  ),
)

const STANDARD_ADMISSION_REF = STANDARD_MODULE_IMPORTS['chronolog/admission']!
const STANDARD_ADMISSION_EXPORTS = new Set(['attestedAdmission', 'openAdmission', 'multisigAdmission'])

/**
 * True when `(moduleSpecifier, exportName)` resolves directly to the exact pinned standard
 * `chronolog/admission` module (`attestedAdmission`, `openAdmission`, or `multisigAdmission`)
 * without `closedImports` (which changes module resolution).
 */
export function isStandardAdmissionModule(
  imports: Readonly<Record<string, string>>,
  moduleSpecifier: string,
  exportName: string,
  closedImports?: boolean,
): boolean {
  if (closedImports === true || !STANDARD_ADMISSION_EXPORTS.has(exportName)) return false
  const resolved = moduleSpecifier.startsWith('cas:sha256-') ? moduleSpecifier : imports[moduleSpecifier]
  return resolved === STANDARD_ADMISSION_REF
}

/**
 * True when the standard `chronolog/admission` `can` query for `actor` against `state` (without an
 * attestation) cannot depend on its `atMs`: no record of `actor` carries `expiresAtMs`, in any shape
 * the module reads (`membersMap`: two-level, one-level bucketed or flat keyed map, or the array form
 * of older logs).
 * Conservative: any record naming `actor` with an expiry, wherever it sits, counts. The nested
 * query memo replaces `atMs` by its digit length only when this holds (`quickjs-sandbox.ts`).
 */
export function admissionActorIsTimeIndependent(state: JsonValue, actor: string): boolean {
  if (state === null || typeof state !== 'object' || Array.isArray(state)) return true
  const obj = state as Readonly<Record<string, JsonValue>>
  const expiring = (rec: JsonValue | undefined): boolean =>
    rec !== undefined && rec !== null && typeof rec === 'object' && !Array.isArray(rec) &&
    Object.hasOwn(rec, 'expiresAtMs') && (rec as Readonly<Record<string, JsonValue>>).expiresAtMs !== null
  for (const field of ['members', 'administrators'] as const) {
    const map = obj[field]
    if (map === undefined || map === null || typeof map !== 'object') continue
    if (Array.isArray(map)) {
      for (const rec of map as readonly JsonValue[]) {
        if (rec !== null && typeof rec === 'object' && !Array.isArray(rec) && (rec as Readonly<Record<string, JsonValue>>).publicKey === actor && expiring(rec)) return false
      }
      continue
    }
    const m = map as Readonly<Record<string, JsonValue>>
    if (Object.hasOwn(m, actor) && expiring(m[actor])) return false
    const bucket = actor.length >= 2 && Object.hasOwn(m, actor.slice(0, 2)) ? m[actor.slice(0, 2)] : undefined
    if (bucket !== undefined && bucket !== null && typeof bucket === 'object' && !Array.isArray(bucket) &&
        Object.hasOwn(bucket, actor) && expiring((bucket as Readonly<Record<string, JsonValue>>)[actor])) return false
    const node = actor.length >= 2 && Object.hasOwn(m, actor[0]!) ? m[actor[0]!] : undefined
    const leaf = node !== undefined && node !== null && typeof node === 'object' && !Array.isArray(node) && Object.hasOwn(node, actor[1]!)
      ? (node as Readonly<Record<string, JsonValue>>)[actor[1]!] : undefined
    if (leaf !== undefined && leaf !== null && typeof leaf === 'object' && !Array.isArray(leaf) &&
        Object.hasOwn(leaf, actor) && expiring((leaf as Readonly<Record<string, JsonValue>>)[actor])) return false
  }
  return true
}

/** Seed all standard audited ES modules into CAS (public partition) and return their pinned import map entries. */
export async function seedStandardModules(cas: ContentAddressedStore): Promise<Record<string, string>> {
  const imports: Record<string, string> = {}
  for (const [spec, src] of Object.entries(STANDARD_MODULE_SOURCES)) {
    const hash = await cas.put(utf8(src), [], 'public')
    imports[spec] = `cas:sha256-${hash}`
  }
  return imports
}

/** Seed all standard audited modules as capability-attenuated chronolog-pkg/v1 DAG packages in public CAS. */
export async function seedStandardPackages(cas: ContentAddressedStore): Promise<Record<string, string>> {
  const imports: Record<string, string> = {}
  for (const [spec, src] of Object.entries(STANDARD_MODULE_SOURCES)) {
    const pkg = await putPackageDag(cas, {
      name: spec,
      version: '1.0.0',
      runtime: 'esm-quickjs',
      files: { 'index.js': src },
      exports: { '.': 'index.js' },
      builtins: STANDARD_MODULE_BUILTINS[spec] ?? [],
    }, 'public')
    imports[spec] = pkg.ref
  }
  return imports
}
