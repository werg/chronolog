import { KEY_ID } from './shared/key-id.mjs';
import { derivationVerifiable } from './shared/drv-node.mjs';
import { branchRefusal, branchWrite } from './shared/branch-write.mjs';
import { adminWord, withAdminWord } from './shared/holds.mjs';
import { branchAdmissionOf, evaluateBranchRead, resolveBranchForPrincipal } from '../../../../protocol/src/branch-policy.ts';
import { isWord } from '../../../../protocol/src/standard-constants.ts';

const branchOwn = (obj, key) => obj !== null && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
const HEX32 = /^[0-9a-f]{64}$/;
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
const BRANCH_NAME = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const ROUTE_TARGET = /^(?:acct:[A-Za-z0-9_.:-]{1,128}|pid:[0-9a-f]{64}|invite:[0-9a-f]{32}|link:[A-Za-z0-9_.:-]{1,128})$/;
const OPAQUE_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
// An org group a host attests (e.g. `github-team:acme/infra`, `google-domain:acme.com`); lowercase.
const GROUP_ID = /^[a-z0-9][a-z0-9_.:/-]{0,191}$/;
const MAX_BRANCHES = 64;
const MAX_ROUTES = 512;
const MAX_HISTORY_DEFAULT = 128;
const MAX_HISTORY_BRANCH = 32;
const CONTENT_REF_KEYS = new Set(['profile', 'applicationId', 'id', 'epoch', 'bytes', 'mediaType', 'group', 'releaseKey']);

/** Who builds and checks for this log. Null: it names nobody. */
function buildersPolicy(ctx) {
  const b = ctx.topic('$builders');
  return b && typeof b === 'object' && !Array.isArray(b) ? b : null;
}

/**
 * A release built from source names its derivation (source commit tree -> published tree). Where the log has `$builders`, it also
 * names a claim that stands there (`claim`), by the publisher or a builder: that this derivation has this tree. So anyone who
 * derives it again and gets another tree can challenge it. Elsewhere the publisher's command is the word for it, and the log takes no other.
 */
function checkProvenance(input, tx, builders) {
  if (input.derivation === undefined) return input.claim === undefined ? null : { ok: false, code: 'invalid_publication_derivation' };
  if (typeof input.derivation !== 'string' || !CAS_REF.test(input.derivation) || typeof input.treeRoot !== 'string') {
    return { ok: false, code: 'invalid_publication_derivation' };
  }
  if (builders === null) return input.claim === undefined ? null : { ok: false, code: 'publication_claim_not_found' };
  if (typeof input.claim !== 'string') return { ok: false, code: 'publication_claim_required' };
  const said = branchOwn(builders.claims, input.claim);
  if (said === undefined) return { ok: false, code: 'publication_claim_not_found' };
  if (said.kind !== 'publication' || said.drvRef !== input.derivation || said.outputRef !== input.treeRoot) return { ok: false, code: 'publication_claim_mismatch' };
  if (said.signer !== tx.author && !(Array.isArray(builders.builders) && builders.builders.includes(said.signer))) return { ok: false, code: 'publication_claim_signer' };
  if (branchOwn(builders.distrusted, said.signer) !== undefined) return { ok: false, code: 'publication_claim_signer_distrusted' };
  return null;
}

function defaultBranchPolicy(kind) {
  return kind === 'personal'
    ? { kind: 'personal', write: { mode: 'restricted' }, read: { mode: 'restricted' } }
    : { kind: 'shared', write: { mode: 'bind' }, read: { mode: 'all' } };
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
    if (raw.owner.key !== undefined) {
      if (typeof raw.owner.key !== 'string' || !KEY_ID.test(raw.owner.key)) return null;
      owner.key = raw.owner.key;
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
  if (!['bind', 'restricted'].includes(wIn.mode)) return null;
  const write = { mode: wIn.mode };
  const wKeys = cleanStringList(wIn.keys, KEY_ID, 64);
  if (wKeys === null) return null;
  if (wKeys && wKeys.length) write.keys = wKeys;
  const words = cleanStringList(wIn.words, /./, 32);
  if (words === null || words?.some(word => !isWord(word))) return null;
  if (words && words.length) write.words = words;
  if (wIn.allowOwnerAccount === false) write.allowOwnerAccount = false;
  out.write = write;

  const rIn = raw.read && typeof raw.read === 'object' && !Array.isArray(raw.read) ? raw.read : defaultBranchPolicy(kind).read;
  if (!['all', 'members', 'restricted'].includes(rIn.mode)) return null;
  const read = { mode: rIn.mode };
  const rKeys = cleanStringList(rIn.keys, KEY_ID, 128);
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

/**
 * Releases of a page, branch by branch. A branch's policy says who writes it: whoever may `bind`, here or at the branch, and with `restricted` also who is
 * listed. The config can let guests be among those (`guests: true`).
 *
 * Branches, the default one and routes are changed by whoever may `bind`, or by whoever holds the word that the config names in its place:
 * `policy: { word }`. Who writes a branch stays with that branch's policy.
 *
 * The stored state: `{ defaultBranch, branches: { [name]: { name, revision, current, history,
 * policy } }, routes }`. Each release lives once, under its branch; `query` derives the default
 * branch's `revision` / `current` / `history` view from it.
 */
const EMPTY = { defaultBranch: 'main', branches: {}, routes: {} };

/** The default branch's release view over the whole state (what `query()` answers). */
function stateView(cur) {
  const def = branchOwn(cur.branches, cur.defaultBranch) || null;
  return {
    defaultBranch: cur.defaultBranch,
    revision: def ? def.revision : 0,
    current: def ? def.current : null,
    history: def && Array.isArray(def.history) ? def.history : [],
    branches: cur.branches,
    routes: cur.routes,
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

/** Whether `input` changes what everybody gets: the default branch, which one that is, or who gets another. */
function guarded(cur, input) {
  if (['setDefaultBranch', 'setRoute', 'deleteRoute'].includes(input.action)) return true;
  return (input.branch === undefined ? cur.defaultBranch : input.branch) === cur.defaultBranch;
}

export const signedReleases = {
  reduce(state, tx, ctx) {
    const builders = buildersPolicy(ctx);
    if (branchOwn(builders?.distrusted, tx.author) !== undefined) {
      return { ok: false, code: 'publisher_distrusted' };
    }
    const cur = state ?? EMPTY;
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, code: 'invalid_publication' };
    const word = adminWord(ctx.config);
    if (word === null) return { ok: false, code: 'invalid_publication_policy' };
    // Where the log guards this topic, that takes an approval (docs/APPROVALS.md)
    if (tx.approved === false && guarded(cur, input)) return { ok: false, code: 'publication_approval_required' };
    // Bound on a group's encrypted `chronolog.publications.<group>` (config.contentGroup): every
    // file is that group's private content, named by its authored-content-v1 reference.
    const contentGroup = ctx.config && typeof ctx.config === 'object' && typeof ctx.config.contentGroup === 'string' ? ctx.config.contentGroup : null;

    if (input.action === 'configureBranch') {
      if (typeof input.branch !== 'string' || !BRANCH_NAME.test(input.branch)) return { ok: false, code: 'invalid_branch' };
      const existing = branchOwn(cur.branches, input.branch) || null;
      if (!ctx.can(word)) {
        // Who writes a branch may change what it is called there, and no more
        const p = input.policy && typeof input.policy === 'object' ? input.policy : null;
        if (!existing || !p || Object.keys(p).some(k => k !== 'label' && k !== 'description') || !branchWrite(ctx, tx, existing.policy, input.branch).ok) return ctx.need(word);
        const merged = cleanBranchPolicy({ ...existing.policy, ...p });
        if (!merged) return { ok: false, code: 'invalid_branch_policy' };
        const branches = { ...cur.branches, [input.branch]: { ...existing, policy: merged } };
        return {
          ok: true,
          state: { defaultBranch: cur.defaultBranch, branches, routes: cur.routes },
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
        state: { defaultBranch: cur.defaultBranch, branches, routes: cur.routes },
        events: [{ topic: '$publications.branch_configured', payload: { branch: input.branch } }],
      };
    }

    if (input.action === 'deleteBranch') {
      if (typeof input.branch !== 'string' || !BRANCH_NAME.test(input.branch)) return { ok: false, code: 'invalid_branch' };
      if (input.branch === cur.defaultBranch) return { ok: false, code: 'cannot_delete_default_branch' };
      if (!Object.prototype.hasOwnProperty.call(cur.branches, input.branch)) return { ok: false, code: 'branch_not_found' };
      const branches = {};
      for (const k of Object.keys(cur.branches)) if (k !== input.branch) branches[k] = cur.branches[k];
      const routes = {};
      for (const k of Object.keys(cur.routes)) if (cur.routes[k] !== input.branch) routes[k] = cur.routes[k];
      return {
        ok: true,
        state: { defaultBranch: cur.defaultBranch, branches, routes },
        events: [{ topic: '$publications.branch_deleted', payload: { branch: input.branch } }],
      };
    }

    if (input.action === 'setDefaultBranch') {
      if (typeof input.branch !== 'string' || !BRANCH_NAME.test(input.branch)) return { ok: false, code: 'invalid_branch' };
      if (!Object.prototype.hasOwnProperty.call(cur.branches, input.branch)) return { ok: false, code: 'branch_not_found' };
      return {
        ok: true,
        state: { defaultBranch: input.branch, branches: cur.branches, routes: cur.routes },
        events: [{ topic: '$publications.default_branch', payload: { branch: input.branch } }],
      };
    }

    if (input.action === 'setRoute' || input.action === 'deleteRoute') {
      if (typeof input.target !== 'string' || !ROUTE_TARGET.test(input.target)) return { ok: false, code: 'invalid_route_target' };
      if (input.action === 'deleteRoute') {
        const routes = {};
        for (const k of Object.keys(cur.routes)) if (k !== input.target) routes[k] = cur.routes[k];
        return {
          ok: true,
          state: { defaultBranch: cur.defaultBranch, branches: cur.branches, routes },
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
        state: { defaultBranch: cur.defaultBranch, branches: cur.branches, routes },
        events: [{ topic: '$publications.route_updated', payload: { target: input.target, branch: input.branch } }],
      };
    }

    const branch = input.branch === undefined ? cur.defaultBranch : input.branch;
    if (typeof branch !== 'string' || !BRANCH_NAME.test(branch)) return { ok: false, code: 'invalid_branch' };
    const existing = branchOwn(cur.branches, branch) || null;
    if (!existing && Object.keys(cur.branches).length >= MAX_BRANCHES) return { ok: false, code: 'too_many_branches' };
    const branchEntry = existing || { name: branch, revision: 0, current: null, history: [], policy: defaultBranchPolicy('shared') };
    const auth = branchWrite(ctx, tx, branchEntry.policy, branch);
    if (!auth.ok) return branchRefusal(ctx, auth);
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
        ...(typeof target.derivation === 'string' ? { derivation: target.derivation, ...(typeof target.claim === 'string' ? { claim: target.claim } : {}) } : {}),
        rollbackOf: target.revision,
      };
      const history = hist.concat([release]).slice(-maxHistory);
      const branches = { ...cur.branches, [branch]: { ...branchEntry, revision, current: release, history } };
      return {
        ok: true,
        state: { defaultBranch: cur.defaultBranch, branches, routes: cur.routes },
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
    if (branchOwn(builders?.requireVerifiable, 'publications') === true) {
      if (input.derivation === undefined) return { ok: false, code: 'publication_derivation_required' };
      if (!derivationVerifiable(input.derivation)) return { ok: false, code: 'publication_derivation_not_verifiable' };
    }
    const reservedRoots = ctx.config?.reservedPathRoots ?? [];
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
      ...(typeof input.derivation === 'string' ? { derivation: input.derivation, ...(input.claim === undefined ? {} : { claim: input.claim }) } : {}),
    };
    const history = (Array.isArray(branchEntry.history) ? branchEntry.history : []).concat([release]).slice(-maxHistory);
    const branches = { ...cur.branches, [branch]: { ...branchEntry, revision, current: release, history } };
    return {
      ok: true,
      state: { defaultBranch: cur.defaultBranch, branches, routes: cur.routes },
      events: [{ topic: '$publications.published', payload: { branch, revision, opId: tx.opId } }],
    };
  },
  query(state, input, ctx) {
    const cur = state ?? EMPTY;
    if (input && typeof input === 'object') {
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
  describe(_state, ctx) {
    const text = { type: 'string' }, open = { type: 'object', properties: {}, additionalProperties: true };
    const command = (name, description, properties, required, needs) => ({
      name, description, ...(needs === undefined ? {} : { needs }),
      input: { type: 'object', properties: { action: { type: 'string', enum: [name] }, ...properties }, required: ['action', ...required] },
    });
    return withAdminWord({
      commands: [
        command('publish', 'Release files on a branch (default: the default one).',
          { branch: text, entry: text, files: { type: 'array', items: open }, treeRoot: text, derivation: text, claim: text, expectedRevision: { type: 'integer' } }, ['entry', 'files', 'treeRoot']),
        command('rollback', 'Release again what was out before, by its revision or `opId`.', { branch: text, revision: { type: 'integer' }, opId: text }, []),
        command('configureBranch', 'Make a branch, or change its policy. That needs `bind`; who writes the branch may change its label and description.', { branch: text, policy: open }, ['branch', 'policy']),
        command('deleteBranch', 'Delete a branch and the routes to it.', { branch: text }, ['branch'], 'bind'),
        command('setDefaultBranch', 'Choose the branch that everybody gets.', { branch: text }, ['branch'], 'bind'),
        command('setRoute', 'Give somebody a branch of their own: `acct:`, `pid:`, `invite:` or `link:` with an id.', { target: text, branch: text }, ['target', 'branch'], 'bind'),
        command('deleteRoute', 'Take a route away.', { target: text }, ['target'], 'bind'),
      ],
      queries: [],
    }, ctx);
  },
};

