import { derivationVerifiable } from './shared/drv-node.mjs';
import { mayWrite, refuseWrite } from './shared/branch-write.mjs';
import { adminWord, withAdminWord } from './shared/holds.mjs';
import { branchReadsOf, mayReadBranch, resolveBranch } from '../../../../protocol/src/branch-policy.ts';

const branchOwn = (obj, key) => obj !== null && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
const HEX32 = /^[0-9a-f]{64}$/;
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
const BRANCH_NAME = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const ROUTE_TARGET = /^(?:acct:[A-Za-z0-9_.:-]{1,128}|pid:[0-9a-f]{64}|invite:[0-9a-f]{32}|link:[A-Za-z0-9_.:-]{1,128})$/;
/** What `configureBranch` takes. Who may write or read the branch is no part of it, and is refused rather than passed over. */
const BRANCH_FIELDS = ['action', 'branch', 'label', 'description'];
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

/**
 * `entry` with its label and description as `input` says them: what it leaves out stays, and null or a blank text takes it away. Null: it says something else.
 */
function named(entry, input) {
  const out = { ...entry };
  for (const [field, most] of Object.entries({ label: 128, description: 512 })) {
    const said = input[field];
    if (said === undefined) continue;
    if (said !== null && (typeof said !== 'string' || said.length > most)) return null;
    const text = said === null ? '' : said.trim();
    if (text === '') delete out[field];
    else out[field] = text;
  }
  return out;
}

/**
 * Releases of a page, branch by branch. The log's powers say who writes one and who reads it, and nothing here does: whoever may `bind`, here or at the
 * branch (`branch:<name>`), releases on it, and whoever has `read` there gets it. Somebody's own branch is a power with `bind` there, and a rule about `read`
 * with `here` keeps out whoever reads the page. Guests write one only where the config says `guests: true`, whatever their keys were given.
 *
 * Branches, the default one and routes are changed by whoever may `bind`, or by whoever holds the word that the config names in its place:
 * `policy: { word }`. Who writes a branch may change what it is called.
 *
 * The stored state: `{ defaultBranch, branches: { [name]: { name, revision, current, history,
 * label?, description? } }, routes }`. Each release lives once, under its branch; `query` derives the default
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
      // Who writes a branch may change what it is called, and no more
      if (!ctx.can(word) && (existing === null || !mayWrite(ctx, tx, input.branch))) return ctx.need(word);
      if (!existing && Object.keys(cur.branches).length >= MAX_BRANCHES) return { ok: false, code: 'too_many_branches' };
      if (Object.keys(input).some(key => !BRANCH_FIELDS.includes(key))) return { ok: false, code: 'invalid_branch_settings' };
      const entry = named(existing ?? { name: input.branch, revision: 0, current: null, history: [] }, input);
      if (entry === null) return { ok: false, code: 'invalid_branch_settings' };
      return {
        ok: true,
        state: { defaultBranch: cur.defaultBranch, branches: { ...cur.branches, [input.branch]: entry }, routes: cur.routes },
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
    const branchEntry = existing || { name: branch, revision: 0, current: null, history: [] };
    if (!mayWrite(ctx, tx, branch)) return refuseWrite(ctx, tx, branch);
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
        return { allowed: typeof input.branch === 'string' && mayReadBranch(cur, input.branch, input.principal, branchReadsOf(ctx)) };
      }
      if (input.kind === 'resolveBranch') {
        return resolveBranch(cur, input.principal, branchReadsOf(ctx), Array.isArray(input.availableBranches) ? input.availableBranches : null);
      }
      if (input.kind === 'branches') {
        const list = Object.keys(cur.branches).sort().map(name => {
          const { history: _, ...b } = cur.branches[name];
          return b;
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
          ? { ...entry, defaultBranch: cur.defaultBranch, branch: targetName, history: hist }
          : { defaultBranch: cur.defaultBranch, branch: targetName, revision: 0, current: null, history: [] };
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
        command('configureBranch', 'Make a branch, or change what it is called. That needs `bind`, or for one that is there to be who writes it. Who writes and who reads it say the powers at `branch:<name>`.',
          { branch: text, label: { anyOf: [text, { type: 'null' }] }, description: { anyOf: [text, { type: 'null' }] } }, ['branch']),
        command('deleteBranch', 'Delete a branch and the routes to it.', { branch: text }, ['branch'], 'bind'),
        command('setDefaultBranch', 'Choose the branch that everybody gets.', { branch: text }, ['branch'], 'bind'),
        command('setRoute', 'Give somebody a branch of their own: `acct:`, `pid:`, `invite:` or `link:` with an id.', { target: text, branch: text }, ['target', 'branch'], 'bind'),
        command('deleteRoute', 'Take a route away.', { target: text }, ['target'], 'bind'),
      ],
      queries: [],
    }, ctx);
  },
};

