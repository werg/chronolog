import { canonicalJson, sha256, verifyMLDSA65 } from 'chronolog:crypto';
import { branchAdmissionOf, branchWriteAllowed } from '../../../../protocol/src/branch-policy.ts';
import { withDb } from './shared/sqlite-db.mjs';

/**
 * `chronolog/source` (`sourceRepo`): a Git-compatible source repository on the log.
 *
 * Relational state (`chronolog:sqlite`): `commits` (the exact Git commit object, base64, whose SHA-1
 * the reducer recomputes, so signatures, mergetags and any extra header round-trip), `parents`,
 * `refs`, `requests` and `settings`. A request is `(author, tx.operationId)`, the write's command id
 * (the caller's operation id): a retry of a recorded push or ref deletion changes nothing, and the
 * `request` query answers the first outcome.
 *
 * File bytes never enter the log: a commit names its root tree's content reference (`treeRef`,
 * a public `chronolog-blob-v2` blob or a private `authored-content-v1` reference). Readers verify
 * each tree and blob against the Git SHAs in the commit, so the reducer only bounds the declared
 * tree size.
 *
 * A push always stores its commits; only the ref moves. When a ref moved since the pusher read it
 * (a concurrent push ordered earlier) and the push is not a fast-forward of the new tip, or its
 * force-with-lease (`cas`) no longer holds, the push names its tip
 * `refs/conflicts/<branch>/<opId prefix>` instead of dropping it.
 *
 * Writes to a branch follow that branch's `$publications` policy (`shared/branch-policy.mjs`), so one policy
 * governs both the branch's source ref and its published release. Other refs, and storing commits,
 * need a writer or a publisher; force-pushing the default branch and choosing it need an
 * administrator; the mirror setting needs a publisher.
 */

const FORMAT = 'chronolog-source/v2';
const SHA1_HEX = /^[0-9a-f]{40}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const B64 = /^[A-Za-z0-9+/]*={0,2}$/;
// A push of this many commits stays well inside one page-log write's fuel (1,000,000; about 5,000 a commit)
const MAX_COMMITS_PER_PUSH = 64;
const MAX_COMMIT_BYTES = 256 * 1024;
const MAX_TREE_FILES = 100000;
const MAX_TREE_BYTES = 4 * 1024 * 1024 * 1024;
const MAX_REFS = 4096;
const MAX_PAGE = 256;
const MAX_LIST = 1024;
const CONFLICT_PREFIX = 'refs/conflicts/';

function isPublisherOrAdmin(ctx, author) {
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicPush === true) return true;
  return ctx.can('publisher', author) || ctx.can('administrator', author);
}

/** Who writes where no branch policy says otherwise: writers and publishers. */
function mayPush(ctx, author) {
  return isPublisherOrAdmin(ctx, author) || ctx.can('writer', author);
}

function branchOfRef(ref) {
  if (typeof ref !== 'string') return null;
  if (ref.startsWith('refs/heads/')) return ref.slice('refs/heads/'.length);
  if (ref.startsWith(CONFLICT_PREFIX)) {
    const rest = ref.slice(CONFLICT_PREFIX.length);
    const slash = rest.lastIndexOf('/');
    if (slash > 0) return rest.slice(0, slash);
  }
  return null;
}

function safeCan(ctx, cap, author, target) {
  try {
    return target !== undefined ? Boolean(ctx.can(cap, author, target)) : Boolean(ctx.can(cap, author));
  } catch {
    return false;
  }
}

function checkRefWriteAuth(ctx, tx, ref) {
  const author = tx.author;
  const cfg = ctx && ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.releaseTopic && typeof ref === 'string' && /^(?:refs\/(?:heads|releases)\/(?:staging|production)$|refs\/tags\/v)/.test(ref)) {
    const channel = ctx.topic(cfg.releaseTopic);
    const staged = channel?.staged;
    const planned = staged?.topics?.source;
    if (staged?.opId !== tx.opId || !Array.isArray(planned) || !planned.some(c => c.arguments.ref === ref && c.arguments.newSha === tx.payload.newSha)) {
      return { ok: false, code: 'source:release_approval_required' };
    }
    if (channel?.config?.ownerCI && channel.config.maintainers[0] === author && tx.payload.action === 'push' && safeCan(ctx, 'writer', author)) {
      return { ok: true, releaseMain: true };
    }
  }
  const pub = ref === undefined ? null : ctx.topic('$publications');
  const branches = pub && typeof pub === 'object' && pub.branches && typeof pub.branches === 'object' ? pub.branches : null;
  const branch = branchOfRef(ref);
  if (branch && branches && branches[branch] && branches[branch].policy) {
    return branchWriteAllowed(ctx, branchAdmissionOf(ctx), author, branches[branch].policy, a => isPublisherOrAdmin(ctx, a));
  }
  // Branch-scoped authority (AUTHORITY_MODEL.md + SOVEREIGN_UPDATES.md §3.3)
  const protectedBranches = cfg.protectedBranches && typeof cfg.protectedBranches === 'object' ? cfg.protectedBranches : null;
  if (branch && protectedBranches && protectedBranches[branch]) {
    const reqCap = protectedBranches[branch];
    if (typeof reqCap === 'string' && reqCap.length > 0) {
      if (isPublisherOrAdmin(ctx, author) || safeCan(ctx, reqCap, author, 'branch:' + branch) || safeCan(ctx, 'scope:' + reqCap, author)) {
        return { ok: true };
      }
      return { ok: false, code: 'branch_protected' };
    }
  }
  if (typeof ref === 'string' && ref.startsWith('refs/releases/')) {
    return isPublisherOrAdmin(ctx, author) ? { ok: true } : { ok: false, code: 'publisher_required' };
  }
  return tx.guest !== undefined || mayPush(ctx, author) ? { ok: true } : { ok: false, code: 'writer_required' };
}

function conflictRefFor(ref, opId) {
  const shortId = String(opId || '').slice(0, 12);
  let candidate;
  if (ref.startsWith('refs/heads/')) candidate = CONFLICT_PREFIX + ref.slice('refs/heads/'.length) + '/' + shortId;
  else if (ref.startsWith('refs/tags/')) candidate = CONFLICT_PREFIX + 'tags/' + ref.slice('refs/tags/'.length) + '/' + shortId;
  else candidate = CONFLICT_PREFIX + opId;
  return validRefName(candidate) ? candidate : CONFLICT_PREFIX + opId;
}

function configuredDefaultBranch(ctx) {
  const cfg = ctx && ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  return typeof cfg.defaultBranch === 'string' && validRefName('refs/heads/' + cfg.defaultBranch) ? cfg.defaultBranch : 'main';
}

function validRefName(ref) {
  if (typeof ref !== 'string' || ref.length === 0 || ref.length > 256) return false;
  if (
    !ref.startsWith('refs/heads/')
    && !ref.startsWith('refs/tags/')
    && !ref.startsWith('refs/proposals/')
    && !ref.startsWith('refs/releases/')
    && !ref.startsWith('refs/notes/')
    && !ref.startsWith(CONFLICT_PREFIX)
  ) return false;
  if (ref.includes('..') || ref.includes('@{') || ref.endsWith('.') || ref.endsWith('/')) return false;
  for (let i = 0; i < ref.length; i++) {
    const c = ref.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f || c === 0x7e || c === 0x5e || c === 0x3a || c === 0x3f || c === 0x2a || c === 0x5b || c === 0x5c) return false;
  }
  return !ref.split('/').some(part => !part || part.startsWith('.') || part.endsWith('.lock'));
}

// ---- bytes: base64 and SHA-1 (pure JS; QuickJS has neither atob nor a SHA-1 builtin) ----------

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_INDEX = (() => { const t = new Array(128).fill(-1); for (let i = 0; i < 64; i++) t[B64_ALPHABET.charCodeAt(i)] = i; return t; })();

function base64Bytes(text) {
  if (typeof text !== 'string' || text.length % 4 !== 0 || !B64.test(text)) return null;
  const pad = text.endsWith('==') ? 2 : text.endsWith('=') ? 1 : 0;
  const out = new Uint8Array((text.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < text.length; i += 4) {
    const a = B64_INDEX[text.charCodeAt(i)], b = B64_INDEX[text.charCodeAt(i + 1)];
    const c = text[i + 2] === '=' ? 0 : B64_INDEX[text.charCodeAt(i + 2)];
    const d = text[i + 3] === '=' ? 0 : B64_INDEX[text.charCodeAt(i + 3)];
    const n = (a << 18) | (b << 12) | (c << 6) | d;
    if (o < out.length) out[o++] = (n >>> 16) & 255;
    if (o < out.length) out[o++] = (n >>> 8) & 255;
    if (o < out.length) out[o++] = n & 255;
  }
  return out;
}

function sha1Hex(bytes) {
  const len = bytes.length;
  const padded = new Uint8Array(((len + 9 + 63) >>> 6) << 6);
  padded.set(bytes);
  padded[len] = 0x80;
  const bits = len * 8;
  const end = padded.length;
  padded[end - 4] = (bits >>> 24) & 255; padded[end - 3] = (bits >>> 16) & 255;
  padded[end - 2] = (bits >>> 8) & 255; padded[end - 1] = bits & 255;
  padded[end - 5] = Math.floor(bits / 0x100000000) & 255;
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Int32Array(80);
  for (let off = 0; off < end; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = (padded[j] << 24) | (padded[j + 1] << 16) | (padded[j + 2] << 8) | padded[j + 3];
    }
    for (let i = 16; i < 80; i++) { const v = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = (v << 1) | (v >>> 31); }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      const f = i < 20 ? ((b & c) | (~b & d)) + 0x5a827999
        : i < 40 ? (b ^ c ^ d) + 0x6ed9eba1
        : i < 60 ? ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdc
        : (b ^ c ^ d) + 0xca62c1d6;
      const t = (((a << 5) | (a >>> 27)) + f + e + w[i]) | 0;
      e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
  }
  let hex = '';
  for (const h of [h0, h1, h2, h3, h4]) hex += (h >>> 0).toString(16).padStart(8, '0');
  return hex;
}

function asciiPrefix(text) {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}

/** The Git object id of a raw commit body and the header fields the repository indexes. */
function parseCommit(raw) {
  if (raw.length === 0 || raw.length > MAX_COMMIT_BYTES) return null;
  const header = asciiPrefix('commit ' + raw.length + '\0');
  const full = new Uint8Array(header.length + raw.length);
  full.set(header); full.set(raw, header.length);
  const sha = sha1Hex(full);
  let headerEnd = -1;
  for (let i = 0; i + 1 < raw.length; i++) if (raw[i] === 10 && raw[i + 1] === 10) { headerEnd = i; break; }
  if (headerEnd < 0) return null;
  let text = '';
  for (let i = 0; i < headerEnd; i++) text += String.fromCharCode(raw[i]);
  const lines = text.split('\n');
  const tree = /^tree ([0-9a-f]{40})$/.exec(lines[0] || '');
  if (!tree) return null;
  const parents = [];
  let i = 1;
  for (; i < lines.length && lines[i].startsWith('parent '); i++) {
    const p = lines[i].slice(7);
    if (!SHA1_HEX.test(p) || parents.includes(p)) return null;
    parents.push(p);
  }
  if (parents.length > 64) return null;
  if (!(lines[i] || '').startsWith('author ')) return null;
  const committer = /^committer [^\n<>]*<[^\n<>]*> (\d{1,12}) [+-]\d{4}$/.exec(lines[i + 1] || '');
  if (!committer) return null;
  return { sha, treeSha: tree[1], parents, committedAt: Number(committer[1]) };
}

/** The Git object id of a raw annotated tag body and the header fields the repository indexes. */
function parseTag(raw) {
  if (raw.length === 0 || raw.length > MAX_COMMIT_BYTES) return null;
  const header = asciiPrefix('tag ' + raw.length + '\0');
  const full = new Uint8Array(header.length + raw.length);
  full.set(header); full.set(raw, header.length);
  const sha = sha1Hex(full);
  let headerEnd = raw.length;
  for (let i = 0; i + 1 < raw.length; i++) if (raw[i] === 10 && raw[i + 1] === 10) { headerEnd = i; break; }
  let text = '';
  for (let i = 0; i < headerEnd; i++) text += String.fromCharCode(raw[i]);
  const lines = text.split('\n');
  const obj = /^object ([0-9a-f]{40})$/.exec(lines[0] || '');
  const type = /^type (commit|tag|tree|blob)$/.exec(lines[1] || '');
  const tag = /^tag (.+)$/.exec(lines[2] || '');
  if (!obj || !type || !tag) return null;
  return { sha, targetSha: obj[1], targetType: type[1] };
}

/** A content reference naming a tree: public blob (hash) or private authored content (id). */
function cleanTreeRef(ref) {
  if (!ref || typeof ref !== 'object' || Array.isArray(ref)) return null;
  const keys = Object.keys(ref).sort().join(',');
  const okBytes = Number.isSafeInteger(ref.bytes) && ref.bytes > 0 && ref.bytes <= 16 * 1024 * 1024;
  const okType = typeof ref.mediaType === 'string' && ref.mediaType.length > 0 && ref.mediaType.length <= 256;
  if (ref.profile === 'chronolog-blob-v2' && keys === 'bytes,hash,mediaType,profile,visibility' &&
      ref.visibility === 'public' && HEX64.test(ref.hash) && okBytes && okType) {
    return { profile: ref.profile, visibility: 'public', hash: ref.hash, bytes: ref.bytes, mediaType: ref.mediaType };
  }
  const hasGroup = ref.group !== undefined;
  const okPrivateKeys = hasGroup
    ? keys === 'applicationId,bytes,epoch,group,id,mediaType,profile' && typeof ref.group === 'string' && HEX64.test(ref.group)
    : keys === 'applicationId,bytes,epoch,id,mediaType,profile';
  if (ref.profile === 'authored-content-v1' && okPrivateKeys &&
      HEX64.test(ref.applicationId) && HEX64.test(ref.id) && Number.isSafeInteger(ref.epoch) && ref.epoch >= 0 && okBytes && okType) {
    return { profile: ref.profile, applicationId: ref.applicationId, id: ref.id, epoch: ref.epoch, ...(hasGroup ? { group: ref.group } : {}), bytes: ref.bytes, mediaType: ref.mediaType };
  }
  return null;
}

// ---- SQL ----------------------------------------------------------------------------------------

function ensureSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS commits (
      sha TEXT PRIMARY KEY,
      raw TEXT NOT NULL,
      tree_sha TEXT NOT NULL,
      tree_ref TEXT NOT NULL,
      tree_hash TEXT NOT NULL,
      files INTEGER NOT NULL,
      bytes INTEGER NOT NULL,
      committed_at INTEGER NOT NULL,
      generation INTEGER NOT NULL,
      op_id TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS commits_time ON commits(committed_at DESC, sha DESC);
    CREATE TABLE IF NOT EXISTS parents (
      child TEXT NOT NULL,
      idx INTEGER NOT NULL,
      parent TEXT NOT NULL,
      PRIMARY KEY (child, idx)
    );
    CREATE INDEX IF NOT EXISTS parents_parent ON parents(parent);
    CREATE TABLE IF NOT EXISTS tags (
      sha TEXT PRIMARY KEY,
      raw TEXT NOT NULL,
      target_sha TEXT NOT NULL,
      target_type TEXT NOT NULL,
      op_id TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS refs (
      name TEXT PRIMARY KEY,
      sha TEXT NOT NULL,
      op_id TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS requests (
      author TEXT NOT NULL,
      operation_id TEXT NOT NULL,
      op_id TEXT NOT NULL,
      ref TEXT,
      sha TEXT,
      outcome TEXT NOT NULL,
      conflict_ref TEXT,
      PRIMARY KEY (author, operation_id)
    );
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `, [], { mode: 'admin' });
}

function rootOf(state) {
  return state && typeof state === 'object' && state.format === FORMAT && typeof state.dbRoot === 'string' ? state.dbRoot : null;
}


const one = (db, sql, params) => { const r = db.query(sql, params); return r.rows.length ? r.rows[0] : null; };
const setting = (db, key) => { const row = one(db, 'SELECT value FROM settings WHERE key = ?', [key]); return row ? row[0] : null; };
const refSha = (db, name) => { const row = one(db, 'SELECT sha FROM refs WHERE name = ?', [name]); return row ? row[0] : null; };
const generationOf = (db, sha) => { const row = one(db, 'SELECT generation FROM commits WHERE sha = ?', [sha]); return row ? row[0] : null; };
const tagRowOf = (db, sha) => one(db, 'SELECT sha, raw, target_sha, target_type FROM tags WHERE sha = ?', [sha]);
const objectExists = (db, sha) => generationOf(db, sha) !== null || tagRowOf(db, sha) !== null;

/** Peel an annotated tag chain down to a commit SHA (up to 8 hops), or null. */
function peelToCommit(db, sha) {
  let cur = sha;
  for (let i = 0; i < 8 && cur; i++) {
    if (generationOf(db, cur) !== null) return cur;
    const tag = tagRowOf(db, cur);
    if (!tag) return null;
    cur = tag[2];
  }
  return null;
}

/** Whether \`ancestor\` is reachable from \`descendant\` (generation numbers prune the walk). */
function isAncestor(db, ancestor, descendant) {
  if (ancestor === descendant) return true;
  const gen = generationOf(db, ancestor);
  const top = generationOf(db, descendant);
  if (gen === null || top === null || gen >= top) return false;
  return one(db, `WITH RECURSIVE walk(sha) AS (
      SELECT ? UNION
      SELECT p.parent FROM parents p JOIN walk w ON p.child = w.sha JOIN commits c ON c.sha = p.parent WHERE c.generation >= ?
    ) SELECT 1 FROM walk WHERE sha = ? LIMIT 1`, [descendant, gen, ancestor]) !== null;
}

function defaultBranch(db, ctx) { return setting(db, 'defaultBranch') || configuredDefaultBranch(ctx); }

function resolve(db, ctx, name, peel) {
  let sha = null;
  if (name === undefined || name === null || name === '' || name === 'HEAD') sha = refSha(db, 'refs/heads/' + defaultBranch(db, ctx));
  else if (typeof name === 'string' && name.length <= 256) {
    for (const candidate of [name, 'refs/heads/' + name, 'refs/tags/' + name]) {
      const found = refSha(db, candidate);
      if (found) { sha = found; break; }
    }
    if (!sha && SHA1_HEX.test(name) && objectExists(db, name)) sha = name;
  }
  if (!sha) return null;
  return peel ? peelToCommit(db, sha) : sha;
}

const COMMIT_COLUMNS = 'c.sha, c.raw, c.tree_sha, c.tree_ref, c.tree_hash, c.files, c.bytes, c.committed_at, c.generation';
function commitRow(db, row) {
  const parents = db.query('SELECT parent FROM parents WHERE child = ? ORDER BY idx', [row[0]]).rows.map(r => r[0]);
  return { sha: row[0], raw: row[1], treeSha: row[2], treeRef: JSON.parse(row[3]), treeHash: row[4], files: row[5], bytes: row[6], committedAt: row[7], generation: row[8], parents };
}

function boundedLimit(value, fallback) {
  return Number.isSafeInteger(value) && value > 0 ? Math.min(value, MAX_PAGE) : fallback;
}

function push(db, ctx, tx, input) {
  const batch = input.commits === undefined ? [] : input.commits;
  if (!Array.isArray(batch) || batch.length > MAX_COMMITS_PER_PUSH) return { ok: false, code: 'source:batch_too_large' };
  const added = [];
  for (const item of batch) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return { ok: false, code: 'source:invalid_commit' };
    const raw = base64Bytes(item.raw);
    const parsed = raw && parseCommit(raw);
    if (!parsed) return { ok: false, code: 'source:invalid_commit' };
    if (item.sha !== undefined && item.sha !== parsed.sha) return { ok: false, code: 'source:commit_hash_mismatch', detail: parsed.sha };
    const treeRef = cleanTreeRef(item.treeRef);
    if (!treeRef) return { ok: false, code: 'source:invalid_tree_ref', detail: parsed.sha };
    if (typeof item.treeHash !== 'string' || !HEX64.test(item.treeHash)) return { ok: false, code: 'source:invalid_tree_ref', detail: parsed.sha };
    if (!Number.isSafeInteger(item.files) || item.files < 0 || item.files > MAX_TREE_FILES) return { ok: false, code: 'source:tree_too_large', detail: parsed.sha };
    if (!Number.isSafeInteger(item.bytes) || item.bytes < 0 || item.bytes > MAX_TREE_BYTES) return { ok: false, code: 'source:tree_too_large', detail: parsed.sha };
    if (one(db, 'SELECT 1 FROM commits WHERE sha = ?', [parsed.sha])) continue;
    let generation = 1;
    for (const p of parsed.parents) {
      const g = generationOf(db, p);
      if (g === null) return { ok: false, code: 'source:missing_parent', detail: p };
      if (g + 1 > generation) generation = g + 1;
    }
    db.exec('INSERT INTO commits(sha, raw, tree_sha, tree_ref, tree_hash, files, bytes, committed_at, generation, op_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [parsed.sha, item.raw, parsed.treeSha, JSON.stringify(treeRef), item.treeHash, item.files, item.bytes, parsed.committedAt, generation, tx.opId], { mode: 'admin' });
    parsed.parents.forEach((p, idx) => db.exec('INSERT INTO parents(child, idx, parent) VALUES(?, ?, ?)', [parsed.sha, idx, p], { mode: 'admin' }));
    added.push(parsed.sha);
  }

  const tagBatch = input.tags === undefined ? [] : input.tags;
  if (!Array.isArray(tagBatch) || tagBatch.length > MAX_COMMITS_PER_PUSH) return { ok: false, code: 'source:batch_too_large' };
  for (const item of tagBatch) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return { ok: false, code: 'source:invalid_tag' };
    const raw = base64Bytes(item.raw);
    const parsed = raw && parseTag(raw);
    if (!parsed) return { ok: false, code: 'source:invalid_tag' };
    if (item.sha !== undefined && item.sha !== parsed.sha) return { ok: false, code: 'source:tag_hash_mismatch', detail: parsed.sha };
    if (tagRowOf(db, parsed.sha)) continue;
    // The repository holds commits and tags as objects (trees and blobs live in content storage
    // under their commits), so a tag of a tree or blob could never be fetched back.
    if (parsed.targetType !== 'commit' && parsed.targetType !== 'tag') return { ok: false, code: 'source:unsupported_tag_target', detail: parsed.targetSha };
    if ((parsed.targetType === 'commit' && generationOf(db, parsed.targetSha) === null) ||
        (parsed.targetType === 'tag' && !tagRowOf(db, parsed.targetSha))) {
      return { ok: false, code: 'source:missing_tag_target', detail: parsed.targetSha };
    }
    db.exec('INSERT INTO tags(sha, raw, target_sha, target_type, op_id) VALUES(?, ?, ?, ?, ?)',
      [parsed.sha, item.raw, parsed.targetSha, parsed.targetType, tx.opId], { mode: 'admin' });
    added.push(parsed.sha);
  }

  if (input.ref === undefined) return { ok: true, ref: null, sha: null, outcome: 'stored', conflictRef: null, oldSha: null, added };

  const ref = input.ref;
  if (!validRefName(ref) || ref.startsWith(CONFLICT_PREFIX)) return { ok: false, code: 'source:invalid_ref' };
  const newSha = input.newSha;
  const allowTagTarget = ref.startsWith('refs/tags/');
  if (!SHA1_HEX.test(newSha || '') || (allowTagTarget ? !objectExists(db, newSha) : generationOf(db, newSha) === null)) {
    return { ok: false, code: 'source:missing_target_commit', detail: newSha };
  }
  const expected = input.expectedOldSha === undefined ? null : input.expectedOldSha;
  if (expected !== null && !SHA1_HEX.test(expected)) return { ok: false, code: 'source:invalid_sha' };
  const force = input.force === true;
  const cas = input.cas === true;
  if (force && ref === 'refs/heads/' + defaultBranch(db, ctx) && !ctx.can('administrator', tx.author)) {
    return { ok: false, code: 'source:admin_required_for_force' };
  }
  const current = refSha(db, ref);
  if (ctx.config?.releaseTopic && ref.startsWith('refs/tags/v') && current !== null && current !== newSha) {
    return { ok: false, code: 'source:immutable_release_tag' };
  }
  // The pusher's view still holds (or the push is forced without a lease): only a non-fast-forward
  // without force is refused. The ref moved since the pusher read it: a fast-forward of the new tip
  // still applies; anything else, and every push whose lease (`cas`: force-with-lease) no longer
  // holds, keeps its commits under refs/conflicts/<branch>/<short-opId> for its author to merge. A
  // lease that held when pushed can stop holding once an earlier concurrent push arrives, so the
  // commits are kept rather than refused.
  let outcome;
  if (current === newSha) outcome = 'unchanged';
  else if (cas && current !== expected) outcome = 'conflict';
  else if (current === expected || force) {
    if (!force && current !== null && !isAncestor(db, current, newSha)) return { ok: false, code: 'non_fast_forward', detail: ref };
    outcome = 'updated';
  } else outcome = current === null || isAncestor(db, current, newSha) ? 'updated' : 'conflict';

  let conflictRef = null;
  const target = outcome === 'conflict' ? (conflictRef = conflictRefFor(ref, tx.opId)) : ref;
  if (outcome !== 'unchanged') {
    if (!refSha(db, target) && one(db, 'SELECT COUNT(*) FROM refs', [])[0] >= MAX_REFS) {
      if (outcome !== 'conflict') return { ok: false, code: 'source:too_many_refs' };
      conflictRef = null; // the commits stay stored and addressable by SHA
    } else {
      db.exec('INSERT INTO refs(name, sha, op_id) VALUES(?, ?, ?) ON CONFLICT(name) DO UPDATE SET sha = excluded.sha, op_id = excluded.op_id', [target, newSha, tx.opId], { mode: 'admin' });
    }
  }
  return { ok: true, ref, sha: newSha, outcome, conflictRef, oldSha: current, added };
}

/** The recorded request `(author, operationId)`, if any. */
function requestOf(db, author, operationId) {
  if (typeof operationId !== 'string' || operationId.length === 0 || operationId.length > 512) return null;
  return one(db, 'SELECT op_id, ref, sha, outcome, conflict_ref FROM requests WHERE author = ? AND operation_id = ?', [author, operationId]);
}

function recordRequest(db, tx, result) {
  if (typeof tx.operationId !== 'string' || tx.operationId.length === 0 || tx.operationId.length > 512) return;
  db.exec('INSERT OR REPLACE INTO requests(author, operation_id, op_id, ref, sha, outcome, conflict_ref) VALUES(?, ?, ?, ?, ?, ?, ?)',
    [tx.author, tx.operationId, tx.opId, result.ref, result.sha, result.outcome, result.conflictRef], { mode: 'admin' });
}

/** A Git remote URL safe to keep on the log: no credentials, query or fragment. */
function cleanMirrorUrl(url) {
  // eslint-disable-next-line no-control-regex -- control characters are exactly what is refused
  if (typeof url !== 'string' || url.length === 0 || url.length > 2048 || /[\s\u0000-\u001f\u007f?#]/.test(url)) return null;
  const scheme = /^([a-z][a-z0-9+.-]*):\/\/([^/]*)/i.exec(url);
  return scheme && scheme[2].includes('@') ? null : url;
}

const MAIN = 'refs/heads/main';
const KEY = /^[0-9a-f]{3904}$/;
const protection = db => JSON.parse(setting(db, 'mainApproval') || 'null');

function distinctKeys(...keys) {
  return keys.every(k => typeof k === 'string' && KEY.test(k)) && new Set(keys).size === keys.length;
}

// The replacement owner signs the transaction as a current administrator.
// The independent offline key signs only this repository and policy transition.
function recoveryReview(ctx, policy, topic, owner, server, recovery) {
  if (!policy || !ctx.logId || topic !== policy.topic || !distinctKeys(owner, server, recovery) ||
      !distinctKeys(policy.owner, policy.server, policy.recovery, recovery) ||
      [policy.recovery, policy.server].includes(owner) || [policy.recovery, policy.owner].includes(server)) return null;
  const body = { log: ctx.logId, topic, mode: policy.mode, revision: policy.revision,
    previous: sha256(policy.recovery), owner: sha256(owner), server: sha256(server), recovery: sha256(recovery) };
  return { body, message: 'chronolog/source/recover/v1:' + sha256(canonicalJson(body)) };
}

// A branch is the proposal. Bind both ref revisions (including a move away and
// back), the content commitment and the repository identity to the confirmation.
function mergeReview(db, ctx, policy, topic, from, author) {
  if (!policy || !ctx.logId || topic !== policy.topic || !validRefName(from) || !from.startsWith('refs/heads/') || from === MAIN ||
      typeof author !== 'string' || !KEY.test(author) || (policy.mode === 'dual' && author !== policy.owner)) return null;
  const tip = name => one(db, 'SELECT sha, op_id FROM refs WHERE name = ?', [name]);
  const source = tip(from);
  const target = tip(MAIN);
  if (!source || (target && (source[0] === target[0] || !isAncestor(db, target[0], source[0])))) return null;
  const tree = one(db, 'SELECT tree_hash, tree_ref FROM commits WHERE sha = ?', [source[0]]);
  if (!tree) return null;
  const body = { log: ctx.logId, topic, from, source, target, to: MAIN, treeHash: tree[0],
    content: sha256(tree[1]), author: sha256(author), mode: policy.mode, revision: policy.revision, server: sha256(policy.server) };
  return { from, head: source[0], base: target?.[0] ?? null, treeHash: tree[0], mode: policy.mode,
    server: policy.server, body, message: 'chronolog/source/merge/v1:' + sha256(canonicalJson(body)) };
}

function approvedMerge(db, ctx, tx, policy, input) {
  const review = mergeReview(db, ctx, policy, tx.updates?.[tx.updateIndex]?.topic, input.from, tx.author);
  if (!review || input.message !== review.message) return { ok: false, code: 'source:review_changed' };
  const age = tx.authorTimestampMs - input.issued;
  if (!Number.isSafeInteger(input.issued) || age < 0 || age > 300000 ||
      typeof input.signature !== 'string' || !/^[0-9a-f]{6618}$/.test(input.signature) ||
      !verifyMLDSA65(policy.server, review.message + ':' + input.issued, input.signature)) {
    return { ok: false, code: 'source:invalid_approval' };
  }
  return push(db, ctx, tx, { ref: MAIN, expectedOldSha: review.base, newSha: review.head, cas: true });
}

export const sourceRepo = {
  reduce(state, tx, ctx) {
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, code: 'source:invalid_input' };
    const action = typeof input.action === 'string' ? input.action : (typeof input.command === 'string' ? input.command : (typeof tx.intent === 'string' ? tx.intent : ''));
    if (action === 'applyFrom') {
      // Apply the writes another topic of this domain staged for this same operation (a machine
      // command's: `{ staged: { opId, topics: { [topic]: [{ command, arguments }] } } }`), all or none.
      const self = Array.isArray(tx.updates) && Number.isSafeInteger(tx.updateIndex) ? tx.updates[tx.updateIndex] : null;
      const fromTopic = typeof input.topic === 'string' ? input.topic : (input.arguments && typeof input.arguments.topic === 'string' ? input.arguments.topic : null);
      const source = fromTopic !== null && typeof ctx.topic === 'function' ? ctx.topic(fromTopic) : null;
      const staged = source && typeof source === 'object' ? source.staged : null;
      if (!self || typeof self.topic !== 'string' || !staged || staged.opId !== tx.opId || !staged.topics || typeof staged.topics !== 'object') {
        return { ok: false, code: 'source:nothing_to_apply' };
      }
      const commands = staged.topics[self.topic] ?? [];
      if (!Array.isArray(commands)) return { ok: false, code: 'source:invalid_input' };
      let next = state;
      const events = [];
      for (let i = 0; i < commands.length; i++) {
        const c = commands[i];
        if (!c || typeof c.command !== 'string' || c.command === 'applyFrom') return { ok: false, code: 'source:invalid_input' };
        const subOpId = typeof tx.operationId === 'string' && tx.operationId.length > 0 ? `${tx.operationId}:${i}` : tx.operationId;
        const out = sourceRepo.reduce(next, { ...tx, operationId: subOpId, payload: { ...(c.arguments || {}), action: c.command } }, ctx);
        if (!out || out.ok !== true) return out || { ok: false, code: 'source:rejected' };
        next = out.state;
        if (Array.isArray(out.events)) for (const e of out.events) events.push(e);
      }
      return { ok: true, state: next, events };
    }
    if (!['protectMain', 'recoverMain', 'mergeMain', 'push', 'deleteRef', 'setDefaultBranch', 'setMirror'].includes(action)) return { ok: false, code: 'source:unknown_action' };
    if (action === 'mergeMain' && (input.ref !== MAIN || tx.updates?.length !== 1 || tx.updates[0].input?.action !== 'mergeMain')) {
      return { ok: false, code: 'source:invalid_input' };
    }
    let releaseMain = false;
    if (action === 'setDefaultBranch' || action === 'protectMain' || action === 'recoverMain') {
      if (!ctx.can('administrator', tx.author)) return { ok: false, code: 'admin_required' };
    } else if (action === 'setMirror') {
      if (!isPublisherOrAdmin(ctx, tx.author)) return { ok: false, code: 'publisher_required' };
    } else {
      const auth = checkRefWriteAuth(ctx, tx, input.ref);
      if (!auth.ok) return auth;
      releaseMain = auth.releaseMain === true;
    }
    return withDb(rootOf(state), db => {
      ensureSchema(db);
      // A retry of a recorded request (one command id, signed again) changes nothing: it never
      // acts on a ref state its caller did not see
      if ((action === 'push' || action === 'deleteRef') && rootOf(state) !== null && requestOf(db, tx.author, tx.operationId) !== null) {
        return { ok: true, state };
      }
      if (releaseMain && resolve(db, ctx, MAIN) !== input.newSha) return { ok: false, code: 'source:release_main_required' };
      let events;
      const policy = protection(db);
      if (policy && (action === 'setDefaultBranch' || ((action === 'push' || action === 'deleteRef') && input.ref === MAIN))) {
        return { ok: false, code: 'source:approval_required' };
      }
      if (action === 'protectMain') {
        const topic = tx.updates?.[tx.updateIndex]?.topic;
        if (policy || !ctx.logId || defaultBranch(db, ctx) !== 'main' || typeof topic !== 'string' || !['dual', 'server'].includes(input.mode) ||
            !distinctKeys(tx.author, input.server, input.recovery)) {
          return { ok: false, code: 'source:invalid_policy' };
        }
        const enrolled = { topic, mode: input.mode, server: input.server, recovery: input.recovery, owner: tx.author, revision: tx.opId };
        db.exec('INSERT INTO settings(key, value) VALUES(?, ?)', ['mainApproval', JSON.stringify(enrolled)], { mode: 'admin' });
        events = [{ topic: 'source.protected', payload: { mode: input.mode } }];
      } else if (action === 'recoverMain') {
        const review = recoveryReview(ctx, policy, tx.updates?.[tx.updateIndex]?.topic, tx.author, input.server, input.recovery);
        if (!review || tx.updates.length !== 1 || typeof input.signature !== 'string' || !/^[0-9a-f]{6618}$/.test(input.signature) ||
            !verifyMLDSA65(policy.recovery, review.message, input.signature)) {
          return { ok: false, code: 'source:invalid_recovery' };
        }
        const nextPolicy = { ...policy, owner: tx.author, server: input.server, recovery: input.recovery, revision: tx.opId };
        db.exec('UPDATE settings SET value = ? WHERE key = ?', [JSON.stringify(nextPolicy), 'mainApproval'], { mode: 'admin' });
        events = [{ topic: 'source.recovered', payload: review.body }];
      } else if (action === 'push' || action === 'mergeMain') {
        const result = action === 'push' ? push(db, ctx, tx, input) : approvedMerge(db, ctx, tx, policy, input);
        if (!result.ok) return result;
        if (ctx.config?.releaseTopic && result.outcome === 'conflict' && ctx.topic(ctx.config.releaseTopic)?.staged?.opId === tx.opId) return { ok: false, code: 'source:release_conflict' };
        recordRequest(db, tx, result);
        events = [{ topic: 'source.push', payload: { ref: result.ref, oldSha: result.oldSha, newSha: result.sha, outcome: result.outcome, conflictRef: result.conflictRef, added: result.added.length } }];
      } else if (action === 'deleteRef') {
        const ref = input.ref;
        if (!validRefName(ref)) return { ok: false, code: 'source:invalid_ref' };
        if (ref === 'refs/heads/' + defaultBranch(db, ctx)) return { ok: false, code: 'source:cannot_delete_default_branch' };
        const current = refSha(db, ref);
        if (!current) return { ok: false, code: 'source:ref_not_found' };
        if (input.expectedOldSha !== undefined && input.expectedOldSha !== current) return { ok: false, code: 'non_fast_forward', detail: ref };
        db.exec('DELETE FROM refs WHERE name = ?', [ref], { mode: 'admin' });
        recordRequest(db, tx, { ref, sha: null, outcome: 'deleted', conflictRef: null });
        events = [{ topic: 'source.delete_ref', payload: { ref, oldSha: current } }];
      } else if (action === 'setDefaultBranch') {
        if (typeof input.branch !== 'string' || !validRefName('refs/heads/' + input.branch)) return { ok: false, code: 'source:invalid_branch' };
        db.exec('INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)', ['defaultBranch', input.branch], { mode: 'admin' });
        events = [{ topic: 'source.default_branch', payload: { branch: input.branch } }];
      } else {
        const mirror = {};
        if (input.url !== null) {
          const url = cleanMirrorUrl(input.url);
          if (!url) return { ok: false, code: 'source:invalid_mirror' };
          if (input.lastSha !== undefined && !SHA1_HEX.test(input.lastSha)) return { ok: false, code: 'source:invalid_mirror' };
          mirror.url = url;
          if (input.lastSha !== undefined) mirror.lastSha = input.lastSha;
          db.exec('INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)', ['mirror', JSON.stringify(mirror)], { mode: 'admin' });
        } else db.exec('DELETE FROM settings WHERE key = ?', ['mirror'], { mode: 'admin' });
        events = [{ topic: 'source.mirror', payload: mirror }];
      }
      return { ok: true, state: { format: FORMAT, dbRoot: db.commit() }, events };
    });
  },

  /**
   * Bounded, paginated reads (every listing takes \`limit\` up to 256 and returns \`cursor\`):
   * summary | refs | resolve | commits | log | ancestry | has | request.
   */
  query(state, query, ctx) {
    const q = query && typeof query === 'object' ? query : {};
    const kind = typeof q.kind === 'string' ? q.kind : 'summary';
    const root = rootOf(state);
    if (!root) {
      const branch = configuredDefaultBranch(ctx);
      if (kind === 'summary') return { format: FORMAT, defaultBranch: branch, head: null, refCount: 0, commitCount: 0, mirror: null };
      if (kind === 'refs') return { defaultBranch: branch, refs: [], cursor: null };
      if (kind === 'log' || kind === 'commits') return { head: null, commits: [], cursor: null };
      if (kind === 'tags') return { tags: [] };
      if (kind === 'has') return { present: [] };
      return null;
    }
    return withDb(root, db => {
      if (kind === 'mainApproval') return protection(db);
      if (kind === 'recoveryReview') return recoveryReview(ctx, protection(db), q.topic, q.owner, q.server, q.recovery);
      if (kind === 'mergeReview') return mergeReview(db, ctx, protection(db), q.topic, q.from, q.author);
      if (kind === 'summary') {
        const mirror = setting(db, 'mirror');
        return {
          format: FORMAT,
          defaultBranch: defaultBranch(db, ctx),
          head: resolve(db, ctx, null),
          refCount: one(db, 'SELECT COUNT(*) FROM refs', [])[0],
          commitCount: one(db, 'SELECT COUNT(*) FROM commits', [])[0],
          mirror: mirror ? JSON.parse(mirror) : null,
        };
      }
      if (kind === 'refs') {
        const limit = boundedLimit(q.limit, MAX_PAGE);
        const after = typeof q.cursor === 'string' ? q.cursor : '';
        const prefix = typeof q.prefix === 'string' ? q.prefix : 'refs/';
        const rows = db.query('SELECT name, sha, op_id FROM refs WHERE name > ? AND substr(name, 1, ?) = ? ORDER BY name LIMIT ?', [after, prefix.length, prefix, limit + 1]).rows;
        const page = rows.slice(0, limit);
        return { defaultBranch: defaultBranch(db, ctx), refs: page.map(r => ({ name: r[0], sha: r[1], opId: r[2] })), cursor: rows.length > limit ? page[page.length - 1][0] : null };
      }
      if (kind === 'resolve') return { sha: resolve(db, ctx, q.ref, q.peel === true) };
      if (kind === 'commits') {
        const shas = Array.isArray(q.shas) ? q.shas.filter(s => typeof s === 'string' && SHA1_HEX.test(s)).slice(0, MAX_PAGE) : [];
        const commits = [];
        for (const sha of shas) {
          const row = one(db, 'SELECT ' + COMMIT_COLUMNS + ' FROM commits c WHERE c.sha = ?', [sha]);
          if (row) commits.push(commitRow(db, row));
        }
        return { commits };
      }
      if (kind === 'tags') {
        const shas = Array.isArray(q.shas) ? q.shas.filter(s => typeof s === 'string' && SHA1_HEX.test(s)).slice(0, MAX_PAGE) : [];
        const tags = [];
        for (const sha of shas) {
          const row = tagRowOf(db, sha);
          if (row) tags.push({ sha: row[0], raw: row[1], targetSha: row[2], targetType: row[3] });
        }
        return { tags };
      }
      if (kind === 'log') {
        const head = resolve(db, ctx, q.ref, true);
        const limit = boundedLimit(q.limit, 32);
        if (!head) return { head: null, commits: [], cursor: null };
        const cursor = typeof q.cursor === 'string' && /^\d{1,12}:[0-9a-f]{40}$/.test(q.cursor) ? q.cursor.split(':') : null;
        const rows = db.query(`WITH RECURSIVE walk(sha) AS (
            SELECT ? UNION SELECT p.parent FROM parents p JOIN walk w ON p.child = w.sha
          ) SELECT ${COMMIT_COLUMNS} FROM commits c JOIN walk w ON w.sha = c.sha
          ${cursor ? 'WHERE (c.committed_at < ? OR (c.committed_at = ? AND c.sha < ?))' : ''}
          ORDER BY c.committed_at DESC, c.sha DESC LIMIT ?`,
          cursor ? [head, Number(cursor[0]), Number(cursor[0]), cursor[1], limit + 1] : [head, limit + 1]).rows;
        const page = rows.slice(0, limit).map(row => commitRow(db, row));
        const last = page[page.length - 1];
        return { head, commits: page, cursor: rows.length > limit ? last.committedAt + ':' + last.sha : null };
      }
      if (kind === 'ancestry') {
        const ancestor = resolve(db, ctx, q.ancestor, true), descendant = resolve(db, ctx, q.descendant, true);
        return { ancestor, descendant, isAncestor: Boolean(ancestor && descendant && isAncestor(db, ancestor, descendant)) };
      }
      if (kind === 'has') {
        const shas = Array.isArray(q.shas) ? q.shas.filter(s => typeof s === 'string' && SHA1_HEX.test(s)).slice(0, MAX_LIST) : [];
        return { present: shas.filter(sha => objectExists(db, sha)) };
      }
      if (kind === 'request') {
        if (typeof q.author !== 'string' || typeof q.operationId !== 'string') return null;
        const row = requestOf(db, q.author, q.operationId);
        return row ? { opId: row[0], ref: row[1], sha: row[2], outcome: row[3], conflictRef: row[4] } : null;
      }
      return null;
    });
  },
};
