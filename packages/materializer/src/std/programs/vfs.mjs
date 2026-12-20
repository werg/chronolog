import { read as blobRead, size as blobSize } from 'chronolog:blob';
import { open as openPageFile } from 'chronolog:pages';
import {
  createEmpty as prollyEmpty,
  get as prollyGet,
  mutate as prollyMutate,
  range as prollyRange,
} from 'chronolog:prolly';
import { sha256 } from 'chronolog:crypto';
import { componentProgram } from 'chronolog/reducer';

const VFS_FORMAT = 'chronolog-vfs/v2';
const VFS_PROLLY_DOMAIN = 'chronolog/vfs/dentry/v1';
const VALID_CONCURRENCY = new Set(['conflict-fork', 'strict-cas', 'append-only', 'lww']);
const TREE_ROOT_REF = /^cas:sha256-[0-9a-f]{64}$/;
/** Bytes copied per read when a file stored by reference moves into pages. */
const REF_COPY_BYTES = 1024 * 1024;

function canWrite(ctx, tx) {
  if (tx.guest !== undefined) return true;
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicWrite === true) return true;
  return ctx.can('writer', tx.author);
}

function normalizePath(raw) {
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.includes('\0') || raw.includes('\\')) return null;
  const parts = raw.split('/').filter(Boolean);
  if (parts.length === 0) return '/';
  for (const p of parts) {
    if (p === '.' || p === '..' || p.length > 255) return null;
  }
  return '/' + parts.join('/');
}

function beneath(path, prefix) {
  return prefix === '/' || path === prefix || path.startsWith(prefix + '/');
}

function pathPolicy(ctx) {
  const policy = ctx.config?.policy;
  if (policy === undefined) return {};
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) return null;
  const home = policy.homePrefix === undefined ? undefined : normalizePath(policy.homePrefix);
  if (home === null || home === '/' || (home !== undefined && typeof policy.accountsTopic !== 'string')) return null;
  const admins = policy.adminPaths === undefined ? [] : Array.isArray(policy.adminPaths) ? policy.adminPaths.map(normalizePath) : null;
  if (!admins || admins.includes(null)) return null;
  const locks = [];
  if (policy.lockedPaths !== undefined) {
    if (!Array.isArray(policy.lockedPaths)) return null;
    for (const entry of policy.lockedPaths) {
      const prefix = normalizePath(entry?.prefix);
      if (!prefix || typeof entry.topic !== 'string' || !entry.topic || typeof entry.flag !== 'string' || !entry.flag) return null;
      locks.push({ prefix, topic: entry.topic, flag: entry.flag });
    }
  }
  const max = policy.maxFileBytes;
  if (max !== undefined && (!Number.isSafeInteger(max) || max < 0)) return null;
  return { home, accountsTopic: policy.accountsTopic, admins, locks, max };
}

function pathDenial(policy, path, tx, ctx, action) {
  if (policy.admins === undefined || ctx.can('administrator', tx.author)) return null;
  // Removing or moving a directory also touches every protected prefix below it.
  const subtree = action === 'delete' || action === 'move';
  const touches = prefix => beneath(path, prefix) || (subtree && beneath(prefix, path));
  if (policy.admins.some(touches)) return 'vfs:admin_only';
  if (policy.locks.some(({ prefix, topic, flag }) => {
    if (!touches(prefix)) return false;
    const source = ctx.topic(topic);
    return source != null && Object.hasOwn(source, flag) && Boolean(source[flag]);
  })) return 'vfs:path_locked';
  if (policy.home && touches(policy.home)) {
    if (path === policy.home && action === 'mkdir') return null;
    const id = typeof tx.account === 'string' && tx.account !== '' ? tx.account : String(tx.author);
    const principal = /^[A-Za-z0-9_.-]{1,128}$/.test(id) ? id : 'sha256-' + sha256(id);
    const accounts = ctx.topic(policy.accountsTopic)?.accounts;
    const user = accounts && Object.hasOwn(accounts, principal) ? accounts[principal]?.user : null;
    if (typeof user !== 'string' || !user || normalizePath('/' + user) !== '/' + user || user.includes('/') ||
        !beneath(path, policy.home + '/' + user)) return 'vfs:home_denied';
  }
  return null;
}

function parentPath(p) {
  if (p === '/') return null;
  const idx = p.lastIndexOf('/');
  return idx <= 0 ? '/' : p.slice(0, idx);
}

function conflictPathFor(path, author, opId) {
  const slash = path.lastIndexOf('/');
  const dir = path.slice(0, slash + 1);
  const name = path.slice(slash + 1);
  const dot = name.lastIndexOf('.');
  const tag = ' (conflict-' + String(author).slice(0, 8) + '-' + String(opId).slice(0, 6) + ')';
  if (dot > 0) return dir + name.slice(0, dot) + tag + name.slice(dot);
  return dir + name + tag;
}

function getEntry(treeRoot, path) {
  if (!treeRoot) return null;
  const raw = prollyGet(treeRoot, path);
  return raw === null ? null : JSON.parse(raw);
}

function normalizeState(state, readOnly) {
  if (state && typeof state === 'object' && typeof state.treeRoot === 'string' && TREE_ROOT_REF.test(state.treeRoot)) {
    return {
      format: VFS_FORMAT,
      treeRoot: state.treeRoot,
      nextIno: Number.isSafeInteger(state.nextIno) && state.nextIno > 1 ? state.nextIno : 2,
    };
  }
  if (readOnly) {
    return { format: VFS_FORMAT, treeRoot: null, nextIno: 2 };
  }
  const emptyRoot = prollyEmpty({ keyMode: 'order-keyed', domain: VFS_PROLLY_DOMAIN });
  const rootEntry = { kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, createdAtMs: 0, updatedAtMs: 0 };
  const treeRoot = prollyMutate(emptyRoot, [{ type: 'set', key: '/', value: JSON.stringify(rootEntry) }]);
  return { format: VFS_FORMAT, treeRoot, nextIno: 2 };
}

function planEnsureParents(cur, path, nowMs, author, ops) {
  let p = parentPath(path);
  const missing = [];
  while (p) {
    const existing = getEntry(cur.treeRoot, p);
    if (existing) {
      if (existing.kind !== 'dir') return false;
      break;
    }
    missing.push(p);
    p = parentPath(p);
  }
  for (let i = missing.length - 1; i >= 0; i--) {
    const dirPath = missing[i];
    const entry = {
      kind: 'dir',
      ino: cur.nextIno++,
      path: dirPath,
      mode: 0o755,
      version: 1,
      createdBy: author,
      createdAtMs: nowMs,
      updatedBy: author,
      updatedAtMs: nowMs,
    };
    ops.push({ type: 'set', key: dirPath, value: JSON.stringify(entry) });
  }
  return true;
}

/** The format of the file list a `writeTree` names (see `readFileList`). */
const FILE_LIST_FORMAT = 'chronolog-file-list/v1';
const MAX_FILE_LIST_BYTES = 8 * 1024 * 1024;
const MAX_FILE_LIST_FILES = 65536;

/**
 * The files of the list at `ref`, or null when it is not one: a blob of ASCII JSON
 * `{ "format": "chronolog-file-list/v1", "files": [[path, ref, size], ...] }`, each path relative
 * and normalized, in strictly increasing order (UTF-16 code units, as JS compares strings), none
 * a directory of another, each ref a blob of `size` bytes. At most MAX_FILE_LIST_FILES files and
 * MAX_FILE_LIST_BYTES bytes.
 */
/** Fast normalized relative path check matching `normalizePath('/' + path) === '/' + path`. */
function isNormalizedRelPath(path) {
  if (typeof path !== 'string' || path.length === 0 || path.charCodeAt(0) === 47 || path.charCodeAt(path.length - 1) === 47) return false;
  if (path.includes('\0') || path.includes('\\')) return false;
  let start = 0;
  for (let i = 0; i <= path.length; i++) {
    if (i === path.length || path.charCodeAt(i) === 47) {
      const len = i - start;
      if (len === 0 || len > 255) return false;
      if (len === 1 && path.charCodeAt(start) === 46) return false;
      if (len === 2 && path.charCodeAt(start) === 46 && path.charCodeAt(start + 1) === 46) return false;
      start = i + 1;
    }
  }
  return true;
}

function readFileList(ref) {
  const bytes = blobSize(ref);
  if (typeof bytes !== 'number' || bytes > MAX_FILE_LIST_BYTES) return null;
  const raw = new Uint8Array(blobRead(ref, 0, bytes));
  let text = '';
  for (let at = 0; at < raw.length; at += 8192) {
    text += String.fromCharCode.apply(null, raw.subarray(at, at + 8192));
  }
  if (/[\u0080-\u00ff]/.test(text)) return null;
  let list;
  try { list = JSON.parse(text); } catch { return null; }
  if (!list || typeof list !== 'object' || Array.isArray(list) || Object.keys(list).length !== 2 ||
      list.format !== FILE_LIST_FORMAT || !Array.isArray(list.files) || list.files.length > MAX_FILE_LIST_FILES) return null;
  let previous = null;
  const paths = new Set();
  for (const file of list.files) {
    if (!Array.isArray(file) || file.length !== 3) return null;
    const [path, blob, size] = file;
    if (!isNormalizedRelPath(path)) return null;
    if (previous !== null && !(previous < path)) return null;
    if (typeof blob !== 'string' || !TREE_ROOT_REF.test(blob) || !Number.isSafeInteger(size) || size < 0) return null;
    // No file is also a directory of another (which sorts after it).
    for (let at = path.indexOf('/'); at > 0; at = path.indexOf('/', at + 1)) if (paths.has(path.slice(0, at))) return null;
    paths.add(path);
    previous = path;
  }
  return list.files;
}

/** True when `path` has at least one entry below it. */
function hasChildren(treeRoot, path) {
  return prollyRange(treeRoot, { prefix: path + '/', limit: 1 }).length > 0;
}

/**
 * The bytes an input carries: `base64` (any size), `bytes` (an array of byte values, or
 * `{ base64 }` / `{ text }`), or `text` (UTF-8). `null` when it carries none. A numeric `bytes` is
 * the `chronolog/fs` size of a `ref` write, not content.
 */
function inputData(input) {
  if (typeof input.base64 === 'string') return { base64: input.base64 };
  if (input.bytes !== undefined && input.bytes !== null && typeof input.bytes !== 'number') return input.bytes;
  if (typeof input.text === 'string') return input.text;
  return null;
}

// The explicit assertion fails closed. Keep older commands' read-set parsing unchanged.
function validAssertion(reads) {
  if (!reads || typeof reads !== 'object' || Array.isArray(reads)) return false;
  const paths = Object.keys(reads);
  if (!paths.length) return false;
  for (const path of paths) {
    if (normalizePath(path) !== path) return false;
    const token = reads[path];
    if (token === null || (typeof token === 'string' && token) || (Number.isSafeInteger(token) && token > 0)) continue;
    if (!token || typeof token !== 'object' || Array.isArray(token)) return false;
    const keys = Object.keys(token);
    if (!keys.length) return false;
    for (const key of keys) {
      if (key === 'version' && Number.isSafeInteger(token.version) && token.version > 0) continue;
      if (key === 'pageRoot' && typeof token.pageRoot === 'string' && TREE_ROOT_REF.test(token.pageRoot)) continue;
      if (key === 'opId' && typeof token.opId === 'string' && token.opId) continue;
      return false;
    }
  }
  return true;
}

function checkReadSet(treeRoot, basedOnReads) {
  if (!basedOnReads || typeof basedOnReads !== 'object') return null;
  for (const rawPath of Object.keys(basedOnReads)) {
    const path = normalizePath(rawPath);
    if (!path) return rawPath;
    const expected = basedOnReads[rawPath];
    // Match stat('/') before the first write, without creating the directory tree.
    const current = treeRoot === null && path === '/' ? { version: 1 } : getEntry(treeRoot, path);
    if (expected === null) {
      if (current !== null) return path;
      continue;
    }
    if (current === null) return path;
    if (typeof expected === 'string') {
      if (current.pageRoot !== expected && current.opId !== expected) return path;
    } else if (typeof expected === 'number') {
      if (current.version !== expected) return path;
    } else if (expected && typeof expected === 'object') {
      if (expected.version !== undefined && current.version !== expected.version) return path;
      if (expected.pageRoot !== undefined && current.pageRoot !== expected.pageRoot) return path;
      if (expected.opId !== undefined && current.opId !== expected.opId) return path;
    }
  }
  return null;
}

/**
 * Unified Prolly-tree + Merkle-paged POSIX Virtual Filesystem Reducer (`chronolog/vfs`).
 *
 * - Directory metadata lives in an `order-keyed` Prolly tree (`chronolog:prolly`), keeping topic
 *   state O(1) (~120 bytes) regardless of file count and enabling O(k + log N) prefix `readdir` scans.
 * - Sparse binary file contents live in `chronolog:pages` (`MerklePageFile`) or external `ref`.
 *   The tree root and every file's `pageRoot` are `cas:sha256-` references, and directory entries
 *   link the references they hold, so the topic state's CAS closure is the whole filesystem (GC,
 *   snapshots and sync keep every file body a live tree names).
 * - File content crosses as `base64`, `text` (UTF-8) or `bytes` (byte arrays, small writes);
 *   `readRange` answers base64 (or `text` with `encoding: 'utf8'`), so files of any size round-trip.
 * - Mode bits are metadata only (projected to Git as 100644/100755 and to guests); the reducer never
 *   enforces them. The optional binding policy constrains admitted writes by path and file size.
 * - Speaks the `chronolog/fs` queries (`list`, `conflicts`, `resolveConflict`, `tree`) and projects
 *   to/from `chronolog/source` Git remotes without requiring Linux.
 */
export const vfsComponent = {
  reduce(state, tx, ctx) {
    if (!canWrite(ctx, tx)) return { ok: false, code: 'writer_required' };
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = typeof input.action === 'string' ? input.action : 'writeRange';

    if (action === 'assertReads') {
      if (!validAssertion(input.basedOnReads)) return { ok: false, code: 'vfs:invalid_read_set' };
      const mismatch = checkReadSet(normalizeState(state, true).treeRoot, input.basedOnReads);
      if (mismatch !== null) return { ok: false, code: 'vfs:stale_read', detail: mismatch };
      return { ok: true, state };
    }

    const cur = normalizeState(state, false);
    if (action === 'applyFrom') {
      // The drive writes another topic of this domain produced for this same operation (a machine
      // command's: `{ driveOutput: { opId, commands: [{ command, arguments }] } }`), applied in
      // order as this operation's own writes, all or none.
      const source = typeof input.topic === 'string' && typeof ctx.topic === 'function' ? ctx.topic(input.topic) : null;
      const staged = source && typeof source === 'object' ? source.driveOutput : null;
      if (!staged || staged.opId !== tx.opId || !Array.isArray(staged.commands)) return { ok: false, code: 'vfs:nothing_to_apply' };
      if (staged.topics !== undefined) {
        const target = tx.updates?.[tx.updateIndex]?.topic;
        if (!Array.isArray(staged.topics) || typeof target !== 'string' || !staged.topics.includes(target)) {
          return { ok: false, code: 'vfs:topic_denied' };
        }
      }
      let next = cur;
      const events = [];
      for (const c of staged.commands) {
        if (!c || typeof c.command !== 'string' || c.command === 'applyFrom') return { ok: false, code: 'vfs:invalid_input' };
        const out = vfsComponent.reduce(next, { ...tx, payload: { ...(c.arguments || {}), action: c.command } }, ctx);
        if (!out || out.ok !== true) return out || { ok: false, code: 'vfs:rejected' };
        next = out.state;
        if (Array.isArray(out.events)) for (const e of out.events) events.push(e);
      }
      return { ok: true, state: next, events };
    }

    const stalePath = checkReadSet(cur.treeRoot, input.basedOnReads);
    if (stalePath !== null) {
      return { ok: false, code: 'vfs:stale_read', detail: stalePath };
    }

    const policy = pathPolicy(ctx);
    if (policy === null) return { ok: false, code: 'vfs:invalid_policy' };
    const denied = path => {
      const code = pathDenial(policy, path, tx, ctx, action);
      return code === null ? null : { ok: false, code };
    };
    const ops = [];

    if (action === 'mkdir') {
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(path);
      if (refusal) return refusal;
      const existing = getEntry(cur.treeRoot, path);
      if (existing) {
        if (existing.kind !== 'dir') return { ok: false, code: 'vfs:path_is_file' };
        return { ok: true, state: cur };
      }
      if (!planEnsureParents(cur, path, nowMs, tx.author, ops)) return { ok: false, code: 'vfs:parent_not_dir' };
      ops.push({
        type: 'set',
        key: path,
        value: JSON.stringify({
          kind: 'dir',
          ino: cur.nextIno++,
          path,
          mode: Number.isSafeInteger(input.mode) ? input.mode : 0o755,
          label: typeof input.label === 'string' ? input.label : null,
          version: 1,
          createdBy: tx.author,
          createdAtMs: nowMs,
          updatedBy: tx.author,
          updatedAtMs: nowMs,
        }),
      });
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.mkdir', payload: { path, treeRoot: cur.treeRoot } }] };
    }

    if (action === 'writeTree') {
      // Many files by reference in one write: each file of the list `tree` names becomes
      // `path/<its path>`, holding the blob the list names, as a `writeFile { ref, size }` would.
      // No byte crosses, and no blob is read unless the policy bounds file sizes. The write
      // replaces whatever stands at its paths: a file where it needs a directory, a directory
      // (with everything below it) where it puts a file.
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
      if (typeof input.tree !== 'string' || !TREE_ROOT_REF.test(input.tree)) return { ok: false, code: 'vfs:invalid_ref' };
      const files = readFileList(input.tree);
      if (files === null) return { ok: false, code: 'vfs:invalid_tree' };
      const refusal = denied(path);
      if (refusal) return refusal;
      // Since `denied(path)` already passed, per-file ACL checks are only required if a
      // protected prefix sits strictly beneath `path` (and the caller is not an admin).
      const isAdmin = policy.admins === undefined || ctx.can('administrator', tx.author);
      const hasSubtreeRule = !isAdmin && (
        policy.admins.some(p => beneath(p, path)) ||
        policy.locks.some(({ prefix }) => beneath(prefix, path)) ||
        (policy.home !== undefined && beneath(policy.home, path))
      );
      // Read existing subtree below `path/` in a single range scan (or 0 scans for a fresh dir)
      // instead of O(N * depth) individual Prolly lookups + JSON.parse calls inside QuickJS.
      const pathPrefix = path + '/';
      const rootExisting = getEntry(cur.treeRoot, path);
      const existingRaw = new Map();
      if (rootExisting && rootExisting.kind === 'dir') {
        for (const item of prollyRange(cur.treeRoot, { prefix: pathPrefix })) {
          existingRaw.set(item.key, item.value);
        }
      }
      const lookupEntry = (p) => {
        if (p === path) return rootExisting;
        if (p.startsWith(pathPrefix)) {
          const raw = existingRaw.get(p);
          return raw === undefined ? null : JSON.parse(raw);
        }
        return getEntry(cur.treeRoot, p);
      };
      // The directories this write has made or found, by path.
      const dirs = new Set();
      const dirAt = (dirPath) => {
        const missing = [];
        for (let p = dirPath; p !== null && !dirs.has(p); p = parentPath(p)) {
          const existing = lookupEntry(p);
          if (existing && existing.kind === 'dir') break;
          missing.push(p);
        }
        for (let i = missing.length - 1; i >= 0; i--) {
          dirs.add(missing[i]);
          ops.push({ type: 'set', key: missing[i], value: JSON.stringify({
            kind: 'dir', ino: cur.nextIno++, path: missing[i], mode: 0o755, version: 1,
            createdBy: tx.author, createdAtMs: nowMs, updatedBy: tx.author, updatedAtMs: nowMs,
          }) });
        }
        dirs.add(dirPath);
      };
      dirAt(path);
      const hasExisting = existingRaw.size > 0;
      for (const [rel, ref, size] of files) {
        const target = pathPrefix + rel;
        let existing = null;
        if (hasExisting) {
          const raw = existingRaw.get(target);
          if (raw !== undefined) existing = JSON.parse(raw);
        }
        if (existing && existing.kind === 'dir') {
          if (!isAdmin) {
            const code = pathDenial(policy, target, tx, ctx, 'delete');
            if (code !== null) return { ok: false, code };
          }
          const subPrefix = target + '/';
          for (const key of existingRaw.keys()) {
            if (key.startsWith(subPrefix)) ops.push({ type: 'delete', key });
          }
          existing = null;
        } else if (hasSubtreeRule) {
          const fileRefusal = denied(target);
          if (fileRefusal) return fileRefusal;
        }
        if (existing && existing.kind !== 'file') existing = null;
        if (policy.max !== undefined && (blobSize(ref) !== size || size > policy.max)) return { ok: false, code: 'vfs:file_too_large', detail: target };
        const slash = target.lastIndexOf('/');
        const parent = slash <= 0 ? '/' : target.slice(0, slash);
        if (!dirs.has(parent)) dirAt(parent);
        ops.push({ type: 'set', key: target, value: JSON.stringify({
          kind: 'file',
          ino: existing ? existing.ino : cur.nextIno++,
          path: target,
          ref,
          pageRoot: null,
          pageSize: existing?.pageSize ?? 4096,
          size,
          mode: existing?.mode ?? 0o644,
          concurrency: existing && VALID_CONCURRENCY.has(existing.concurrency) ? existing.concurrency : 'conflict-fork',
          label: existing?.label ?? null,
          mediaType: existing?.mediaType ?? 'application/octet-stream',
          version: (existing ? Number(existing.version) || 0 : 0) + 1,
          opId: tx.opId,
          createdBy: existing ? existing.createdBy : tx.author,
          createdAtMs: existing ? existing.createdAtMs : nowMs,
          updatedBy: tx.author,
          updatedAtMs: nowMs,
        }) });
      }
      if (ops.length > 0) cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.write_tree', payload: { path, tree: input.tree, files: files.length, treeRoot: cur.treeRoot } }] };
    }

    if (action === 'writeFile' || action === 'writeRange' || action === 'append' || action === 'truncate') {
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(path);
      if (refusal) return refusal;
      const existing = getEntry(cur.treeRoot, path);
      if (existing && existing.kind === 'dir') return { ok: false, code: 'vfs:path_is_dir' };
      if (!planEnsureParents(cur, path, nowMs, tx.author, ops)) return { ok: false, code: 'vfs:parent_not_dir' };

      const concurrency = VALID_CONCURRENCY.has(input.concurrency)
        ? input.concurrency
        : (existing && VALID_CONCURRENCY.has(existing.concurrency) ? existing.concurrency : 'conflict-fork');

      const expectedVersion = input.expectedVersion;
      const expectedPageRoot = input.expectedPageRoot;
      const expectedOpId = input.expectedOpId;
      const versionMismatch = expectedVersion !== undefined &&
        ((existing && existing.version !== expectedVersion) || (!existing && expectedVersion !== 0 && expectedVersion !== null));
      const rootMismatch = expectedPageRoot !== undefined &&
        ((existing && existing.pageRoot !== expectedPageRoot) || (!existing && expectedPageRoot !== null));
      const opMismatch = expectedOpId !== undefined &&
        ((existing && existing.opId !== expectedOpId) || (!existing && expectedOpId !== null));
      const hasConflict = versionMismatch || rootMismatch || opMismatch;

      if (hasConflict && (concurrency === 'strict-cas' || input.onConflict === 'reject')) {
        return { ok: false, code: 'vfs:version_conflict', detail: path };
      }

      const forkTarget = hasConflict && concurrency === 'conflict-fork';
      const targetPath = forkTarget ? conflictPathFor(path, tx.author, tx.opId) : path;
      if (forkTarget) {
        if (normalizePath(targetPath) !== targetPath) return { ok: false, code: 'vfs:invalid_path' };
        const refusal = denied(targetPath);
        if (refusal) return refusal;
      }
      const baseEntry = forkTarget ? null : existing;
      const baseRoot = action === 'writeFile' && input.replace !== false
        ? null
        : (baseEntry?.pageRoot ?? null);

      let pageRoot;
      let size;
      let pageSize = Number.isSafeInteger(input.pageSize) ? input.pageSize : (baseEntry?.pageSize ?? 4096);
      const data = inputData(input);
      if ((input.casRef !== undefined && (typeof input.casRef !== 'string' || !TREE_ROOT_REF.test(input.casRef) || input.ref !== undefined)) ||
          ((input.casRef !== undefined || (policy.max !== undefined && input.ref !== undefined)) && (data !== null || action !== 'writeFile'))) {
        return { ok: false, code: 'vfs:invalid_ref' };
      }
      const ref = input.casRef ?? input.ref;
      if (input.pageRoot !== undefined && (typeof input.pageRoot !== 'string' || !TREE_ROOT_REF.test(input.pageRoot) ||
          action !== 'writeFile' || input.replace === false || ref !== undefined || data !== null)) {
        return { ok: false, code: 'vfs:invalid_ref' };
      }

      if (input.pageRoot !== undefined) {
        // A copy by reference: the file becomes the pages another file (or an earlier version) holds,
        // and its size and page size are the ones those pages record. No byte crosses again.
        const pf = openPageFile(input.pageRoot, { readOnly: true });
        try {
          size = pf.size();
          if (Number.isSafeInteger(input.pageSize) && input.pageSize !== pf.pageSize()) {
            return { ok: false, code: 'vfs:page_size_mismatch', detail: path };
          }
          pageSize = pf.pageSize();
        } finally {
          pf.close();
        }
        if (policy.max !== undefined && size > policy.max) return { ok: false, code: 'vfs:file_too_large' };
        pageRoot = input.pageRoot;
      } else if (action === 'writeFile' && ref !== undefined && data === null) {
        // Support external `ref` (compatible with `chronolog/fs`) OR paged binary contents via `chronolog:pages`
        pageRoot = null;
        size = Number.isSafeInteger(input.size) ? input.size : (Number.isSafeInteger(input.bytes) ? input.bytes : 0);
        if (typeof ref === 'string' && TREE_ROOT_REF.test(ref) && (policy.max !== undefined || input.casRef !== undefined)) size = blobSize(ref) ?? size;
        if (size < 0) return { ok: false, code: 'vfs:invalid_size' };
        if (policy.max !== undefined && size > policy.max) return { ok: false, code: 'vfs:file_too_large' };
      } else {
        // A file stored by reference keeps its bytes: an append, an offset write or a truncate
        // starts from its blob, which moves into pages. The blob must be the size the entry records.
        const fromRef = baseRoot === null && !!baseEntry && !baseEntry.pageRoot && typeof baseEntry.ref === 'string' &&
          !(action === 'writeFile' && input.replace !== false) && (baseEntry.size ?? 0) > 0;
        if (fromRef) {
          const have = TREE_ROOT_REF.test(baseEntry.ref) ? blobSize(baseEntry.ref) : null;
          if (typeof have !== 'number') return { ok: false, code: 'vfs:ref_unreadable', detail: path };
          if (have !== baseEntry.size) return { ok: false, code: 'vfs:ref_size_mismatch', detail: path };
        }
        // An existing file keeps the page size its root records.
        const pf = openPageFile(baseRoot, baseRoot === null ? { pageSize } : {});
        try {
          if (fromRef) {
            for (let at = 0; at < baseEntry.size; at += REF_COPY_BYTES) {
              pf.write(at, blobRead(baseEntry.ref, at, Math.min(REF_COPY_BYTES, baseEntry.size - at)));
            }
          }
          if (baseRoot !== null) {
            if (Number.isSafeInteger(input.pageSize) && input.pageSize !== pf.pageSize()) {
              return { ok: false, code: 'vfs:page_size_mismatch', detail: path };
            }
            pageSize = pf.pageSize();
          }
          if (action === 'truncate') {
            const nextSize = Number(input.size ?? 0);
            if (!Number.isSafeInteger(nextSize) || nextSize < 0) return { ok: false, code: 'vfs:invalid_size' };
            pf.truncate(nextSize);
          } else if (action === 'append' || concurrency === 'append-only') {
            if (data !== null) pf.write(pf.size(), data);
          } else if (action === 'writeFile') {
            if (data !== null) pf.write(0, data);
          } else {
            const offset = Number(input.offset ?? 0);
            if (!Number.isSafeInteger(offset) || offset < 0) return { ok: false, code: 'vfs:invalid_offset' };
            if (data !== null) pf.write(offset, data);
          }
          size = pf.size();
          if (policy.max !== undefined && size > policy.max) return { ok: false, code: 'vfs:file_too_large' };
          pageRoot = pf.commit();
        } finally {
          pf.close();
        }
      }

      const nextVersion = (baseEntry ? Number(baseEntry.version) || 0 : 0) + 1;
      const entry = {
        kind: 'file',
        ino: baseEntry ? baseEntry.ino : cur.nextIno++,
        path: targetPath,
        ...(forkTarget ? { conflictOf: path } : {}),
        ...(ref !== undefined ? { ref } : {}),
        pageRoot,
        pageSize,
        size,
        mode: Number.isSafeInteger(input.mode) ? input.mode : (baseEntry?.mode ?? 0o644),
        concurrency,
        label: typeof input.label === 'string' ? input.label : (baseEntry?.label ?? null),
        mediaType: typeof input.mediaType === 'string' ? input.mediaType : (baseEntry?.mediaType ?? 'application/octet-stream'),
        version: nextVersion,
        opId: tx.opId,
        createdBy: baseEntry ? baseEntry.createdBy : tx.author,
        createdAtMs: baseEntry ? baseEntry.createdAtMs : nowMs,
        updatedBy: tx.author,
        updatedAtMs: nowMs,
      };
      ops.push({ type: 'set', key: targetPath, value: JSON.stringify(entry) });
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return {
        ok: true,
        state: cur,
        events: [{
          type: forkTarget ? 'vfs.conflict_fork' : 'vfs.write',
          payload: { path: targetPath, ...(forkTarget ? { conflictOf: path } : {}), pageRoot, size, version: nextVersion, treeRoot: cur.treeRoot },
        }],
      };
    }

    if (action === 'symlink') {
      const path = normalizePath(input.path);
      const target = typeof input.target === 'string' ? input.target : '';
      if (!path || path === '/' || target.length === 0) return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(path);
      if (refusal) return refusal;
      const existing = getEntry(cur.treeRoot, path);
      // Replacing a directory entry would orphan everything below it.
      if (existing && existing.kind === 'dir') return { ok: false, code: 'vfs:path_is_dir', detail: path };
      if (!planEnsureParents(cur, path, nowMs, tx.author, ops)) return { ok: false, code: 'vfs:parent_not_dir' };
      ops.push({
        type: 'set',
        key: path,
        value: JSON.stringify({
          kind: 'symlink',
          ino: existing ? existing.ino : cur.nextIno++,
          path,
          target,
          mode: 0o777,
          version: (existing ? Number(existing.version) || 0 : 0) + 1,
          opId: tx.opId,
          createdBy: existing ? existing.createdBy : tx.author,
          createdAtMs: existing ? existing.createdAtMs : nowMs,
          updatedBy: tx.author,
          updatedAtMs: nowMs,
        }),
      });
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.symlink', payload: { path, target } }] };
    }

    if (action === 'chmod') {
      const path = normalizePath(input.path);
      if (!path) return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(path);
      if (refusal) return refusal;
      const e = getEntry(cur.treeRoot, path);
      if (!e) return { ok: false, code: 'vfs:not_found' };
      if (!Number.isSafeInteger(input.mode)) return { ok: false, code: 'vfs:invalid_mode' };
      ops.push({
        type: 'set',
        key: path,
        value: JSON.stringify({ ...e, mode: input.mode, version: (Number(e.version) || 0) + 1, updatedBy: tx.author, updatedAtMs: nowMs }),
      });
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.chmod', payload: { path, mode: input.mode } }] };
    }

    if (action === 'move') {
      const from = normalizePath(input.from);
      const to = normalizePath(input.to);
      if (!from || !to || from === '/' || to === '/') return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(from) || denied(to);
      if (refusal) return refusal;
      const entry = getEntry(cur.treeRoot, from);
      if (!entry) return { ok: false, code: 'vfs:not_found' };
      if (entry.kind === 'dir' && (to === from || to.startsWith(from + '/'))) {
        return { ok: false, code: 'vfs:cycle_detected', detail: from + '->' + to };
      }
      const destination = to === from ? null : getEntry(cur.treeRoot, to);
      if (destination && input.overwrite !== true) {
        return { ok: false, code: 'vfs:destination_exists' };
      }
      // Overwriting replaces the entry; a directory with entries below it is never merged into or
      // orphaned (POSIX `rename` refuses ENOTEMPTY the same way), an empty one is replaced.
      if (destination && destination.kind === 'dir' && hasChildren(cur.treeRoot, to)) {
        return { ok: false, code: 'vfs:destination_not_empty', detail: to };
      }
      if (!planEnsureParents(cur, to, nowMs, tx.author, ops)) return { ok: false, code: 'vfs:parent_not_dir' };
      if (entry.kind !== 'dir') {
        ops.push({ type: 'delete', key: from });
        ops.push({
          type: 'set',
          key: to,
          value: JSON.stringify({ ...entry, path: to, version: (Number(entry.version) || 0) + 1, updatedBy: tx.author, updatedAtMs: nowMs }),
        });
      } else {
        ops.push({ type: 'delete', key: from });
        ops.push({
          type: 'set',
          key: to,
          value: JSON.stringify({ ...entry, path: to, version: (Number(entry.version) || 0) + 1, updatedBy: tx.author, updatedAtMs: nowMs }),
        });
        const children = prollyRange(cur.treeRoot, { prefix: from + '/' });
        for (const item of children) {
          const parsed = JSON.parse(item.value);
          const nextP = to + item.key.slice(from.length);
          const refusal = denied(item.key) || denied(nextP);
          if (refusal) return refusal;
          ops.push({ type: 'delete', key: item.key });
          ops.push({
            type: 'set',
            key: nextP,
            value: JSON.stringify({ ...parsed, path: nextP, version: (Number(parsed.version) || 0) + 1, updatedBy: tx.author, updatedAtMs: nowMs }),
          });
        }
      }
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.move', payload: { from, to } }] };
    }

    if (action === 'delete') {
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(path);
      if (refusal) return refusal;
      const entry = getEntry(cur.treeRoot, path);
      if (!entry) return { ok: false, code: 'vfs:not_found' };
      ops.push({ type: 'delete', key: path });
      if (entry.kind === 'dir') {
        for (const item of prollyRange(cur.treeRoot, { prefix: path + '/' })) {
          ops.push({ type: 'delete', key: item.key });
        }
      }
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.delete', payload: { path } }] };
    }

    if (action === 'resolveConflict') {
      const conflictPath = normalizePath(input.conflictPath);
      if (!conflictPath) return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(conflictPath);
      if (refusal) return refusal;
      const conflictEntry = getEntry(cur.treeRoot, conflictPath);
      if (!conflictEntry || !conflictEntry.conflictOf) return { ok: false, code: 'vfs:conflict_not_found' };
      const originalPath = conflictEntry.conflictOf;
      const strategy = input.strategy || 'keep_original';
      if (strategy === 'keep_original') {
        ops.push({ type: 'delete', key: conflictPath });
      } else if (strategy === 'replace_original') {
        if (normalizePath(originalPath) !== originalPath) return { ok: false, code: 'vfs:invalid_path' };
        const refusal = denied(originalPath);
        if (refusal) return refusal;
        const prev = getEntry(cur.treeRoot, originalPath);
        if (prev?.kind === 'dir') return { ok: false, code: 'vfs:path_is_dir' };
        const nextVersion = prev ? (Number(prev.version) || 0) + 1 : 1;
        const { conflictOf: _drop, ...clean } = conflictEntry;
        ops.push({ type: 'delete', key: conflictPath });
        ops.push({
          type: 'set',
          key: originalPath,
          value: JSON.stringify({ ...clean, path: originalPath, version: nextVersion, opId: tx.opId, updatedBy: tx.author, updatedAtMs: nowMs }),
        });
      } else if (strategy === 'keep_both') {
        const { conflictOf: _drop, ...clean } = conflictEntry;
        ops.push({ type: 'set', key: conflictPath, value: JSON.stringify(clean) });
      } else {
        return { ok: false, code: 'vfs:invalid_strategy' };
      }
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.conflict_resolved', payload: { conflictPath, originalPath, strategy } }] };
    }

    return { ok: false, code: 'vfs:unknown_action' };
  },

  query(state, req) {
    const cur = normalizeState(state, true);
    const q = req && typeof req === 'object' ? req : {};
    const qKind = q.query ?? q.kind;
    if (qKind === 'describe') return { supportsAssertReads: true };
    if (qKind === 'treeRoot') return cur.treeRoot;
    if (qKind === 'stat') {
      const path = normalizePath(q.path);
      if (!path) return null;
      if (cur.treeRoot === null) {
        return path === '/' ? { kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, createdAtMs: 0, updatedAtMs: 0 } : null;
      }
      return getEntry(cur.treeRoot, path);
    }
    if (qKind === 'readRange') {
      const path = normalizePath(q.path);
      const entry = path && cur.treeRoot !== null ? getEntry(cur.treeRoot, path) : null;
      if (!entry || entry.kind !== 'file') return null;
      // Content written by `ref` lives outside the pages: the answer names the ref, never fake bytes.
      if (!entry.pageRoot) return { size: entry.size ?? 0, offset: 0, length: 0, pageRoot: null, ref: entry.ref ?? null, version: entry.version };
      const pf = openPageFile(entry.pageRoot, { readOnly: true });
      try {
        const size = pf.size();
        const offset = Number.isSafeInteger(q.offset) && q.offset >= 0 ? Math.min(q.offset, size) : 0;
        const wanted = Number.isSafeInteger(q.length) && q.length >= 0 ? q.length : size - offset;
        const length = Math.min(wanted, size - offset);
        const base = { size, offset, length, pageRoot: entry.pageRoot, version: entry.version };
        if (q.encoding === 'utf8' || q.encoding === 'text') return { ...base, text: pf.readText(offset, length) };
        return { ...base, base64: pf.readBase64(offset, length) };
      } finally {
        pf.close();
      }
    }
    if (qKind === 'readdir' || qKind === 'list') {
      const dir = normalizePath(q.path ?? '/');
      if (!dir || cur.treeRoot === null) return qKind === 'list' ? { path: dir ?? '/', entries: [] } : [];
      const prefix = dir === '/' ? '/' : dir + '/';
      const items = prollyRange(cur.treeRoot, { prefix });
      const out = [];
      for (const item of items) {
        if (item.key === dir) continue;
        const rest = item.key.slice(prefix.length);
        if (!rest.includes('/')) out.push(JSON.parse(item.value));
      }
      return qKind === 'list' ? { path: dir, entries: out } : out;
    }
    if (qKind === 'conflicts') {
      if (cur.treeRoot === null) return { conflicts: [] };
      const conflicts = [];
      for (const item of prollyRange(cur.treeRoot, {})) {
        const e = JSON.parse(item.value);
        if (e.kind === 'file' && e.conflictOf) conflicts.push(e);
      }
      return { conflicts };
    }
    if (qKind === 'tree') {
      if (cur.treeRoot === null) return { entries: [] };
      const entries = prollyRange(cur.treeRoot, {}).map(item => JSON.parse(item.value));
      return { entries, treeRoot: cur.treeRoot };
    }
    if (qKind === 'treeDigest') {
      return cur.treeRoot ? sha256(cur.treeRoot) : sha256('empty');
    }
    return cur;
  },

  describe() {
    const anyObj = { type: 'object', properties: {}, additionalProperties: true };
    return {
      commands: [
        { name: 'assertReads', description: 'Check basedOnReads against the named paths without changing the filesystem', input: anyObj },
        { name: 'mkdir', description: 'Create a directory (with parent creation)', input: anyObj },
        { name: 'writeFile', description: 'Write/replace a Merkle-paged file (base64, text or bytes) with concurrency policy and read-set guards', input: anyObj },
        { name: 'writeRange', description: 'Write a sparse byte range (base64, text or bytes) into a Merkle-paged file', input: anyObj },
        { name: 'append', description: 'Atomically append bytes to EOF of a Merkle-paged file', input: anyObj },
        { name: 'truncate', description: 'Truncate or extend a Merkle-paged file', input: anyObj },
        { name: 'writeTree', description: 'Write many files by reference: { path, tree } puts each file of the chronolog-file-list/v1 blob `tree` below path', input: anyObj },
        { name: 'symlink', description: 'Create a symbolic link', input: anyObj },
        { name: 'chmod', description: 'Update POSIX mode bits (metadata only: projected to Git and guests, never enforced)', input: anyObj },
        { name: 'move', description: 'Cycle-checked move/rename of file or directory (overwrite: true replaces a file or empty directory, never a non-empty one)', input: anyObj },
        { name: 'delete', description: 'Remove a file or directory subtree', input: anyObj },
        { name: 'resolveConflict', description: 'Resolve an auto-forked conflict file', input: anyObj },
        { name: 'applyFrom', description: 'Apply the drive writes another topic of this domain staged for this operation (a machine command)', input: anyObj },
      ],
      queries: [
        { name: 'describe', description: 'Report supported VFS features', input: anyObj },
        { name: 'stat', description: 'Read entry metadata for a path', input: anyObj },
        { name: 'readRange', description: 'Read a byte range: { base64, size, length } (or { text } with encoding: utf8)', input: anyObj },
        { name: 'readdir', description: 'List direct children of a directory (O(k + log N) Prolly prefix scan)', input: anyObj },
        { name: 'list', description: 'Compatibility alias for chronolog/fs list query', input: anyObj },
        { name: 'conflicts', description: 'List unresolved conflict forks', input: anyObj },
        { name: 'tree', description: 'List directory entries and Prolly tree root', input: anyObj },
        { name: 'treeDigest', description: 'Compute canonical SHA-256 digest of the VFS Prolly root', input: anyObj },
        { name: 'treeRoot', description: 'Return the order-keyed Prolly tree root (a cas:sha256- reference)', input: anyObj },
      ],
    };
  },
};

export default componentProgram(vfsComponent);
