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

function hasWriter(ctx, author) {
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicWrite === true) return true;
  return ctx.can('writer', author) || ctx.can('write', author) || ctx.can('admin', author);
}

function normalizePath(raw) {
  if (typeof raw !== 'string') return null;
  const parts = raw.split('/').filter(Boolean);
  if (parts.length === 0) return '/';
  for (const p of parts) {
    if (p === '.' || p === '..' || p.length > 255) return null;
  }
  return '/' + parts.join('/');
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
  if (state && typeof state === 'object' && typeof state.treeRoot === 'string' && state.treeRoot.length === 64) {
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

function checkReadSet(treeRoot, basedOnReads) {
  if (!basedOnReads || typeof basedOnReads !== 'object') return null;
  for (const rawPath of Object.keys(basedOnReads)) {
    const path = normalizePath(rawPath);
    if (!path) return rawPath;
    const expected = basedOnReads[rawPath];
    const current = getEntry(treeRoot, path);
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
 * - Backward-compatible with `chronolog/fs` (`list`, `conflicts`, `resolveConflict`, `tree`) and
 *   projects cleanly to/from `chronolog/source` Git remotes without requiring Linux.
 */
export const vfsComponent = {
  reduce(state, tx, ctx) {
    if (!hasWriter(ctx, tx.author)) return { ok: false, code: 'writer_required' };
    const cur = normalizeState(state, false);
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = typeof input.action === 'string' ? input.action : 'writeRange';

    const stalePath = checkReadSet(cur.treeRoot, input.basedOnReads);
    if (stalePath !== null) {
      return { ok: false, code: 'vfs:stale_read', detail: stalePath };
    }

    const ops = [];

    if (action === 'mkdir') {
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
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

    if (action === 'writeFile' || action === 'writeRange' || action === 'append' || action === 'truncate') {
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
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
      const baseEntry = forkTarget ? null : existing;
      const pageSize = Number.isSafeInteger(input.pageSize) ? input.pageSize : (baseEntry?.pageSize ?? 4096);
      const baseRoot = action === 'writeFile' && input.replace !== false
        ? null
        : (baseEntry?.pageRoot ?? null);

      let pageRoot;
      let size;

      // Support external `ref` (compatible with `chronolog/fs`) OR paged binary contents via `chronolog:pages`
      if (action === 'writeFile' && input.ref !== undefined && input.bytes === undefined && input.text === undefined) {
        pageRoot = null;
        size = Number.isSafeInteger(input.size) ? input.size : (Number.isSafeInteger(input.bytes) ? input.bytes : 0);
      } else {
        const pf = openPageFile(baseRoot, { pageSize });
        try {
          if (action === 'truncate') {
            const nextSize = Number(input.size ?? 0);
            if (!Number.isSafeInteger(nextSize) || nextSize < 0) return { ok: false, code: 'vfs:invalid_size' };
            pf.truncate(nextSize);
          } else if (action === 'append' || concurrency === 'append-only') {
            pf.write(pf.size(), input.bytes ?? input.text ?? '');
          } else if (action === 'writeFile') {
            const data = input.bytes ?? input.text ?? '';
            if (typeof data === 'string' || Array.isArray(data)) pf.write(0, data);
          } else {
            const offset = Number(input.offset ?? 0);
            if (!Number.isSafeInteger(offset) || offset < 0) return { ok: false, code: 'vfs:invalid_offset' };
            pf.write(offset, input.bytes ?? input.text ?? '');
          }
          pageRoot = pf.commit();
          size = pf.size();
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
        ...(input.ref !== undefined ? { ref: input.ref } : {}),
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
      if (!planEnsureParents(cur, path, nowMs, tx.author, ops)) return { ok: false, code: 'vfs:parent_not_dir' };
      const existing = getEntry(cur.treeRoot, path);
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
      const e = path ? getEntry(cur.treeRoot, path) : null;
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
      const entry = getEntry(cur.treeRoot, from);
      if (!entry) return { ok: false, code: 'vfs:not_found' };
      if (entry.kind === 'dir' && (to === from || to.startsWith(from + '/'))) {
        return { ok: false, code: 'vfs:cycle_detected', detail: from + '->' + to };
      }
      if (getEntry(cur.treeRoot, to) && input.overwrite !== true) {
        return { ok: false, code: 'vfs:destination_exists' };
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
      const conflictEntry = conflictPath ? getEntry(cur.treeRoot, conflictPath) : null;
      if (!conflictEntry || !conflictEntry.conflictOf) return { ok: false, code: 'vfs:conflict_not_found' };
      const originalPath = conflictEntry.conflictOf;
      const strategy = input.strategy || 'keep_original';
      if (strategy === 'keep_original') {
        ops.push({ type: 'delete', key: conflictPath });
      } else if (strategy === 'replace_original') {
        const prev = getEntry(cur.treeRoot, originalPath);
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
      if (!entry || entry.kind !== 'file' || !entry.pageRoot) return null;
      const pf = openPageFile(entry.pageRoot, { pageSize: entry.pageSize ?? 4096, readOnly: true });
      try {
        const offset = Number.isSafeInteger(q.offset) && q.offset >= 0 ? q.offset : 0;
        const length = Number.isSafeInteger(q.length) && q.length >= 0 ? q.length : Math.max(0, pf.size() - offset);
        return { bytes: pf.read(offset, length), size: pf.size(), pageRoot: entry.pageRoot, version: entry.version };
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
        { name: 'mkdir', description: 'Create a directory (with parent creation)', input: anyObj },
        { name: 'writeFile', description: 'Write/replace a Merkle-paged file with concurrency policy and read-set guards', input: anyObj },
        { name: 'writeRange', description: 'Write a sparse byte range into a Merkle-paged file', input: anyObj },
        { name: 'append', description: 'Atomically append bytes to EOF of a Merkle-paged file', input: anyObj },
        { name: 'truncate', description: 'Truncate or extend a Merkle-paged file', input: anyObj },
        { name: 'symlink', description: 'Create a symbolic link', input: anyObj },
        { name: 'chmod', description: 'Update POSIX permission mode bits', input: anyObj },
        { name: 'move', description: 'Cycle-checked move/rename of file or directory', input: anyObj },
        { name: 'delete', description: 'Remove a file or directory subtree', input: anyObj },
        { name: 'resolveConflict', description: 'Resolve an auto-forked conflict file', input: anyObj },
      ],
      queries: [
        { name: 'stat', description: 'Read entry metadata for a path', input: anyObj },
        { name: 'readRange', description: 'Read a sparse byte range from a Merkle-paged file', input: anyObj },
        { name: 'readdir', description: 'List direct children of a directory (O(k + log N) Prolly prefix scan)', input: anyObj },
        { name: 'list', description: 'Compatibility alias for chronolog/fs list query', input: anyObj },
        { name: 'conflicts', description: 'List unresolved conflict forks', input: anyObj },
        { name: 'tree', description: 'List directory entries and Prolly tree root', input: anyObj },
        { name: 'treeDigest', description: 'Compute canonical SHA-256 digest of the VFS Prolly root', input: anyObj },
        { name: 'treeRoot', description: 'Return the raw order-keyed Prolly tree CAS root hash', input: anyObj },
      ],
    };
  },
};

export default componentProgram(vfsComponent);
