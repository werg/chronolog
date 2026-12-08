import { open as openPageFile } from 'chronolog:pages';
import { sha256 } from 'chronolog:crypto';
import { componentProgram } from 'chronolog/reducer';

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

function normalizeVfs(state) {
  const s = state && typeof state === 'object' && state.entries && typeof state.entries === 'object'
    ? {
      nextIno: Number.isSafeInteger(state.nextIno) && state.nextIno > 1 ? state.nextIno : 2,
      entries: { ...state.entries },
    }
    : {
      nextIno: 2,
      entries: {
        '/': { kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, createdAtMs: 0, updatedAtMs: 0 },
      },
    };
  if (!s.entries['/']) {
    s.entries['/'] = { kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, createdAtMs: 0, updatedAtMs: 0 };
  }
  return s;
}

function ensureParents(cur, path, nowMs, author) {
  let p = parentPath(path);
  const missing = [];
  while (p && !cur.entries[p]) {
    missing.push(p);
    p = parentPath(p);
  }
  if (p && cur.entries[p] && cur.entries[p].kind !== 'dir') {
    return false;
  }
  for (let i = missing.length - 1; i >= 0; i--) {
    const dirPath = missing[i];
    cur.entries[dirPath] = {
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
  }
  return true;
}

/**
 * Verify read-set preconditions (`basedOnReads: { [path]: expectedPageRootOrNullOrVersion }`).
 * If any read dependency changed concurrently, reject with `vfs:stale_read`.
 */
function checkReadSet(entries, basedOnReads) {
  if (!basedOnReads || typeof basedOnReads !== 'object') return null;
  for (const rawPath of Object.keys(basedOnReads)) {
    const path = normalizePath(rawPath);
    if (!path) return rawPath;
    const expected = basedOnReads[rawPath];
    const current = entries[path];
    if (expected === null) {
      if (current !== undefined) return path;
      continue;
    }
    if (!current) return path;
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

const VALID_CONCURRENCY = new Set(['conflict-fork', 'strict-cas', 'append-only', 'lww']);

/**
 * Merkle-paged POSIX Virtual Filesystem Reducer (`chronolog/vfs`).
 *
 * - Sparse binary file contents live in `chronolog:pages` (`MerklePageFile` CAS trees)
 * - Supports explicit per-file concurrency classes (`conflict-fork`, `strict-cas`, `append-only`, `lww`)
 * - Enforces read-set preconditions (`basedOnReads` -> `vfs:stale_read`) and cycle-free moves (`vfs:cycle_detected`)
 */
export const vfsComponent = {
  reduce(state, tx, ctx) {
    if (!hasWriter(ctx, tx.author)) return { ok: false, code: 'writer_required' };
    const cur = normalizeVfs(state);
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = typeof input.action === 'string' ? input.action : 'writeRange';

    const stalePath = checkReadSet(cur.entries, input.basedOnReads);
    if (stalePath !== null) {
      return { ok: false, code: 'vfs:stale_read', detail: stalePath };
    }

    if (action === 'mkdir') {
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
      if (cur.entries[path]) {
        if (cur.entries[path].kind !== 'dir') return { ok: false, code: 'vfs:path_is_file' };
        return { ok: true, state: cur };
      }
      if (!ensureParents(cur, path, nowMs, tx.author)) return { ok: false, code: 'vfs:parent_not_dir' };
      cur.entries[path] = {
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
      };
      return { ok: true, state: cur, events: [{ type: 'vfs.mkdir', payload: { path } }] };
    }

    if (action === 'writeFile' || action === 'writeRange' || action === 'append' || action === 'truncate') {
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
      const existing = cur.entries[path];
      if (existing && existing.kind === 'dir') return { ok: false, code: 'vfs:path_is_dir' };
      if (!ensureParents(cur, path, nowMs, tx.author)) return { ok: false, code: 'vfs:parent_not_dir' };

      const concurrency = VALID_CONCURRENCY.has(input.concurrency)
        ? input.concurrency
        : (existing && VALID_CONCURRENCY.has(existing.concurrency) ? existing.concurrency : 'conflict-fork');

      const expectedVersion = input.expectedVersion;
      const expectedPageRoot = input.expectedPageRoot;
      const versionMismatch = expectedVersion !== undefined &&
        ((existing && existing.version !== expectedVersion) || (!existing && expectedVersion !== 0 && expectedVersion !== null));
      const rootMismatch = expectedPageRoot !== undefined &&
        ((existing && existing.pageRoot !== expectedPageRoot) || (!existing && expectedPageRoot !== null));
      const hasConflict = versionMismatch || rootMismatch;

      if (hasConflict) {
        if (concurrency === 'strict-cas' || input.onConflict === 'reject') {
          return { ok: false, code: 'vfs:version_conflict', detail: path };
        }
      }

      const forkTarget = hasConflict && concurrency === 'conflict-fork';
      const targetPath = forkTarget ? conflictPathFor(path, tx.author, tx.opId) : path;
      const baseEntry = forkTarget ? null : existing;
      const pageSize = Number.isSafeInteger(input.pageSize) ? input.pageSize : (baseEntry?.pageSize ?? 4096);
      const baseRoot = action === 'writeFile' && input.replace !== false
        ? null
        : (baseEntry?.pageRoot ?? null);

      const pf = openPageFile(baseRoot, { pageSize });
      try {
        if (action === 'truncate') {
          const nextSize = Number(input.size ?? 0);
          if (!Number.isSafeInteger(nextSize) || nextSize < 0) {
            return { ok: false, code: 'vfs:invalid_size' };
          }
          pf.truncate(nextSize);
        } else if (action === 'append' || concurrency === 'append-only') {
          const data = input.bytes ?? input.text ?? '';
          pf.write(pf.size(), data);
        } else if (action === 'writeFile') {
          const data = input.bytes ?? input.text ?? '';
          if (typeof data === 'string' || Array.isArray(data)) {
            pf.write(0, data);
          }
        } else {
          // writeRange
          const offset = Number(input.offset ?? 0);
          if (!Number.isSafeInteger(offset) || offset < 0) {
            return { ok: false, code: 'vfs:invalid_offset' };
          }
          const data = input.bytes ?? input.text ?? '';
          pf.write(offset, data);
        }
        const pageRoot = pf.commit();
        const size = pf.size();
        const nextVersion = (baseEntry ? Number(baseEntry.version) || 0 : 0) + 1;
        cur.entries[targetPath] = {
          kind: 'file',
          ino: baseEntry ? baseEntry.ino : cur.nextIno++,
          path: targetPath,
          ...(forkTarget ? { conflictOf: path } : {}),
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
        return {
          ok: true,
          state: cur,
          events: [{
            type: forkTarget ? 'vfs.conflict_fork' : 'vfs.write',
            payload: { path: targetPath, ...(forkTarget ? { conflictOf: path } : {}), pageRoot, size, version: nextVersion },
          }],
        };
      } finally {
        pf.close();
      }
    }

    if (action === 'symlink') {
      const path = normalizePath(input.path);
      const target = typeof input.target === 'string' ? input.target : '';
      if (!path || path === '/' || target.length === 0) return { ok: false, code: 'vfs:invalid_path' };
      if (!ensureParents(cur, path, nowMs, tx.author)) return { ok: false, code: 'vfs:parent_not_dir' };
      const existing = cur.entries[path];
      cur.entries[path] = {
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
      };
      return { ok: true, state: cur, events: [{ type: 'vfs.symlink', payload: { path, target } }] };
    }

    if (action === 'chmod') {
      const path = normalizePath(input.path);
      if (!path || !cur.entries[path]) return { ok: false, code: 'vfs:not_found' };
      if (!Number.isSafeInteger(input.mode)) return { ok: false, code: 'vfs:invalid_mode' };
      const e = cur.entries[path];
      cur.entries[path] = { ...e, mode: input.mode, version: (Number(e.version) || 0) + 1, updatedBy: tx.author, updatedAtMs: nowMs };
      return { ok: true, state: cur, events: [{ type: 'vfs.chmod', payload: { path, mode: input.mode } }] };
    }

    if (action === 'move') {
      const from = normalizePath(input.from);
      const to = normalizePath(input.to);
      if (!from || !to || from === '/' || to === '/') return { ok: false, code: 'vfs:invalid_path' };
      const entry = cur.entries[from];
      if (!entry) return { ok: false, code: 'vfs:not_found' };
      // Cycle-free directory invariant: forbid moving a directory into itself or any descendant!
      if (entry.kind === 'dir' && (to === from || to.startsWith(from + '/'))) {
        return { ok: false, code: 'vfs:cycle_detected', detail: from + '->' + to };
      }
      if (cur.entries[to] && input.overwrite !== true) {
        return { ok: false, code: 'vfs:destination_exists' };
      }
      if (!ensureParents(cur, to, nowMs, tx.author)) return { ok: false, code: 'vfs:parent_not_dir' };
      if (entry.kind !== 'dir') {
        delete cur.entries[from];
        cur.entries[to] = { ...entry, path: to, version: (Number(entry.version) || 0) + 1, updatedBy: tx.author, updatedAtMs: nowMs };
      } else {
        const prefix = from + '/';
        const moved = Object.keys(cur.entries).filter(p => p === from || p.startsWith(prefix)).sort();
        for (const p of moved) {
          const nextP = p === from ? to : to + p.slice(from.length);
          const item = cur.entries[p];
          cur.entries[nextP] = { ...item, path: nextP, version: (Number(item.version) || 0) + 1, updatedBy: tx.author, updatedAtMs: nowMs };
          delete cur.entries[p];
        }
      }
      return { ok: true, state: cur, events: [{ type: 'vfs.move', payload: { from, to } }] };
    }

    if (action === 'delete') {
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
      if (!cur.entries[path]) return { ok: false, code: 'vfs:not_found' };
      const prefix = path + '/';
      for (const p of Object.keys(cur.entries)) {
        if (p === path || p.startsWith(prefix)) delete cur.entries[p];
      }
      return { ok: true, state: cur, events: [{ type: 'vfs.delete', payload: { path } }] };
    }

    return { ok: false, code: 'vfs:unknown_action' };
  },

  query(state, req) {
    const cur = normalizeVfs(state);
    const q = req && typeof req === 'object' ? req : {};
    const qKind = q.query ?? q.kind;
    if (qKind === 'stat') {
      const path = normalizePath(q.path);
      return path ? (cur.entries[path] ?? null) : null;
    }
    if (qKind === 'readRange') {
      const path = normalizePath(q.path);
      const entry = path ? cur.entries[path] : null;
      if (!entry || entry.kind !== 'file') return null;
      const pf = openPageFile(entry.pageRoot, { pageSize: entry.pageSize ?? 4096, readOnly: true });
      try {
        const offset = Number.isSafeInteger(q.offset) && q.offset >= 0 ? q.offset : 0;
        const length = Number.isSafeInteger(q.length) && q.length >= 0 ? q.length : Math.max(0, pf.size() - offset);
        return { bytes: pf.read(offset, length), size: pf.size(), pageRoot: entry.pageRoot, version: entry.version };
      } finally {
        pf.close();
      }
    }
    if (qKind === 'readdir') {
      const dir = normalizePath(q.path ?? '/');
      if (!dir) return [];
      const prefix = dir === '/' ? '/' : dir + '/';
      const out = [];
      for (const p of Object.keys(cur.entries).sort()) {
        if (p === dir) continue;
        if (!p.startsWith(prefix)) continue;
        const rest = p.slice(prefix.length);
        if (!rest.includes('/')) out.push(cur.entries[p]);
      }
      return out;
    }
    if (qKind === 'treeDigest') {
      const keys = Object.keys(cur.entries).sort();
      const summary = keys.map(k => [k, cur.entries[k].kind, cur.entries[k].pageRoot ?? null, cur.entries[k].version]);
      return sha256(JSON.stringify(summary));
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
      ],
      queries: [
        { name: 'stat', description: 'Read entry metadata for a path', input: anyObj },
        { name: 'readRange', description: 'Read a sparse byte range from a Merkle-paged file', input: anyObj },
        { name: 'readdir', description: 'List direct children of a directory', input: anyObj },
        { name: 'treeDigest', description: 'Compute canonical SHA-256 digest of the VFS tree', input: anyObj },
      ],
    };
  },
};

export default componentProgram(vfsComponent);
