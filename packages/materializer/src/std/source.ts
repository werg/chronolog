export const STD_SOURCE_SOURCE = `
const SHA1_HEX = /^[0-9a-f]{40}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
const TZ_RE = /^[+-](?:0[0-9]|1[0-4])[0-5][0-9]$/;
const MAX_COMMITS_PER_PUSH = 256;
const MAX_REFS = 256;
const MAX_INLINE_BLOB_CHARS = 256 * 1024;
const MAX_TOTAL_INLINE_BLOB_CHARS = 2 * 1024 * 1024;

function isPublisherOrAdmin(ctx, author) {
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicPush === true) return true;
  return ctx.can('publisher', author) || ctx.can('administrator', author);
}

function isAdmin(ctx, author) {
  return ctx.can('administrator', author);
}

function validSha(value, algo) {
  if (typeof value !== 'string') return false;
  return algo === 'sha256' ? SHA256_HEX.test(value) : SHA1_HEX.test(value);
}

function validRefName(ref) {
  if (typeof ref !== 'string' || ref.length === 0 || ref.length > 256) return false;
  if (!ref.startsWith('refs/heads/') && !ref.startsWith('refs/tags/')) return false;
  if (ref.includes('..') || ref.includes('\\\\') || ref.includes(' ') || ref.includes('~') || ref.includes('^') || ref.includes(':')) return false;
  if (ref.endsWith('.') || /[?*\\[]/.test(ref)) return false;
  if (ref.split('/').some(part => !part || part.startsWith('.') || part.endsWith('.lock'))) return false;
  for (let i = 0; i < ref.length; i++) {
    const c = ref.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return false;
  }
  return true;
}

function validIdentity(id) {
  if (!id || typeof id !== 'object' || Array.isArray(id)) return false;
  if (typeof id.name !== 'string' || id.name.length === 0 || id.name.length > 256 || id.name.includes('\\n') || id.name.includes('<') || id.name.includes('>')) return false;
  if (typeof id.email !== 'string' || id.email.length > 256 || id.email.includes('\\n') || id.email.includes('<') || id.email.includes('>')) return false;
  if (!Number.isSafeInteger(id.timestampSec) || id.timestampSec < 0) return false;
  if (typeof id.tzOffset !== 'string' || !TZ_RE.test(id.tzOffset)) return false;
  return true;
}

function validSourcePath(path) {
  if (typeof path !== 'string' || path.length === 0 || path.length > 512 || path.startsWith('/')) return false;
  if (path.includes('\\\\') || path.includes('\\0')) return false;
  const parts = path.split('/');
  return !parts.some(p => p.length === 0 || p === '.' || p === '..' || p.toLowerCase() === '.git' || p === '__proto__');
}

function isSensitivePath(path) {
  return path.toLowerCase().split('/').some(part =>
    part === '.tendriller' || part === 'node_modules' || part === 'wrap-key.json' ||
    part.startsWith('.env') || part.endsWith('.pem') || part.endsWith('.key'));
}

function sanitizeCommit(raw, algo) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (!validSha(raw.gitSha, algo) || !validSha(raw.treeSha, algo)) return null;
  if (typeof raw.treeRef !== 'string' || !CAS_REF.test(raw.treeRef)) return null;
  if (!Array.isArray(raw.parents) || raw.parents.length > 32) return null;
  const parents = [];
  for (const p of raw.parents) {
    if (!validSha(p, algo)) return null;
    parents.push(p);
  }
  if (!validIdentity(raw.author) || !validIdentity(raw.committer)) return null;
  if (typeof raw.message !== 'string' || raw.message.length > 64 * 1024) return null;

  let fileModes;
  if (raw.fileModes !== undefined) {
    if (!raw.fileModes || typeof raw.fileModes !== 'object' || Array.isArray(raw.fileModes)) return null;
    fileModes = {};
    for (const [p, m] of Object.entries(raw.fileModes)) {
      if (!validSourcePath(p) || (m !== '100755' && m !== '120000')) return null;
      fileModes[p] = m;
    }
  }

  let files;
  if (raw.files !== undefined) {
    if (!raw.files || typeof raw.files !== 'object' || Array.isArray(raw.files)) return null;
    files = {};
    for (const [p, entry] of Object.entries(raw.files)) {
      if (!validSourcePath(p) || !entry || typeof entry !== 'object' || Array.isArray(entry)) return null;
      if (typeof entry.casRef !== 'string' || !CAS_REF.test(entry.casRef)) return null;
      if (!Number.isSafeInteger(entry.bytes) || entry.bytes < 0) return null;
      if (entry.mode !== undefined && entry.mode !== '100755' && entry.mode !== '120000') return null;
      const cleanEntry = {
        casRef: entry.casRef,
        bytes: entry.bytes,
        ...(entry.mode !== undefined ? { mode: entry.mode } : {}),
        ...(entry.contentRef && typeof entry.contentRef === 'object' ? { contentRef: entry.contentRef } : {}),
      };
      files[p] = cleanEntry;
    }
  }

  let extraHeaders;
  if (raw.extraHeaders !== undefined) {
    if (!Array.isArray(raw.extraHeaders) || raw.extraHeaders.length > 32) return null;
    extraHeaders = [];
    for (const pair of raw.extraHeaders) {
      if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== 'string' || typeof pair[1] !== 'string') return null;
      if (!pair[0].length || pair[0].length > 128 || pair[1].length > 16 * 1024) return null;
      extraHeaders.push([pair[0], pair[1]]);
    }
  }

  if (raw.encoding !== undefined && (typeof raw.encoding !== 'string' || raw.encoding.length === 0 || raw.encoding.length > 64)) return null;
  if (raw.gpgsig !== undefined && (typeof raw.gpgsig !== 'string' || raw.gpgsig.length > 32 * 1024)) return null;

  return {
    gitSha: raw.gitSha,
    treeSha: raw.treeSha,
    treeRef: raw.treeRef,
    ...(fileModes && Object.keys(fileModes).length ? { fileModes } : {}),
    ...(files ? { files } : {}),
    parents,
    author: {
      name: raw.author.name,
      email: raw.author.email,
      timestampSec: raw.author.timestampSec,
      tzOffset: raw.author.tzOffset,
    },
    committer: {
      name: raw.committer.name,
      email: raw.committer.email,
      timestampSec: raw.committer.timestampSec,
      tzOffset: raw.committer.tzOffset,
    },
    message: raw.message,
    ...(raw.encoding !== undefined ? { encoding: raw.encoding } : {}),
    ...(raw.gpgsig !== undefined ? { gpgsig: raw.gpgsig } : {}),
    ...(extraHeaders && extraHeaders.length ? { extraHeaders } : {}),
  };
}

function sanitizePublished(raw, algo, commits) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (!validSha(raw.commitSha, algo) || !commits[raw.commitSha]) return null;
  if (raw.publicationRevision !== undefined && (!Number.isSafeInteger(raw.publicationRevision) || raw.publicationRevision < 1)) return null;
  if (raw.publicationTreeRef !== undefined && (typeof raw.publicationTreeRef !== 'string' || !CAS_REF.test(raw.publicationTreeRef))) return null;
  if (raw.derivationRef !== undefined && (typeof raw.derivationRef !== 'string' || !CAS_REF.test(raw.derivationRef))) return null;
  let reducerRefs;
  if (raw.reducerRefs !== undefined) {
    if (!raw.reducerRefs || typeof raw.reducerRefs !== 'object' || Array.isArray(raw.reducerRefs)) return null;
    reducerRefs = {};
    for (const [topic, ref] of Object.entries(raw.reducerRefs)) {
      if (typeof topic !== 'string' || !topic.length || typeof ref !== 'string' || !CAS_REF.test(ref)) return null;
      reducerRefs[topic] = ref;
    }
  }
  return {
    commitSha: raw.commitSha,
    ...(raw.publicationRevision !== undefined ? { publicationRevision: raw.publicationRevision } : {}),
    ...(raw.publicationTreeRef !== undefined ? { publicationTreeRef: raw.publicationTreeRef } : {}),
    ...(reducerRefs ? { reducerRefs } : {}),
    ...(raw.derivationRef !== undefined ? { derivationRef: raw.derivationRef } : {}),
  };
}

function normalizeState(state, ctx) {
  const cfg = ctx && ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  const defaultBranch = typeof cfg.defaultBranch === 'string' && cfg.defaultBranch.length ? cfg.defaultBranch : 'main';
  const hashAlgorithm = cfg.hashAlgorithm === 'sha256' ? 'sha256' : 'sha1';
  if (!state || typeof state !== 'object' || state.format !== 'chronolog-source/v1') {
    return {
      format: 'chronolog-source/v1',
      defaultBranch,
      hashAlgorithm,
      refs: {},
      commits: {},
    };
  }
  return {
    format: 'chronolog-source/v1',
    defaultBranch: typeof state.defaultBranch === 'string' && state.defaultBranch.length ? state.defaultBranch : defaultBranch,
    hashAlgorithm: state.hashAlgorithm === 'sha256' ? 'sha256' : 'sha1',
    refs: state.refs && typeof state.refs === 'object' ? { ...state.refs } : {},
    commits: state.commits && typeof state.commits === 'object' ? { ...state.commits } : {},
    ...(state.inlineBlobs && typeof state.inlineBlobs === 'object' ? { inlineBlobs: { ...state.inlineBlobs } } : {}),
    ...(state.published && typeof state.published === 'object' ? { published: state.published } : {}),
    ...(state.mirror && typeof state.mirror === 'object' ? { mirror: state.mirror } : {}),
  };
}

function isAncestor(commits, ancestorSha, descendantSha) {
  if (ancestorSha === descendantSha) return true;
  const visited = new Set([descendantSha]);
  const stack = [descendantSha];
  let steps = 0;
  while (stack.length > 0 && steps < 4096) {
    steps++;
    const cur = stack.pop();
    const rec = commits[cur];
    if (!rec || !Array.isArray(rec.parents)) continue;
    for (const p of rec.parents) {
      if (p === ancestorSha) return true;
      if (!visited.has(p)) {
        visited.add(p);
        stack.push(p);
      }
    }
  }
  return false;
}

function walkLog(commits, startSha, limit) {
  const out = [];
  if (!startSha || !commits[startSha]) return out;
  const visited = new Set([startSha]);
  const queue = [startSha];
  while (queue.length > 0 && out.length < limit) {
    // Pick highest committer timestamp (deterministic tie-break by gitSha) for Git-like log order.
    let bestIdx = 0;
    for (let i = 1; i < queue.length; i++) {
      const a = commits[queue[i]];
      const b = commits[queue[bestIdx]];
      const ta = a && a.committer ? a.committer.timestampSec : 0;
      const tb = b && b.committer ? b.committer.timestampSec : 0;
      if (ta > tb || (ta === tb && queue[i] < queue[bestIdx])) bestIdx = i;
    }
    const sha = queue.splice(bestIdx, 1)[0];
    const rec = commits[sha];
    if (!rec) continue;
    out.push(rec);
    for (const p of rec.parents) {
      if (!visited.has(p) && commits[p]) {
        visited.add(p);
        queue.push(p);
      }
    }
  }
  return out;
}

function diffCommitFiles(baseCommit, headCommit) {
  const baseFiles = baseCommit && baseCommit.files ? baseCommit.files : {};
  const headFiles = headCommit && headCommit.files ? headCommit.files : {};
  const added = [];
  const modified = [];
  const deleted = [];
  const paths = Array.from(new Set([...Object.keys(baseFiles), ...Object.keys(headFiles)])).sort();
  for (const path of paths) {
    const b = baseFiles[path];
    const h = headFiles[path];
    if (!b && h) added.push({ path, casRef: h.casRef, bytes: h.bytes });
    else if (b && !h) deleted.push({ path, casRef: b.casRef, bytes: b.bytes });
    else if (b && h && (b.casRef !== h.casRef || (b.mode || '100644') !== (h.mode || '100644'))) {
      modified.push({ path, oldCasRef: b.casRef, newCasRef: h.casRef, oldBytes: b.bytes, newBytes: h.bytes });
    }
  }
  return { added, modified, deleted };
}

/**
 * Built-in Self-Hosted Git-Compatible Source Repository Reducer (chronolog/source).
 * One atomic Chronolog operation per push (commits batch + refUpdate), preserving exact
 * Git commit headers and file modes for lossless two-way GitHub mirroring.
 */
export const sourceRepo = {
  reduce(state, tx, ctx) {
    const cur = normalizeState(state, ctx);
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      return { ok: false, code: 'source:invalid_input' };
    }
    const action = typeof input.action === 'string' ? input.action : '';

    if (action === 'push') {
      if (!isPublisherOrAdmin(ctx, tx.author)) return { ok: false, code: 'publisher_required' };
      const ref = input.ref;
      if (!validRefName(ref)) return { ok: false, code: 'source:invalid_ref' };
      const force = input.force === true;
      const defaultRef = 'refs/heads/' + cur.defaultBranch;
      if (force && ref === defaultRef && !isAdmin(ctx, tx.author)) {
        return { ok: false, code: 'source:admin_required_for_force' };
      }

      const currentOld = Object.prototype.hasOwnProperty.call(cur.refs, ref) ? cur.refs[ref] : null;
      const expectedOld = input.expectedOldSha === undefined ? null : input.expectedOldSha;
      if (expectedOld !== null && !validSha(expectedOld, cur.hashAlgorithm)) {
        return { ok: false, code: 'source:invalid_sha' };
      }
      if (currentOld !== expectedOld) {
        return { ok: false, code: 'non_fast_forward', detail: ref };
      }
      if (!validSha(input.newSha, cur.hashAlgorithm)) {
        return { ok: false, code: 'source:invalid_sha' };
      }
      if (!Object.prototype.hasOwnProperty.call(cur.refs, ref) && Object.keys(cur.refs).length >= MAX_REFS) {
        return { ok: false, code: 'source:too_many_refs' };
      }

      const batch = Array.isArray(input.commits) ? input.commits : [];
      if (batch.length > MAX_COMMITS_PER_PUSH) return { ok: false, code: 'source:batch_too_large' };
      const nextCommits = { ...cur.commits };
      for (const rawCommit of batch) {
        const clean = sanitizeCommit(rawCommit, cur.hashAlgorithm);
        if (!clean) return { ok: false, code: 'source:invalid_commit' };
        if (tx.visibility === 'public' && [...Object.keys(clean.files || {}), ...Object.keys(clean.fileModes || {})].some(isSensitivePath)) {
          return { ok: false, code: 'source_secret_blocked' };
        }
        for (const p of clean.parents) {
          if (!nextCommits[p]) return { ok: false, code: 'source:missing_parent', detail: p };
        }
        const existing = nextCommits[clean.gitSha];
        if (existing) {
          if (JSON.stringify(sanitizeCommit(existing, cur.hashAlgorithm)) !== JSON.stringify(clean)) {
            return { ok: false, code: 'source:commit_mismatch', detail: clean.gitSha };
          }
          continue;
        }
        nextCommits[clean.gitSha] = clean;
      }

      if (!nextCommits[input.newSha]) {
        return { ok: false, code: 'source:missing_target_commit', detail: input.newSha };
      }
      if (currentOld !== null && !force && !isAncestor(nextCommits, currentOld, input.newSha)) {
        return { ok: false, code: 'non_fast_forward', detail: ref };
      }

      let nextInlineBlobs = cur.inlineBlobs ? { ...cur.inlineBlobs } : undefined;
      if (input.inlineBlobs !== undefined) {
        if (!input.inlineBlobs || typeof input.inlineBlobs !== 'object' || Array.isArray(input.inlineBlobs)) {
          return { ok: false, code: 'source:invalid_inline_blobs' };
        }
        nextInlineBlobs = nextInlineBlobs || {};
        let totalChars = 0;
        for (const v of Object.values(nextInlineBlobs)) totalChars += v.length;
        for (const [k, v] of Object.entries(input.inlineBlobs)) {
          if (!CAS_REF.test(k) || typeof v !== 'string' || v.length > MAX_INLINE_BLOB_CHARS) {
            return { ok: false, code: 'source:invalid_inline_blobs' };
          }
          if (!Object.prototype.hasOwnProperty.call(nextInlineBlobs, k)) {
            totalChars += v.length;
            if (totalChars > MAX_TOTAL_INLINE_BLOB_CHARS) return { ok: false, code: 'source:inline_blobs_quota' };
            nextInlineBlobs[k] = v;
          }
        }
      }

      let nextPublished = cur.published;
      if (input.published !== undefined) {
        const cleanPub = sanitizePublished(input.published, cur.hashAlgorithm, nextCommits);
        if (!cleanPub) return { ok: false, code: 'source:invalid_published' };
        nextPublished = cleanPub;
      }

      const nextRefs = { ...cur.refs, [ref]: input.newSha };
      const nextState = {
        ...cur,
        refs: nextRefs,
        commits: nextCommits,
        ...(nextInlineBlobs && Object.keys(nextInlineBlobs).length ? { inlineBlobs: nextInlineBlobs } : {}),
        ...(nextPublished ? { published: nextPublished } : {}),
      };
      return {
        ok: true,
        state: nextState,
        events: [{
          topic: 'source.push',
          payload: { ref, oldSha: currentOld, newSha: input.newSha, addedCommits: batch.length, force },
        }],
      };
    }

    if (action === 'deleteRef') {
      if (!isPublisherOrAdmin(ctx, tx.author)) return { ok: false, code: 'publisher_required' };
      const ref = input.ref;
      if (!validRefName(ref)) return { ok: false, code: 'source:invalid_ref' };
      if (ref === 'refs/heads/' + cur.defaultBranch) return { ok: false, code: 'source:cannot_delete_default_branch' };
      if (!Object.prototype.hasOwnProperty.call(cur.refs, ref)) return { ok: false, code: 'source:ref_not_found' };
      if (input.expectedOldSha !== undefined && cur.refs[ref] !== input.expectedOldSha) {
        return { ok: false, code: 'non_fast_forward', detail: ref };
      }
      const nextRefs = { ...cur.refs };
      delete nextRefs[ref];
      return {
        ok: true,
        state: { ...cur, refs: nextRefs },
        events: [{ topic: 'source.delete_ref', payload: { ref, oldSha: cur.refs[ref] } }],
      };
    }

    if (action === 'setDefaultBranch') {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
      const branch = input.branch;
      if (typeof branch !== 'string' || !validRefName('refs/heads/' + branch)) {
        return { ok: false, code: 'source:invalid_branch' };
      }
      return {
        ok: true,
        state: { ...cur, defaultBranch: branch },
        events: [{ topic: 'source.default_branch', payload: { branch } }],
      };
    }

    if (action === 'setMirror') {
      if (!isPublisherOrAdmin(ctx, tx.author)) return { ok: false, code: 'publisher_required' };
      const prev = cur.mirror || {};
      const nextMirror = { ...prev };
      if (input.upstreamGitUrl !== undefined) {
        if (input.upstreamGitUrl === null) delete nextMirror.upstreamGitUrl;
        else if (typeof input.upstreamGitUrl === 'string' && input.upstreamGitUrl.length <= 2048) nextMirror.upstreamGitUrl = input.upstreamGitUrl;
        else return { ok: false, code: 'source:invalid_mirror' };
      }
      if (input.lastMirroredSha !== undefined) {
        if (input.lastMirroredSha === null) delete nextMirror.lastMirroredSha;
        else if (validSha(input.lastMirroredSha, cur.hashAlgorithm)) nextMirror.lastMirroredSha = input.lastMirroredSha;
        else return { ok: false, code: 'source:invalid_mirror' };
      }
      return {
        ok: true,
        state: { ...cur, mirror: nextMirror },
        events: [{ topic: 'source.mirror', payload: nextMirror }],
      };
    }

    if (action === 'stampPublished') {
      if (!isPublisherOrAdmin(ctx, tx.author)) return { ok: false, code: 'publisher_required' };
      const cleanPub = sanitizePublished(input.published, cur.hashAlgorithm, cur.commits);
      if (!cleanPub) return { ok: false, code: 'source:invalid_published' };
      return {
        ok: true,
        state: { ...cur, published: cleanPub },
        events: [{ topic: 'source.published', payload: cleanPub }],
      };
    }

    return { ok: false, code: 'source:unknown_action' };
  },

  query(state, query, ctx) {
    const cur = normalizeState(state, ctx);
    const q = query && typeof query === 'object' ? query : {};
    const kind = typeof q.kind === 'string' ? q.kind : 'summary';

    const resolveRef = (refOrSha) => {
      if (!refOrSha) return cur.refs['refs/heads/' + cur.defaultBranch] || null;
      if (cur.refs[refOrSha]) return cur.refs[refOrSha];
      if (cur.refs['refs/heads/' + refOrSha]) return cur.refs['refs/heads/' + refOrSha];
      if (cur.refs['refs/tags/' + refOrSha]) return cur.refs['refs/tags/' + refOrSha];
      if (cur.commits[refOrSha]) return refOrSha;
      return null;
    };

    if (kind === 'refs') return { defaultBranch: cur.defaultBranch, refs: cur.refs };

    if (kind === 'commit') {
      const sha = resolveRef(q.ref || q.sha);
      return sha ? (cur.commits[sha] || null) : null;
    }

    if (kind === 'log') {
      const sha = resolveRef(q.ref || q.sha);
      const limit = Number.isSafeInteger(q.limit) && q.limit > 0 ? Math.min(q.limit, 256) : 32;
      return { ref: q.ref || ('refs/heads/' + cur.defaultBranch), head: sha, commits: walkLog(cur.commits, sha, limit) };
    }

    if (kind === 'diff') {
      const baseSha = q.base ? resolveRef(q.base) : (cur.published ? cur.published.commitSha : null);
      const headSha = resolveRef(q.head || q.ref);
      const baseCommit = baseSha ? cur.commits[baseSha] : null;
      const headCommit = headSha ? cur.commits[headSha] : null;
      return { baseSha, headSha, ...diffCommitFiles(baseCommit, headCommit) };
    }

    if (kind === 'ancestry') {
      const ancestor = resolveRef(q.ancestor);
      const descendant = resolveRef(q.descendant);
      return {
        ancestor,
        descendant,
        isAncestor: Boolean(ancestor && descendant && isAncestor(cur.commits, ancestor, descendant)),
      };
    }

    if (kind === 'published') {
      const headSha = cur.refs['refs/heads/' + cur.defaultBranch] || null;
      return {
        headSha,
        published: cur.published || null,
        drifted: Boolean(headSha && (!cur.published || cur.published.commitSha !== headSha)),
      };
    }

    const headSha = cur.refs['refs/heads/' + cur.defaultBranch] || null;
    const headCommit = headSha ? cur.commits[headSha] : null;
    return {
      format: cur.format,
      defaultBranch: cur.defaultBranch,
      hashAlgorithm: cur.hashAlgorithm,
      headSha,
      headTreeRef: headCommit ? headCommit.treeRef : null,
      refCount: Object.keys(cur.refs).length,
      commitCount: Object.keys(cur.commits).length,
      refs: cur.refs,
      published: cur.published || null,
      drifted: Boolean(headSha && (!cur.published || cur.published.commitSha !== headSha)),
      mirror: cur.mirror || null,
    };
  },
};
`.trimStart()
