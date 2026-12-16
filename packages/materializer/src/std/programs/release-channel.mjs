/**
 * `chronolog/release-channel`: pure deterministic release-channel promotion ledger and view
 * generator (docs/SOVEREIGN_UPDATES.md §3–§4).
 *
 * Uses ZERO `chronolog:derive` or foreign imports so `chronolog-release-observation/v1` replay and
 * RISC Zero `page-proof/v1` certificates verify it directly from settled facts in `domain: 'release'`.
 *
 * Streams: `channel/dev`, `channel/staging`, `channel/production` (plus custom org streams).
 * Production promotion enforces:
 *   1. >= `config.quorumThreshold` distinct maintainer approvals;
 *   2. >= `config.minBuilders` independent reproducible build claims agreeing on artifact hash;
 *   3. Every `config.requiredStagingVerifiers` has posted a `pass` audit verdict and zero
 *      un-pardoned `fail` verdicts exist for the candidate commit.
 */

import { canonicalJson, sha256, verifyMLDSA65 } from 'chronolog:crypto';

const STREAM_RE = /^channel\/[a-z0-9][a-z0-9._-]{0,63}$/;
const KEY_RE = /^(?:std|pkg|template|verifier|shell|advisory)\/[A-Za-z0-9._:/-]{1,127}$/;
const SHA1_OR_HEX64 = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;

function emptyState() {
  return {
    config: {
      maintainers: [],
      quorumThreshold: 1,
      minBuilders: 2,
      requiredStagingVerifiers: [],
      streams: ['channel/dev', 'channel/staging', 'channel/production'],
    },
    streams: {
      'channel/dev': {},
      'channel/staging': {},
      'channel/production': {},
    },
    history: {},
    builds: {},
    audits: {},
    approvals: {},
    seqCounters: {},
  };
}

function isAdmin(ctx, author) {
  return ctx.can('administrator', author);
}

function isPublisher(ctx, author) {
  return isAdmin(ctx, author) || ctx.can('publisher', author);
}

function nextSeqFor(seqCounters, stream, key) {
  const k = stream + '|' + key;
  const cur = typeof seqCounters[k] === 'number' ? seqCounters[k] : 0;
  return cur + 1;
}

function stagedEntries(state, commitSha) {
  const stream = state.streams['channel/staging'] || {};
  return Object.keys(stream).sort().filter(k => stream[k].commitSha === commitSha && !stream[k].revoked)
    .map(k => [k, stream[k]]);
}

function artifactHash(key, value) {
  const id = key.startsWith('shell/') ? value.sha256 : key.startsWith('template/') ? value.treeRoot :
    key.startsWith('verifier/') ? value.ref : value.pkgRef;
  return typeof id === 'string' ? id.replace(/^cas:sha256-/, '') : '';
}

function evaluateCandidate(state, commitSha, targetStream) {
  const cfg = state.config;
  const entries = stagedEntries(state, commitSha);
  const candidateId = sha256(canonicalJson({ commitSha, targetStream, entries, config: cfg }));
  const maintainers = new Set(cfg.maintainers || []);
  const approvalsMap = state.approvals[candidateId] || {};
  const validApprovers = Object.keys(approvalsMap).filter(k => maintainers.has(k));
  const buildBucket = state.builds[candidateId] || {};
  const builderParityByKey = {};
  for (const [key, value] of entries) {
    const agreedHash = artifactHash(key, value);
    const claims = buildBucket[key] || {};
    const matchingBuilders = Object.keys(claims).filter(b => claims[b].artifactHash === agreedHash).length;
    builderParityByKey[key] = { matchingBuilders, agreedHash };
  }

  const auditBucket = (state.audits && state.audits[candidateId]) || {};
  const failedAuditors = [];
  const passedAuditors = new Set();
  for (const auditor of Object.keys(auditBucket)) {
    const v = auditBucket[auditor];
    if (v && v.verdict === 'fail' && !v.pardoned) failedAuditors.push(auditor);
    if (v && v.verdict === 'pass') passedAuditors.add(auditor);
  }
  const missingVerifiers = (cfg.requiredStagingVerifiers || []).filter(v => !passedAuditors.has(v));

  const quorumMet = validApprovers.length >= (cfg.quorumThreshold || 1);
  const auditsMet = failedAuditors.length === 0 && missingVerifiers.length === 0;
  const buildKeys = Object.keys(builderParityByKey);
  const minBuilders = cfg.ownerCI ? 1 : Math.max(2, cfg.minBuilders || 2);
  const buildersMet = buildKeys.length > 0 && buildKeys.every(k =>
    /^[0-9a-f]{64}$/.test(builderParityByKey[k].agreedHash) && builderParityByKey[k].matchingBuilders >= minBuilders);

  return {
    commitSha,
    candidateId,
    targetStream,
    approvals: validApprovers.sort(),
    quorumThreshold: cfg.quorumThreshold || 1,
    quorumMet,
    builderParityByKey,
    minBuilders,
    buildersMet,
    passedAuditors: [...passedAuditors].sort(),
    failedAuditors: failedAuditors.sort(),
    missingVerifiers: missingVerifiers.sort(),
    auditsMet,
    promotionEligible: quorumMet && buildersMet && auditsMet,
  };
}

function maybeAutoPromote(state, commitSha, fromStream, toStream, atMs) {
  const status = evaluateCandidate(state, commitSha, toStream);
  if (!status.promotionEligible) return state;
  const srcMap = (state.streams && state.streams[fromStream]) || {};
  const dstExisting = (state.streams && state.streams[toStream]) || {};
  const yanked = state.yankedSourceSeqs || {};
  const matchingKeys = Object.keys(srcMap).filter(k => {
    const src = srcMap[k];
    if (!src || src.commitSha !== commitSha || src.revoked) return false;
    const dst = dstExisting[k];
    const alreadyPromotedSeq = dst && typeof dst.sourceSeq === 'number' ? dst.sourceSeq : 0;
    const yankedSeq = typeof yanked[toStream + '|' + k] === 'number' ? yanked[toStream + '|' + k] : 0;
    return src.seq > alreadyPromotedSeq && src.seq > yankedSeq;
  });
  if (matchingKeys.length === 0) return state;
  const dstMap = { ...dstExisting };
  const nextCounters = { ...state.seqCounters };
  const nextHistory = { ...state.history };
  for (const key of matchingKeys.sort()) {
    const seq = nextSeqFor(nextCounters, toStream, key);
    nextCounters[toStream + '|' + key] = seq;
    const promoted = {
      ...srcMap[key],
      seq,
      sourceSeq: srcMap[key].seq,
      promotedFrom: fromStream,
      publishedAtMs: atMs,
    };
    dstMap[key] = promoted;
    const hk = toStream + '|' + key;
    const prevHist = Array.isArray(nextHistory[hk]) ? nextHistory[hk] : [];
    nextHistory[hk] = [...prevHist.slice(-15), promoted];
  }
  return {
    ...state,
    streams: { ...state.streams, [toStream]: dstMap },
    seqCounters: nextCounters,
    history: nextHistory,
  };
}

// The next two writes consume this exact operation's commands or reject the entire fact.
function stageWrites(state, tx, commitSha, branch, entries) {
  const updates = tx.updates;
  if (tx.updateIndex !== 0 || updates.length !== 3 ||
      !['source', 'packages'].every((name, i) => updates[i + 1].topic === name &&
        updates[i + 1].input.action === 'applyFrom' && updates[i + 1].input.topic === 'releases')) {
    return { ok: false, code: 'release:atomic_writes_required' };
  }
  const refs = branch ? ['refs/heads/' + branch, 'refs/releases/' + branch] : [];
  if (branch === 'production') {
    for (const version of new Set(entries.map(([, v]) => v.version))) refs.push('refs/tags/v' + version);
  }
  const source = refs.map(ref => ({ command: 'push', arguments: { ref, newSha: commitSha, commits: [] } }));
  const packages = entries.filter(([, v]) => v.pkgRef).map(([name, v]) => ({ name, version: v.version, pkgRef: v.pkgRef, drvRef: v.drvRef || null }));
  return { ok: true, state: { ...state, staged: { opId: tx.opId, topics: { source, packages } } } };
}

// Canonical CBOR for the five-field QuorumRotationCert signed by the SDK.
// Only unsigned safe integers, arrays and validated ASCII hex strings occur.
function rotationBytes(log, seq, keys, threshold, at) {
  const bytes = [];
  function header(tag, n) {
    if (n < 24) { bytes.push(tag + n); return; }
    const width = n <= 255 ? 1 : n <= 65535 ? 2 : n <= 4294967295 ? 4 : 8;
    bytes.push(tag + ({ 1: 24, 2: 25, 4: 26, 8: 27 })[width]);
    for (let i = width - 1; i >= 0; i--) bytes.push(Math.floor(n / 256 ** i) % 256);
  }
  function ascii(text) {
    for (let i = 0; i < text.length; i++) bytes.push(text.charCodeAt(i));
  }
  ascii('chronolog/quorum-rotation/v1');
  header(128, 5);
  header(96, log.length); ascii(log);
  header(0, seq);
  header(128, keys.length);
  for (const key of keys) { header(96, key.length); ascii(key); }
  header(0, threshold);
  header(0, at);
  return new Uint8Array(bytes);
}

function rotate(s, p, tx, ctx) {
  const { logId, authoritySeq, nextSigners, nextThreshold, effectiveAtMs, signatures } = p;
  const cfg = s.config;
  const invalid = { ok: false, code: 'release:invalid_rotation' };
  const chain = s.rotationChain || [];
  if (!isAdmin(ctx, tx.author) || !cfg.maintainers.includes(tx.author) || !ctx.logId || logId !== ctx.logId ||
      authoritySeq !== chain.length + 1 || !Number.isSafeInteger(effectiveAtMs) || effectiveAtMs <= (chain.at(-1)?.effectiveAtMs || 0) ||
      effectiveAtMs > tx.authorTimestampMs || !Array.isArray(nextSigners) || nextSigners.length !== cfg.maintainers.length ||
      nextThreshold !== cfg.quorumThreshold || !Array.isArray(signatures) || signatures.length < cfg.quorumThreshold ||
      signatures.length > cfg.maintainers.length) return invalid;
  for (let i = 0; i < nextSigners.length; i++) {
    const key = nextSigners[i];
    if (typeof key !== 'string' || !/^[0-9a-f]{3904}$/.test(key) || (i > 0 && key <= nextSigners[i - 1]) ||
        !ctx.can('administrator', key) || cfg.builders?.includes(key) || cfg.requiredStagingVerifiers.includes(key)) return invalid;
  }
  if (nextSigners.every(k => cfg.maintainers.includes(k))) return invalid;
  const bytes = rotationBytes(logId, authoritySeq, nextSigners, nextThreshold, effectiveAtMs);
  const seen = new Set();
  const votes = [];
  for (const vote of signatures) {
    if (!vote || !cfg.maintainers.includes(vote.key) || seen.has(vote.key) || !ctx.can('administrator', vote.key) ||
        typeof vote.signature !== 'string' || !/^[0-9a-f]{6618}$/.test(vote.signature) ||
        !verifyMLDSA65(vote.key, bytes, vote.signature)) return invalid;
    seen.add(vote.key);
    votes.push({ key: vote.key, signature: vote.signature });
  }
  const cert = { logId, authoritySeq, nextSigners, nextThreshold, effectiveAtMs, signatures: votes };
  return { ok: true, state: { ...s, config: { ...cfg, authoritySeq, maintainers: nextSigners }, rotationChain: [...chain, cert] } };
}

const KNOWN_ACTIONS = new Set(['rotate', 'configure', 'recordBuild', 'recordAudit', 'stage', 'approve', 'publishAdvisory', 'yank']);

export const releaseChannel = {
  reduce(prevState, tx, ctx) {
    const s = prevState && typeof prevState === 'object' ? prevState : emptyState();
    const p = tx.payload && typeof tx.payload === 'object' ? tx.payload : null;
    if (!p) return { ok: false, code: 'release:invalid_payload' };
    const action = KNOWN_ACTIONS.has(tx.intent) ? tx.intent : (typeof p.action === 'string' ? p.action : tx.intent);

    if (action === 'rotate' && s.config.ownerCI) return { ok: false, code: 'release:owner_pinned' };
    if (action === 'rotate') return rotate(s, p, tx, ctx);
    if (action === 'configure') {
      if (s.config.maintainers.length) return { ok: false, code: 'release:rotation_required' };
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'release:admin_required' };
      if (p.ownerCI !== undefined) {
        const executor = p.maintainers?.[0];
        if (p.ownerCI !== tx.author || !Array.isArray(p.maintainers) || p.maintainers.length !== 1 ||
            typeof executor !== 'string' || !/^[a-f0-9]{3904}$/.test(executor) || executor === tx.author ||
            p.quorumThreshold !== 1 || p.minBuilders !== 1 ||
            ![p.builders, p.requiredStagingVerifiers].every(list => Array.isArray(list) && list.length === 1 && list[0] === executor))
          return { ok: false, code: 'release:owner_ci_policy' };
      }
      const cfg = {
        ...s.config,
        ...(p.ownerCI ? { ownerCI: p.ownerCI } : {}),
        ...(Array.isArray(p.maintainers) ? { maintainers: [...new Set(p.maintainers.filter(x => typeof x === 'string'))].sort() } : {}),
        ...(typeof p.quorumThreshold === 'number' && Number.isSafeInteger(p.quorumThreshold) && p.quorumThreshold >= 1 ? { quorumThreshold: p.quorumThreshold } : {}),
        ...(typeof p.minBuilders === 'number' && Number.isSafeInteger(p.minBuilders) && p.minBuilders >= 1 ? { minBuilders: p.minBuilders } : {}),
        ...(Array.isArray(p.builders) ? { builders: [...new Set(p.builders.filter(x => typeof x === 'string'))].sort() } : {}),
        ...(Array.isArray(p.requiredStagingVerifiers) ? { requiredStagingVerifiers: [...new Set(p.requiredStagingVerifiers.filter(x => typeof x === 'string'))].sort() } : {}),
        ...(Array.isArray(p.streams) ? { streams: [...new Set(p.streams.filter(x => typeof x === 'string' && STREAM_RE.test(x)))].sort() } : {}),
      };
      const streams = { ...s.streams };
      for (const st of cfg.streams) if (!streams[st]) streams[st] = {};
      return { ok: true, state: { ...s, config: cfg, streams } };
    }

    if (action === 'recordBuild' || action === 'recordAudit' || action === 'approve') {
      const current = evaluateCandidate(s, p.commitSha, 'channel/production');
      if (current.candidateId !== p.candidateId || !Object.keys(current.builderParityByKey).length) {
        return { ok: false, code: 'release:stale_candidate' };
      }
      if (action === 'recordBuild' && current.builderParityByKey[p.key]?.agreedHash !== p.artifactHash) {
        return { ok: false, code: 'release:artifact_mismatch' };
      }
      if (action === 'recordAudit' && p.stream !== undefined && p.stream !== 'channel/staging') {
        return { ok: false, code: 'release:invalid_stream' };
      }
    }

    if (action === 'recordBuild') {
      if (s.config.builders && !s.config.builders.includes(tx.author)) return { ok: false, code: 'release:not_a_builder' };
      const artifact = s.streams['channel/staging'][p.key];
      if (['pkgRef', 'treeRoot', 'drvRef'].some(k => p[k] !== undefined && p[k] !== artifact[k])) {
        return { ok: false, code: 'release:artifact_mismatch' };
      }
      if (!isPublisher(ctx, tx.author) && !ctx.can('writer', tx.author)) return { ok: false, code: 'release:writer_required' };
      if (typeof p.commitSha !== 'string' || !SHA1_OR_HEX64.test(p.commitSha)) return { ok: false, code: 'release:invalid_commit' };
      if (typeof p.key !== 'string' || !KEY_RE.test(p.key)) return { ok: false, code: 'release:invalid_key' };
      if (typeof p.artifactHash !== 'string' || p.artifactHash.length < 16) return { ok: false, code: 'release:invalid_artifact_hash' };
      const commitBuilds = { ...(s.builds[p.candidateId] || {}) };
      const keyBuilds = { ...(commitBuilds[p.key] || {}) };
      keyBuilds[tx.author] = {
        artifactHash: p.artifactHash,
        ...(typeof p.drvRef === 'string' ? { drvRef: p.drvRef } : {}),
        ...(typeof p.treeRoot === 'string' ? { treeRoot: p.treeRoot } : {}),
        ...(typeof p.pkgRef === 'string' ? { pkgRef: p.pkgRef } : {}),
        at: tx.authorTimestampMs,
      };
      commitBuilds[p.key] = keyBuilds;
      let nextState = { ...s, builds: { ...s.builds, [p.candidateId]: commitBuilds } };
      return { ok: true, state: nextState };
    }

    if (action === 'recordAudit') {
      if (!isPublisher(ctx, tx.author) && !ctx.can('writer', tx.author)) return { ok: false, code: 'release:writer_required' };
      if (typeof p.commitSha !== 'string' || !SHA1_OR_HEX64.test(p.commitSha)) return { ok: false, code: 'release:invalid_commit' };
      if (p.verdict !== 'pass' && p.verdict !== 'fail') return { ok: false, code: 'release:invalid_verdict' };
      const commitAudits = { ...(s.audits[p.candidateId] || {}) };
      commitAudits[tx.author] = {
        verdict: p.verdict,
        stream: typeof p.stream === 'string' ? p.stream : 'channel/staging',
        ...(typeof p.notes === 'string' ? { notes: p.notes.slice(0, 512) } : {}),
        ...(typeof p.traceRef === 'string' ? { traceRef: p.traceRef } : {}),
        pardoned: false,
        at: tx.authorTimestampMs,
      };
      let nextState = { ...s, audits: { ...s.audits, [p.candidateId]: commitAudits } };
      return { ok: true, state: nextState };
    }

    if (action === 'stage') {
      if (s.config.ownerCI ? tx.author !== s.config.maintainers[0] || !ctx.can('writer', tx.author) : !isPublisher(ctx, tx.author)) return { ok: false, code: 'release:publisher_required' };
      const stream = typeof p.stream === 'string' ? p.stream : 'channel/staging';
      if (!STREAM_RE.test(stream)) return { ok: false, code: 'release:invalid_stream' };
      if (stream === 'channel/production') {
        return { ok: false, code: 'release:production_requires_quorum_promote' };
      }
      if (!Array.isArray(p.entries) || p.entries.length === 0 || p.entries.length > 128) {
        return { ok: false, code: 'release:invalid_entries' };
      }
      const nextStreams = { ...s.streams };
      const streamMap = { ...(nextStreams[stream] || {}) };
      const nextCounters = { ...s.seqCounters };
      const nextHistory = { ...s.history };
      for (const item of p.entries) {
        if (!item || typeof item !== 'object' || typeof item.key !== 'string' || !KEY_RE.test(item.key)) {
          return { ok: false, code: 'release:invalid_key' };
        }
        if (typeof item.version !== 'string' || item.version.length === 0) {
          return { ok: false, code: 'release:invalid_version' };
        }
        const seq = nextSeqFor(nextCounters, stream, item.key);
        nextCounters[stream + '|' + item.key] = seq;
        const record = {
          ...item,
          seq,
          security: item.security === 'critical' ? 'critical' : 'normal',
          publishedAtMs: tx.authorTimestampMs,
          revoked: false,
        };
        delete record.key;
        streamMap[item.key] = record;
        const hk = stream + '|' + item.key;
        const prevHist = Array.isArray(nextHistory[hk]) ? nextHistory[hk] : [];
        nextHistory[hk] = [...prevHist.slice(-15), record];
      }
      nextStreams[stream] = streamMap;
      let nextState = { ...s, streams: nextStreams, seqCounters: nextCounters, history: nextHistory };
      if (stream === 'channel/staging') {
        const sha = p.entries[0].commitSha;
        if (!/^[0-9a-f]{40}$/.test(sha) || p.entries.some(e => e.commitSha !== sha)) return { ok: false, code: 'release:invalid_commit' };
        return stageWrites(nextState, tx, sha, 'staging', []);
      }
      return { ok: true, state: nextState };
    }

    if (action === 'approve') {
      if (s.config.ownerCI ? tx.author !== s.config.maintainers[0] || !ctx.can('writer', tx.author) : !isPublisher(ctx, tx.author)) return { ok: false, code: 'release:publisher_required' };
      const commitSha = p.commitSha;
      const fromStream = typeof p.fromStream === 'string' ? p.fromStream : 'channel/staging';
      const toStream = typeof p.toStream === 'string' ? p.toStream : 'channel/production';
      if (typeof commitSha !== 'string' || !SHA1_OR_HEX64.test(commitSha)) return { ok: false, code: 'release:invalid_commit' };
      if (fromStream !== 'channel/staging' || toStream !== 'channel/production') return { ok: false, code: 'release:invalid_stream' };
      const maintainers = s.config.maintainers || [];
      if (maintainers.length > 0 && !maintainers.includes(tx.author)) {
        return { ok: false, code: 'release:not_a_maintainer' };
      }
      const approvalKey = p.candidateId;
      const nextApprovals = {
        ...s.approvals,
        [approvalKey]: { ...(s.approvals[approvalKey] || {}), [tx.author]: tx.authorTimestampMs },
      };
      let nextState = { ...s, approvals: nextApprovals };
      const promoted = maybeAutoPromote(nextState, commitSha, fromStream, toStream, tx.authorTimestampMs);
      const changed = stagedEntries(promoted, commitSha).filter(([k]) => promoted.streams[toStream][k] !== s.streams[toStream][k]);
      return stageWrites(promoted, tx, commitSha, changed.length ? 'production' : null, changed);
    }

    if (action === 'publishAdvisory') {
      if (!isPublisher(ctx, tx.author)) return { ok: false, code: 'release:publisher_required' };
      const stream = typeof p.stream === 'string' ? p.stream : 'channel/production';
      if (!STREAM_RE.test(stream)) return { ok: false, code: 'release:invalid_stream' };
      if (typeof p.id !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(p.id)) return { ok: false, code: 'release:invalid_advisory_id' };
      const key = 'advisory/' + p.id;
      const nextCounters = { ...s.seqCounters };
      const seq = nextSeqFor(nextCounters, stream, key);
      nextCounters[stream + '|' + key] = seq;
      const record = {
        id: p.id,
        version: typeof p.version === 'string' ? p.version : String(seq),
        seq,
        kind: typeof p.kind === 'string' ? p.kind : 'upgrade',
        severity: typeof p.severity === 'string' ? p.severity : 'info',
        audiences: Array.isArray(p.audiences) ? p.audiences : ['agents', 'mcp'],
        title: String(p.title || p.id),
        summary: String(p.summary || ''),
        body: String(p.body || ''),
        docsPath: typeof p.docsPath === 'string' ? p.docsPath : null,
        match: p.match || null,
        action: p.action || null,
        sunsetAtMs: typeof p.sunsetAtMs === 'number' ? p.sunsetAtMs : null,
        supersedes: typeof p.supersedes === 'string' ? p.supersedes : null,
        expiresAtMs: typeof p.expiresAtMs === 'number' ? p.expiresAtMs : null,
        security: p.severity === 'critical' || p.kind === 'security' ? 'critical' : 'normal',
        publishedAtMs: tx.authorTimestampMs,
        revoked: p.revoked === true,
      };
      const streamMap = { ...(s.streams[stream] || {}), [key]: record };
      return { ok: true, state: { ...s, streams: { ...s.streams, [stream]: streamMap }, seqCounters: nextCounters } };
    }

    if (action === 'yank') {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'release:admin_required' };
      const stream = typeof p.stream === 'string' ? p.stream : 'channel/production';
      const key = p.key;
      if (!STREAM_RE.test(stream) || typeof key !== 'string' || !KEY_RE.test(key)) return { ok: false, code: 'release:invalid_yank' };
      const hk = stream + '|' + key;
      const hist = Array.isArray(s.history[hk]) ? s.history[hk] : [];
      const cur = s.streams[stream] && s.streams[stream][key];
      if (!cur) return { ok: false, code: 'release:unknown_key' };
      const nextCounters = { ...s.seqCounters };
      const seq = nextSeqFor(nextCounters, stream, key);
      nextCounters[hk] = seq;

      // Monotonic roll-forward rollback: find known-good target version or revoke in place
      const targetVersion = typeof p.rollbackToVersion === 'string' ? p.rollbackToVersion : null;
      const targetEntry = targetVersion !== null ? hist.slice().reverse().find(h => h.version === targetVersion && !h.revoked) : null;
      const rolledForward = targetEntry
        ? {
            ...targetEntry,
            seq,
            security: 'critical',
            publishedAtMs: tx.authorTimestampMs,
            revoked: false,
            yankedVersion: cur.version,
            ...(p.reverseMigrationProgram ? { migration: 'auto-drv', migrationProgram: p.reverseMigrationProgram } : {}),
          }
        : {
            ...cur,
            seq,
            security: 'critical',
            publishedAtMs: tx.authorTimestampMs,
            revoked: true,
          };
      const updatedHist = hist.map(h => (h.seq === cur.seq ? { ...h, revoked: true } : h));
      updatedHist.push(rolledForward);
      const streamMap = { ...(s.streams[stream] || {}), [key]: rolledForward };
      const nextYanked = {
        ...(s.yankedSourceSeqs || {}),
        ...(typeof cur.sourceSeq === 'number' ? { [hk]: Math.max(cur.sourceSeq, (s.yankedSourceSeqs && s.yankedSourceSeqs[hk]) || 0) } : {}),
      };
      return {
        ok: true,
        state: {
          ...s,
          streams: { ...s.streams, [stream]: streamMap },
          seqCounters: nextCounters,
          history: { ...s.history, [hk]: updatedHist.slice(-16) },
          yankedSourceSeqs: nextYanked,
        },
      };
    }

    return { ok: false, code: 'release:unknown_action' };
  },

  query(state, input) {
    const s = state && typeof state === 'object' ? state : emptyState();
    const q = input && typeof input === 'object' ? input : {};
    if (q.kind === 'stream') {
      const stream = typeof q.stream === 'string' ? q.stream : 'channel/production';
      const map = (s.streams && s.streams[stream]) || {};
      const entries = Object.keys(map).sort().map(k => [k, map[k]]);
      return { viewName: stream, entries };
    }
    if (q.kind === 'candidate' && typeof q.commitSha === 'string') {
      const targetStream = typeof q.targetStream === 'string' ? q.targetStream : 'channel/production';
      return evaluateCandidate(s, q.commitSha, targetStream);
    }
    if (q.kind === 'advisories') {
      const stream = typeof q.stream === 'string' ? q.stream : 'channel/production';
      const map = (s.streams && s.streams[stream]) || {};
      return Object.keys(map).sort().filter(k => k.startsWith('advisory/') && map[k] && !map[k].revoked).map(k => map[k]);
    }
    return { config: s.config, rotationChain: s.rotationChain || [], streams: Object.keys(s.streams || {}).sort() };
  },
};

export default releaseChannel;
