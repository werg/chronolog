/**
 * `chronolog/release-channel`: which releases are out, by whose word (docs/SOVEREIGN_UPDATES.md §3–§4). Other logs
 * are shown a release where it stands in the state: `['topic', 'releases', 'streams', stream, key]` (docs/SHOWN.md).
 *
 * Streams: `channel/dev`, `channel/staging`, `channel/production` (plus custom org streams).
 * Production promotion enforces:
 *   1. >= `config.quorumThreshold` distinct maintainer approvals;
 *   2. >= `config.minBuilders` independent reproducible build claims agreeing on artifact hash;
 *   3. Every `config.requiredStagingVerifiers` has posted a `pass` audit verdict and zero
 *      un-pardoned `fail` verdicts exist for the candidate commit.
 *
 * Who builds and audits writes here as a member. The config can let guests do it too (`guests: true`): their word counts like anybody's then.
 *
 * Configuring, staging, approving, advising and yanking ask for `bind`. The config can name another word in its place: `policy: { word }`.
 */

import { canonicalJson, sha256 } from 'chronolog:crypto';
import { idList } from './shared/key-id.mjs';
import { adminWord, withAdminWord } from './shared/holds.mjs';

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

/** Why a guest can't say what it built or found, or null. */
const barred = (ctx, tx) => (tx.guest !== undefined && ctx.config?.guests !== true ? { ok: false, code: 'release:guests' } : null);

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

/**
 * A release with all that a log takes from it when it puts it in (docs/SHOWN.md §3), and the hash of that as `code`: whoever goes by this line shows the
 * hash, and the entry there brings the rest.
 */
function installable(release) {
  if (typeof release.pkgRef !== 'string') return release;
  const m = release.migrationProgram || null;
  const code = {
    pkgRef: release.pkgRef,
    exportName: release.exportName || 'default',
    imports: release.imports || {},
    builtins: release.builtins || {},
    requiredInterpreter: release.requiredInterpreter || null,
    stateSchemaVersion: release.stateSchemaVersion || null,
    compatibleSchemaVersions: release.compatibleSchemaVersions || [],
    migrationProgram: m && Object.fromEntries(CONVERTER.filter(k => m[k] !== undefined && m[k] !== null).map(k => [k, m[k]])),
  };
  return { ...release, ...code, code: sha256(canonicalJson(code)) };
}
const CONVERTER = ['pkgRef', 'exportName', 'profile', 'maxFuel', 'maxMemoryBytes', 'testPkgRef', 'fromSchemaVersions', 'toSchemaVersion'];

function withEntryHash(record) {
  const { entryHash: _, ...body } = record;
  return { ...body, entryHash: sha256(canonicalJson(body)) };
}

function withAdvisoryHash(record) {
  const { advisoryHash: _, ...body } = record;
  return { ...body, advisoryHash: sha256(canonicalJson(body)) };
}

function normalizeAffected(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out = {};
  if (typeof raw.key === 'string' && KEY_RE.test(raw.key)) out.key = raw.key;
  if (Array.isArray(raw.versions)) {
    const versions = [...new Set(raw.versions.filter(v => typeof v === 'string' && v.length > 0 && v.length <= 64))].sort();
    if (versions.length > 0) out.versions = versions;
  }
  if (Array.isArray(raw.hashes)) {
    const hashes = [...new Set(raw.hashes.filter(h => typeof h === 'string' && h.length >= 16 && h.length <= 128))].sort();
    if (hashes.length > 0) out.hashes = hashes;
  }
  if (typeof raw.minSeq === 'number' && Number.isSafeInteger(raw.minSeq) && raw.minSeq >= 0) out.minSeq = raw.minSeq;
  if (typeof raw.maxSeq === 'number' && Number.isSafeInteger(raw.maxSeq) && raw.maxSeq >= 0) out.maxSeq = raw.maxSeq;
  return Object.keys(out).length > 0 ? out : null;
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
  const minBuilders = Math.max(2, cfg.minBuilders || 2);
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
    const promoted = withEntryHash({
      ...srcMap[key],
      seq,
      sourceSeq: srcMap[key].seq,
      promotedFrom: fromStream,
      publishedAtMs: atMs,
    });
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

// The state, and what follows from it for the source and the packages: they take it with this very write, or all of it is refused.
function promoted(state, commitSha, branch, entries) {
  const refs = branch ? ['refs/heads/' + branch, 'refs/releases/' + branch] : [];
  if (branch === 'production') {
    for (const version of new Set(entries.map(([, v]) => v.version))) refs.push('refs/tags/v' + version);
  }
  const source = refs.map(ref => ({ command: 'push', arguments: { ref, newSha: commitSha, commits: [] } }));
  const packages = entries.filter(([, v]) => v.pkgRef)
    .map(([name, v]) => ({ command: 'publish', arguments: { name, version: v.version, pkgRef: v.pkgRef, drvRef: v.drvRef || null } }));
  return { ok: true, state, applies: [{ topic: 'source', commands: source }, { topic: 'packages', commands: packages }] };
}

const KNOWN_ACTIONS = new Set(['configure', 'recordBuild', 'recordAudit', 'stage', 'approve', 'publishAdvisory', 'yank']);

export const releaseChannel = {
  reduce(prevState, tx, ctx) {
    const s = prevState && typeof prevState === 'object' ? prevState : emptyState();
    const p = tx.payload && typeof tx.payload === 'object' ? tx.payload : null;
    if (!p) return { ok: false, code: 'release:invalid_payload' };
    const word = adminWord(ctx.config);
    if (word === null) return { ok: false, code: 'release:invalid_policy' };
    const action = KNOWN_ACTIONS.has(tx.intent) ? tx.intent : (typeof p.action === 'string' ? p.action : tx.intent);

    const { author } = tx;
    if (action === 'configure') {
      const { maintainers } = s.config;
      if (!maintainers.includes(author)) ctx.need(word);
      const cfg = {
        ...s.config,
        ...(Array.isArray(p.maintainers) ? { maintainers: idList(p.maintainers) } : {}),
        ...(typeof p.quorumThreshold === 'number' && Number.isSafeInteger(p.quorumThreshold) && p.quorumThreshold >= 1 ? { quorumThreshold: p.quorumThreshold } : {}),
        ...(typeof p.minBuilders === 'number' && Number.isSafeInteger(p.minBuilders) && p.minBuilders >= 1 ? { minBuilders: p.minBuilders } : {}),
        ...(Array.isArray(p.builders) ? { builders: idList(p.builders) } : {}),
        ...(Array.isArray(p.requiredStagingVerifiers) ? { requiredStagingVerifiers: idList(p.requiredStagingVerifiers) } : {}),
        ...(Array.isArray(p.streams) ? { streams: [...new Set(p.streams.filter(x => typeof x === 'string' && STREAM_RE.test(x)))].sort() } : {}),
      };
      // Once there are maintainers, as many of them as a release takes have to ask for the same change
      const ask = sha256(canonicalJson({ from: s.config, to: cfg }));
      if (maintainers.length > 0) {
        if (!maintainers.includes(author)) return { ok: false, code: 'release:not_a_maintainer' };
        const asked = [...new Set([...((s.asked && s.asked[ask]) || []), author])].sort();
        if (asked.length < s.config.quorumThreshold) return { ok: true, state: { ...s, asked: { ...s.asked, [ask]: asked } } };
      }
      const streams = { ...s.streams };
      for (const st of cfg.streams) if (!streams[st]) streams[st] = {};
      return { ok: true, state: { ...s, config: cfg, streams, asked: {} } };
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
      if (s.config.builders && !s.config.builders.includes(author)) return { ok: false, code: 'release:not_a_builder' };
      const artifact = s.streams['channel/staging'][p.key];
      if (['pkgRef', 'treeRoot', 'drvRef'].some(k => p[k] !== undefined && p[k] !== artifact[k])) {
        return { ok: false, code: 'release:artifact_mismatch' };
      }
      const no = barred(ctx, tx);
      if (no !== null) return no;
      if (typeof p.commitSha !== 'string' || !SHA1_OR_HEX64.test(p.commitSha)) return { ok: false, code: 'release:invalid_commit' };
      if (typeof p.key !== 'string' || !KEY_RE.test(p.key)) return { ok: false, code: 'release:invalid_key' };
      if (typeof p.artifactHash !== 'string' || p.artifactHash.length < 16) return { ok: false, code: 'release:invalid_artifact_hash' };
      const commitBuilds = { ...(s.builds[p.candidateId] || {}) };
      const keyBuilds = { ...(commitBuilds[p.key] || {}) };
      keyBuilds[author] = {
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
      const no = barred(ctx, tx);
      if (no !== null) return no;
      if (typeof p.commitSha !== 'string' || !SHA1_OR_HEX64.test(p.commitSha)) return { ok: false, code: 'release:invalid_commit' };
      if (p.verdict !== 'pass' && p.verdict !== 'fail') return { ok: false, code: 'release:invalid_verdict' };
      const commitAudits = { ...(s.audits[p.candidateId] || {}) };
      commitAudits[author] = {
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
        const { reason: _, key: _k, entryHash: _eh, ...said } = item;
        const record = withEntryHash({
          ...installable(said),
          seq,
          security: item.security === 'critical' ? 'critical' : 'normal',
          publishedAtMs: tx.authorTimestampMs,
          revoked: false,
        });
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
        return promoted(nextState, sha, 'staging', []);
      }
      return { ok: true, state: nextState };
    }

    if (action === 'approve') {
      const commitSha = p.commitSha;
      const fromStream = typeof p.fromStream === 'string' ? p.fromStream : 'channel/staging';
      const toStream = typeof p.toStream === 'string' ? p.toStream : 'channel/production';
      if (typeof commitSha !== 'string' || !SHA1_OR_HEX64.test(commitSha)) return { ok: false, code: 'release:invalid_commit' };
      if (fromStream !== 'channel/staging' || toStream !== 'channel/production') return { ok: false, code: 'release:invalid_stream' };
      const maintainers = s.config.maintainers || [];
      if (maintainers.length > 0 && !maintainers.includes(author)) {
        return { ok: false, code: 'release:not_a_maintainer' };
      }
      const approvalKey = p.candidateId;
      const nextApprovals = {
        ...s.approvals,
        [approvalKey]: { ...(s.approvals[approvalKey] || {}), [author]: tx.authorTimestampMs },
      };
      let nextState = { ...s, approvals: nextApprovals };
      const next = maybeAutoPromote(nextState, commitSha, fromStream, toStream, tx.authorTimestampMs);
      const changed = stagedEntries(next, commitSha).filter(([k]) => next.streams[toStream][k] !== s.streams[toStream][k]);
      return promoted(next, commitSha, changed.length ? 'production' : null, changed);
    }

    if (action === 'publishAdvisory') {
      const stream = typeof p.stream === 'string' ? p.stream : 'channel/production';
      if (!STREAM_RE.test(stream)) return { ok: false, code: 'release:invalid_stream' };
      if (typeof p.id !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(p.id)) return { ok: false, code: 'release:invalid_advisory_id' };
      const key = 'advisory/' + p.id;
      const nextCounters = { ...s.seqCounters };
      const seq = nextSeqFor(nextCounters, stream, key);
      nextCounters[stream + '|' + key] = seq;
      const kind = typeof p.kind === 'string' && p.kind.length > 0 ? p.kind : 'upgrade';
      const severity = typeof p.severity === 'string' && p.severity.length > 0 ? p.severity : 'info';
      const affected = normalizeAffected(p.affected);
      const targetKey = typeof p.targetKey === 'string' && KEY_RE.test(p.targetKey)
        ? p.targetKey
        : (affected && typeof affected.key === 'string' ? affected.key : null);
      const expiresAtMs = typeof p.expiresAtMs === 'number'
        ? p.expiresAtMs
        : (typeof p.expiresAt === 'number' ? p.expiresAt : null);
      const rollbackTo = typeof p.rollbackTo === 'string' && p.rollbackTo.length > 0
        ? p.rollbackTo
        : (typeof p.rollbackToVersion === 'string' && p.rollbackToVersion.length > 0 ? p.rollbackToVersion : null);
      const actionHint = typeof p.actionHint === 'string' && p.actionHint.length > 0
        ? p.actionHint.slice(0, 512)
        : (typeof p.action === 'string' && p.action.length > 0 ? p.action.slice(0, 512) : null);
      const isCritical = severity === 'critical' || severity === 'security' || kind === 'security' || kind === 'security-advisory' || kind === 'yank' || kind === 'rollback';
      const record = withAdvisoryHash({
        id: p.id,
        version: typeof p.version === 'string' ? p.version : String(seq),
        seq,
        kind,
        severity,
        audiences: Array.isArray(p.audiences) ? p.audiences : ['agents', 'mcp'],
        title: String(p.title || p.id),
        summary: String(p.summary || ''),
        body: String(p.body || ''),
        docsPath: typeof p.docsPath === 'string' ? p.docsPath : null,
        targetKey,
        affected,
        targetVersion: typeof p.targetVersion === 'string' && p.targetVersion.length > 0 ? p.targetVersion : null,
        targetRef: typeof p.targetRef === 'string' && p.targetRef.length > 0 ? p.targetRef : null,
        rollbackTo,
        requiresMigration: p.requiresMigration === true,
        actionHint,
        match: p.match || null,
        action: p.action || null,
        sunsetAtMs: typeof p.sunsetAtMs === 'number' ? p.sunsetAtMs : null,
        supersedes: typeof p.supersedes === 'string' && p.supersedes.length > 0 ? p.supersedes : null,
        expiresAtMs,
        security: isCritical ? 'critical' : 'normal',
        publishedAtMs: tx.authorTimestampMs,
        revoked: p.revoked === true,
      });
      const streamMap = { ...(s.streams[stream] || {}), [key]: record };
      return { ok: true, state: { ...s, streams: { ...s.streams, [stream]: streamMap }, seqCounters: nextCounters } };
    }

    if (action === 'yank') {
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
      if (targetVersion !== null && !targetEntry) {
        return { ok: false, code: 'release:rollback_target_not_found' };
      }
      const reason = typeof p.reason === 'string' && p.reason ? p.reason.slice(0, 512) : undefined;
      const rolledForward = targetEntry
        ? withEntryHash(installable({
            ...targetEntry,
            seq,
            security: 'critical',
            publishedAtMs: tx.authorTimestampMs,
            revoked: false,
            yankedVersion: cur.version,
            rollbackToVersion: targetEntry.version,
            ...(reason !== undefined ? { reason } : {}),
            ...(p.reverseMigrationProgram ? { migration: 'auto-drv', migrationProgram: p.reverseMigrationProgram } : {}),
          }))
        : withEntryHash({
            ...cur,
            seq,
            security: 'critical',
            publishedAtMs: tx.authorTimestampMs,
            revoked: true,
            ...(reason !== undefined ? { reason } : {}),
          });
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
    return { config: s.config, asked: s.asked || {}, streams: Object.keys(s.streams || {}).sort() };
  },

  describe(_state, ctx) {
    const text = { type: 'string' }, ids = { type: 'array', items: text }, number = { type: 'integer', minimum: 1 };
    const open = { type: 'object', properties: {}, additionalProperties: true };
    const object = (properties, required = [], more = {}) => ({ type: 'object', properties, required, ...more });
    const candidate = { candidateId: text, commitSha: text };
    return withAdminWord({
      commands: [
        { name: 'configure', description: 'Say who maintains and what a release takes. That needs `bind` or to be a maintainer; once there are maintainers, as many of them as a release takes.',
          input: object({ maintainers: ids, quorumThreshold: number, minBuilders: number, builders: ids, requiredStagingVerifiers: ids, streams: ids }) },
        { name: 'recordBuild', description: 'Say what building a candidate gave you.',
          input: object({ ...candidate, key: text, artifactHash: text, drvRef: text, treeRoot: text, pkgRef: text }, ['candidateId', 'commitSha', 'key', 'artifactHash']) },
        { name: 'recordAudit', description: 'Say what you think of a candidate.',
          input: object({ ...candidate, verdict: { type: 'string', enum: ['pass', 'fail'] }, stream: text, notes: text, traceRef: text }, ['candidateId', 'commitSha', 'verdict']) },
        { name: 'stage', needs: 'bind', description: 'Put entries on a stream other than production.', input: object({ stream: text, entries: { type: 'array', items: open } }, ['entries']) },
        { name: 'approve', needs: 'bind', description: 'Approve a staged candidate for production. It goes out with enough approvals, builds and audits.',
          input: object({ ...candidate, fromStream: text, toStream: text }, ['candidateId', 'commitSha']) },
        { name: 'publishAdvisory', needs: 'bind', description: 'Tell everybody of a stream something: an upgrade, a fault, a way back.',
          input: object({ id: text, stream: text, kind: text, severity: text, title: text, summary: text, body: text }, ['id'], { additionalProperties: true }) },
        { name: 'yank', needs: 'bind', description: 'Take a release back, or go back to an earlier one.',
          input: object({ stream: text, key: text, rollbackToVersion: text, reason: text, reverseMigrationProgram: true }, ['key']) },
      ],
      queries: [],
    }, ctx);
  },
};

export default releaseChannel;
