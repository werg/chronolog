/**
 * `chronolog/upgrade-planner`: pure deterministic upgrade-advisory evaluator
 * (docs/SOVEREIGN_UPDATES.md §7.1).
 *
 * Computes one canonical `UpgradePlan` across CLI, MCP, `SessionStart` hooks, and browser UI
 * from the log's own authority/track state + verified imported `chronolog-release-view/v1` entries.
 */

function parseSemver(v) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(v || '').trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function cmpSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

export function planUpgrade(input) {
  const q = input && typeof input === 'object' ? input : {};
  const channel = typeof q.channel === 'string' ? q.channel : 'channel/production';
  const imported = q.importedEntries && typeof q.importedEntries === 'object' ? q.importedEntries : {};
  const activeSeqs = q.activeSeqs && typeof q.activeSeqs === 'object' ? q.activeSeqs : {};
  const seals = new Set(Array.isArray(q.seals) ? q.seals : []);
  const detached = new Set(Array.isArray(q.detachedTargets) ? q.detachedTargets : []);
  const schemas = q.schemaVersions && typeof q.schemaVersions === 'object' ? q.schemaVersions : {};
  const interpreterRef = typeof q.interpreterRef === 'string' ? q.interpreterRef : null;
  const shellProduct = typeof q.shellProduct === 'string' ? q.shellProduct : 'tendril-cli';
  const shellPlatform = typeof q.shellPlatform === 'string' ? q.shellPlatform : null;
  const installedShellVersion = typeof q.installedShellVersion === 'string' ? q.installedShellVersion : null;
  const delayMs = typeof q.delayMs === 'number' && q.delayMs > 0 ? q.delayMs : 0;
  const expediteCritical = q.expediteCritical !== false;
  const authorityFinalThroughMs = typeof q.authorityFinalThroughMs === 'number' ? q.authorityFinalThroughMs : 0;
  const nowMs = typeof q.nowMs === 'number' ? q.nowMs : authorityFinalThroughMs;
  const currentCutTimeMs = typeof q.currentCutTimeMs === 'number' ? q.currentCutTimeMs : 0;
  const expectedCadenceMs = typeof q.expectedCadenceMs === 'number' ? q.expectedCadenceMs : null;

  const staleChannel = expectedCadenceMs !== null && currentCutTimeMs > 0 && (nowMs - currentCutTimeMs > expectedCadenceMs);

  const autoApply = [];
  const soaking = [];
  const previewMerge = [];
  const held = [];
  const advisories = [];
  /** @type {Record<string, unknown> | null} */
  let shellUpdate = null;

  for (const key of Object.keys(imported).sort()) {
    const entry = imported[key];
    if (!entry || typeof entry !== 'object') continue;

    if (key.startsWith('advisory/')) {
      if (entry.revoked) continue;
      if (typeof entry.expiresAtMs === 'number' && nowMs > entry.expiresAtMs) continue;
      advisories.push({
        id: entry.id || key.slice('advisory/'.length),
        seq: entry.seq,
        kind: entry.kind || 'notice',
        severity: entry.severity || 'info',
        title: entry.title || key,
        summary: entry.summary || '',
        action: entry.action || null,
        sunsetAtMs: entry.sunsetAtMs ?? null,
      });
      continue;
    }

    if (key.startsWith('shell/')) {
      const targetKey = shellPlatform ? 'shell/' + shellProduct + '/' + shellPlatform : null;
      if (targetKey && key === targetKey && !entry.revoked) {
        const newer = !installedShellVersion || (cmpSemver(entry.version, installedShellVersion) ?? 1) > 0;
        if (newer) {
          shellUpdate = {
            key,
            from: installedShellVersion,
            to: entry.version,
            seq: entry.seq,
            sha256: entry.sha256 || null,
            urls: Array.isArray(entry.urls) ? entry.urls : [],
            security: entry.security || 'normal',
          };
        }
      }
      continue;
    }

    if (entry.revoked) continue;
    const curSeq = typeof activeSeqs[key] === 'number' ? activeSeqs[key] : 0;
    if (typeof entry.seq === 'number' && entry.seq <= curSeq) continue;

    const target = key.startsWith('std/') ? 'topic:' + key.slice(4) : key.startsWith('template/') ? 'branch:' + key.slice(9) : key;
    if (seals.has('bind:' + key.slice(4)) && key.startsWith('std/') || seals.has('track:page') || seals.has('bind:' + key) || seals.has(key)) {
      held.push({ key, version: entry.version, seq: entry.seq, reason: 'TRACK_BLOCKED_BY_SEAL' });
      continue;
    }
    if (detached.has(key) || detached.has(target)) {
      previewMerge.push({ key, version: entry.version, seq: entry.seq, reason: 'TRACK_DETACHED_LOCAL_OVERRIDE', treeRoot: entry.treeRoot || null });
      continue;
    }
    if (entry.requiredInterpreter && entry.requiredInterpreter !== interpreterRef) {
      held.push({ key, version: entry.version, seq: entry.seq, reason: 'TRACK_INTERPRETER_MISMATCH' });
      continue;
    }
    if (entry.migration === 'manual') {
      held.push({ key, version: entry.version, seq: entry.seq, reason: 'TRACK_MIGRATION_REQUIRED' });
      continue;
    }
    const curSchema = schemas[key];
    if ((curSchema === undefined && (entry.compatibleSchemaVersions || entry.stateSchemaVersion)) ||
        (entry.migration === 'auto-drv' && (!entry.migrationProgram?.fromSchemaVersions?.includes(curSchema) ||
          entry.migrationProgram.toSchemaVersion !== entry.stateSchemaVersion))) {
      held.push({ key, version: entry.version, seq: entry.seq, reason: 'TRACK_MIGRATION_REQUIRED' });
      continue;
    }
    if (curSchema !== undefined) {
      const compat = Array.isArray(entry.compatibleSchemaVersions)
        ? entry.compatibleSchemaVersions.includes(curSchema)
        : !entry.stateSchemaVersion || entry.stateSchemaVersion === curSchema;
      if (!compat) {
        const mp = entry.migrationProgram;
        if (!(entry.migration === 'auto-drv' && mp && Array.isArray(mp.fromSchemaVersions) && mp.fromSchemaVersions.includes(curSchema))) {
          held.push({
            key,
            version: entry.version,
            seq: entry.seq,
            reason: entry.security === 'critical' ? 'TRACK_ROLLBACK_MIGRATION_REQUIRED' : 'TRACK_MIGRATION_REQUIRED',
          });
          continue;
        }
      }
    }
    if (!(entry.security === 'critical' && expediteCritical) && delayMs > 0) {
      const readyAtMs = (entry.publishedAtMs || 0) + delayMs;
      if (authorityFinalThroughMs < readyAtMs) {
        soaking.push({ key, version: entry.version, seq: entry.seq, readyAtMs });
        continue;
      }
    }
    autoApply.push({
      key,
      version: entry.version,
      seq: entry.seq,
      mode: entry.migration === 'auto-drv' ? 'auto-drv' : 'direct',
      security: entry.security || 'normal',
    });
  }

  const nextActions = [];
  if (shellUpdate) nextActions.push('tendril upgrade --channel ' + channel.replace(/^channel\//, ''));
  for (const pm of previewMerge) nextActions.push('Preview in-VM 3-way merge for ' + pm.key + '@' + pm.version);
  for (const h of held) nextActions.push('Review held update ' + h.key + '@' + h.version + ' (' + h.reason + ')');
  for (const a of advisories) if (typeof a.action === 'string' && a.action) nextActions.push(a.action);

  return {
    channel,
    currentCutTimeMs,
    staleChannel,
    autoApply,
    soaking,
    previewMerge,
    held,
    advisories,
    shellUpdate,
    nextActions,
    hasUpdates: Boolean(shellUpdate || autoApply.length || previewMerge.length || held.length || advisories.length),
  };
}

export const upgradePlanner = {
  reduce(state) {
    return { ok: true, state: state ?? null };
  },
  query(_state, input) {
    return planUpgrade(input);
  },
};

export default upgradePlanner;
