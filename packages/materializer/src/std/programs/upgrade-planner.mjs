/**
 * `chronolog/upgrade-planner`: pure deterministic upgrade-advisory evaluator
 * (docs/SOVEREIGN_UPDATES.md §7.1).
 *
 * Computes one canonical `UpgradePlan` across CLI, MCP, `SessionStart` hooks, and browser UI
 * from the log's own bindings and the releases a release log showed it (docs/SHOWN.md).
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

function matchesAffected(entry, installedVersions, installedHashes, activeSeqs) {
  const aff = entry.affected && typeof entry.affected === 'object' ? entry.affected : null;
  const targetKey = (aff && typeof aff.key === 'string' ? aff.key : null) || (typeof entry.targetKey === 'string' ? entry.targetKey : null);
  if (!aff && !targetKey) return false;
  const keys = targetKey ? [targetKey] : [...new Set([...Object.keys(installedVersions), ...Object.keys(installedHashes), ...Object.keys(activeSeqs)])];
  for (const k of keys) {
    const ver = installedVersions[k];
    const hash = installedHashes[k];
    const seq = activeSeqs[k];
    if (ver === undefined && hash === undefined && seq === undefined) continue;
    let matched = true;
    let hasConstraint = false;
    if (aff && Array.isArray(aff.versions) && aff.versions.length > 0) {
      hasConstraint = true;
      if (typeof ver !== 'string' || !aff.versions.includes(ver)) matched = false;
    }
    if (aff && Array.isArray(aff.hashes) && aff.hashes.length > 0) {
      hasConstraint = true;
      if (typeof hash !== 'string' || !aff.hashes.includes(hash)) matched = false;
    }
    if (aff && typeof aff.minSeq === 'number') {
      hasConstraint = true;
      if (typeof seq !== 'number' || seq < aff.minSeq) matched = false;
    }
    if (aff && typeof aff.maxSeq === 'number') {
      hasConstraint = true;
      if (typeof seq !== 'number' || seq > aff.maxSeq) matched = false;
    }
    if (matched && (hasConstraint || targetKey === k)) return true;
  }
  return false;
}

export function planUpgrade(input) {
  const q = input && typeof input === 'object' ? input : {};
  const channel = typeof q.channel === 'string' ? q.channel : 'channel/production';
  const imported = q.importedEntries && typeof q.importedEntries === 'object' ? q.importedEntries : {};
  const activeSeqs = q.activeSeqs && typeof q.activeSeqs === 'object' ? q.activeSeqs : {};
  const installedVersions = q.installedVersions && typeof q.installedVersions === 'object' ? q.installedVersions : {};
  const installedHashes = q.installedHashes && typeof q.installedHashes === 'object' ? q.installedHashes : {};
  // The releases whose topic or branch is under a seal, at its own place or above it. Whoever asks knows the rules of the log
  const sealed = new Set(Array.isArray(q.sealed) ? q.sealed : []);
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

  const supersededIds = new Set();
  for (const key of Object.keys(imported)) {
    const entry = imported[key];
    if (key.startsWith('advisory/') && entry && typeof entry === 'object' && !entry.revoked && typeof entry.supersedes === 'string' && entry.supersedes) {
      if (!(typeof entry.expiresAtMs === 'number' && nowMs > entry.expiresAtMs)) {
        supersededIds.add(entry.supersedes);
      }
    }
  }

  const autoApply = [];
  const soaking = [];
  const previewMerge = [];
  const held = [];
  const haltedYanked = [];
  const advisories = [];
  /** @type {Record<string, unknown> | null} */
  let shellUpdate = null;

  for (const key of Object.keys(imported).sort()) {
    const entry = imported[key];
    if (!entry || typeof entry !== 'object') continue;

    if (key.startsWith('advisory/')) {
      if (entry.revoked) continue;
      if (typeof entry.expiresAtMs === 'number' && nowMs > entry.expiresAtMs) continue;
      const advId = entry.id || key.slice('advisory/'.length);
      if (supersededIds.has(advId)) continue;
      const affectedInstalled = matchesAffected(entry, installedVersions, installedHashes, activeSeqs);
      const adv = {
        id: advId,
        seq: entry.seq,
        kind: entry.kind || 'notice',
        severity: entry.severity || 'info',
        title: entry.title || key,
        summary: entry.summary || '',
        action: entry.action || null,
        actionHint: entry.actionHint || (typeof entry.action === 'string' ? entry.action : null),
        targetKey: entry.targetKey ?? null,
        affected: entry.affected ?? null,
        targetVersion: entry.targetVersion ?? null,
        targetRef: entry.targetRef ?? null,
        rollbackTo: entry.rollbackTo ?? null,
        requiresMigration: entry.requiresMigration === true,
        supersedes: entry.supersedes ?? null,
        expiresAtMs: entry.expiresAtMs ?? null,
        sunsetAtMs: entry.sunsetAtMs ?? null,
        advisoryHash: entry.advisoryHash ?? null,
        affectedInstalled,
      };
      advisories.push(adv);
      if (affectedInstalled && (adv.kind === 'yank' || adv.kind === 'rollback' || adv.severity === 'critical')) {
        const target = adv.targetKey || key;
        haltedYanked.push({
          key: target,
          version: installedVersions[target] || null,
          seq: entry.seq,
          reason: adv.summary || adv.title,
          rollbackTo: adv.rollbackTo || adv.targetVersion || null,
          advisoryId: adv.id,
        });
      }
      continue;
    }

    if (key.startsWith('shell/')) {
      const targetKey = shellPlatform ? 'shell/' + shellProduct + '/' + shellPlatform : null;
      if (targetKey && key === targetKey) {
        if (entry.revoked) {
          if (installedShellVersion && installedShellVersion === entry.version) {
            haltedYanked.push({
              key,
              version: installedShellVersion,
              seq: entry.seq,
              reason: entry.reason || 'SHELL_RELEASE_YANKED',
              rollbackTo: null,
              advisoryId: null,
            });
          }
          continue;
        }
        const newer = !installedShellVersion || (cmpSemver(entry.version, installedShellVersion) ?? 1) > 0 || (typeof entry.yankedVersion === 'string' && installedShellVersion === entry.yankedVersion);
        if (newer) {
          shellUpdate = {
            key,
            from: installedShellVersion,
            to: entry.version,
            seq: entry.seq,
            sha256: entry.sha256 || null,
            urls: Array.isArray(entry.urls) ? entry.urls : [],
            security: entry.security || 'normal',
            yankedVersion: entry.yankedVersion || null,
          };
        }
      }
      continue;
    }

    const installedVer = installedVersions[key];
    const installedHash = installedHashes[key];
    const curSeq = typeof activeSeqs[key] === 'number' ? activeSeqs[key] : 0;
    if (entry.revoked) {
      const runningRevoked = (typeof installedVer === 'string' && installedVer === entry.version)
        || (typeof installedHash === 'string' && (installedHash === entry.pkgRef || installedHash === entry.sha256 || installedHash === entry.treeRoot))
        || (curSeq > 0 && typeof entry.seq === 'number' && curSeq <= entry.seq);
      if (runningRevoked) {
        haltedYanked.push({
          key,
          version: installedVer || entry.version,
          seq: entry.seq,
          reason: entry.reason || 'RELEASE_YANKED',
          rollbackTo: null,
          advisoryId: null,
        });
      }
      continue;
    }
    if (typeof entry.yankedVersion === 'string' && installedVer === entry.yankedVersion) {
      haltedYanked.push({
        key,
        version: installedVer,
        seq: entry.seq,
        reason: entry.reason || ('Version ' + entry.yankedVersion + ' yanked; roll forward to ' + entry.version),
        rollbackTo: entry.rollbackToVersion || entry.version,
        advisoryId: null,
      });
    }
    if (typeof entry.seq === 'number' && entry.seq <= curSeq) continue;

    const target = key.startsWith('std/') ? 'topic:' + key.slice(4) : key.startsWith('template/') ? 'branch:' + key.slice(9) : key;
    if (sealed.has(key)) {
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
    const directlyCompat = curSchema !== undefined && (
      !entry.stateSchemaVersion
      || entry.stateSchemaVersion === curSchema
      || (Array.isArray(entry.compatibleSchemaVersions) && entry.compatibleSchemaVersions.includes(curSchema))
    );
    if ((curSchema === undefined && (entry.compatibleSchemaVersions || entry.stateSchemaVersion)) ||
        (!directlyCompat && entry.migration === 'auto-drv' && (!entry.migrationProgram?.fromSchemaVersions?.includes(curSchema) ||
          entry.migrationProgram.toSchemaVersion !== entry.stateSchemaVersion))) {
      held.push({ key, version: entry.version, seq: entry.seq, reason: 'TRACK_MIGRATION_REQUIRED' });
      continue;
    }
    if (curSchema !== undefined && !directlyCompat) {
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
  for (const hy of haltedYanked) {
    nextActions.push(hy.rollbackTo
      ? 'URGENT: ' + hy.key + ' is yanked (' + hy.reason + '); roll forward to ' + hy.rollbackTo
      : 'URGENT: ' + hy.key + ' is yanked (' + hy.reason + '); halt writes until replacement is published');
  }
  if (shellUpdate) nextActions.push('tendril upgrade --channel ' + channel.replace(/^channel\//, ''));
  for (const pm of previewMerge) nextActions.push('Preview in-VM 3-way merge for ' + pm.key + '@' + pm.version);
  for (const h of held) nextActions.push('Review held update ' + h.key + '@' + h.version + ' (' + h.reason + ')');
  for (const a of advisories) {
    const hint = typeof a.actionHint === 'string' && a.actionHint ? a.actionHint : (typeof a.action === 'string' && a.action ? a.action : null);
    if (hint) nextActions.push(hint);
  }

  return {
    channel,
    currentCutTimeMs,
    staleChannel,
    autoApply,
    soaking,
    previewMerge,
    held,
    haltedYanked,
    advisories,
    shellUpdate,
    nextActions,
    hasUpdates: Boolean(shellUpdate || autoApply.length || previewMerge.length || held.length || haltedYanked.length || advisories.length),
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
