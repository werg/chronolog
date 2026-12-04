/** Shared source embedded in the standard admission module, with no runtime import dependency. */
export const LOG_TARGET_POLICY_JS = `
const LOG_TARGET_HASH = /^[0-9a-f]{64}$/;
const LOG_TARGET_RULE_FIELDS = ['logId', 'topics', 'fromTimestampMs', 'throughTimestampMs', 'opIds', 'importsOnly'];

function normalizeLogTargets(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) ||
      Object.keys(raw).some(k => k !== 'sources' && k !== 'registryTopic') ||
      (raw.sources !== undefined && (!Array.isArray(raw.sources) || raw.sources.length > 256)) ||
      (raw.registryTopic !== undefined && raw.registryTopic !== '$branches')) return null;
  const sources = [];
  for (const source of raw.sources || []) {
    if (!source || typeof source !== 'object' || Array.isArray(source) ||
        Object.keys(source).some(k => !LOG_TARGET_RULE_FIELDS.includes(k)) ||
        typeof source.logId !== 'string' || !LOG_TARGET_HASH.test(source.logId)) return null;
    if (source.topics !== undefined && (!Array.isArray(source.topics) || source.topics.length > 256 ||
        source.topics.some(t => typeof t !== 'string' || t.length === 0 || t.length > 256))) return null;
    if (source.opIds !== undefined && (!Array.isArray(source.opIds) || source.opIds.length > 4096 ||
        source.opIds.some(id => typeof id !== 'string' || !LOG_TARGET_HASH.test(id)))) return null;
    if (source.importsOnly !== undefined && typeof source.importsOnly !== 'boolean') return null;
    for (const field of ['fromTimestampMs', 'throughTimestampMs']) {
      if (source[field] !== undefined && (!Number.isSafeInteger(source[field]) || source[field] < 0)) return null;
    }
    if (source.fromTimestampMs !== undefined && source.throughTimestampMs !== undefined &&
        source.fromTimestampMs > source.throughTimestampMs) return null;
    sources.push({
      logId: source.logId,
      ...(source.topics === undefined ? {} : { topics: Array.from(new Set(source.topics)).sort() }),
      ...(source.opIds === undefined ? {} : { opIds: Array.from(new Set(source.opIds)).sort() }),
      ...(source.importsOnly === undefined ? {} : { importsOnly: source.importsOnly }),
      ...(source.fromTimestampMs === undefined ? {} : { fromTimestampMs: source.fromTimestampMs }),
      ...(source.throughTimestampMs === undefined ? {} : { throughTimestampMs: source.throughTimestampMs }),
    });
  }
  return { sources, ...(raw.registryTopic === undefined ? {} : { registryTopic: raw.registryTopic }) };
}

/**
 * A target permission never grants an author a role. The separate authorize/reducer gates still
 * run. For a cherry-pick, the kernel supplies the verified original as tx.importedFrom and the
 * destination operation's author remains tx.author.
 */
export function authorizeLogTarget(state, tx, ctx) {
  const denied = { ok: false, code: 'log_target_denied' };
  if (!tx || typeof tx.logId !== 'string' || !LOG_TARGET_HASH.test(tx.logId) ||
      typeof ctx.logId !== 'string' || !LOG_TARGET_HASH.test(ctx.logId)) return denied;
  const imported = tx.importedFrom !== undefined && tx.logId === ctx.logId;
  if (!imported && tx.logId === ctx.logId) return { ok: true };
  // A raw operation followed from another log is governed by its signed outer target, even if
  // that operation was itself a reviewed import there. Only a local import matches its origin.
  const source = imported ? tx.importedFrom : tx;
  if (!source || typeof source.logId !== 'string' || !LOG_TARGET_HASH.test(source.logId) ||
      typeof source.opId !== 'string' || !LOG_TARGET_HASH.test(source.opId) ||
      !Number.isSafeInteger(source.authorTimestampMs) || source.authorTimestampMs < 0 ||
      !Array.isArray(source.updates) ||
      (source.updates.length === 0 && source.historyInclusion === undefined)) return denied;
  const raw = state && typeof state === 'object' && state.logTargets !== undefined
    ? state.logTargets : { sources: [] };
  const policy = normalizeLogTargets(raw);
  if (policy === null) return { ok: false, code: 'invalid_log_targets' };
  for (const rule of policy.sources) {
    if (rule.logId !== source.logId) continue;
    if (rule.importsOnly === true && !imported) continue;
    if (rule.opIds !== undefined && !rule.opIds.includes(source.opId)) continue;
    if (rule.fromTimestampMs !== undefined && source.authorTimestampMs < rule.fromTimestampMs) continue;
    if (rule.throughTimestampMs !== undefined && source.authorTimestampMs > rule.throughTimestampMs) continue;
    if (rule.topics !== undefined && !source.updates.every(u => u && rule.topics.includes(u.topic))) continue;
    // An unrestricted source means application data. Sharing control changes requires an exact,
    // explicit topic list (or a custom target hook), never an accidental whole-branch include.
    if (rule.topics === undefined && source.updates.some(u => !u || typeof u.topic !== 'string' || u.topic.startsWith('$'))) continue;
    return { ok: true };
  }
  if (policy.registryTopic !== undefined) {
    if (source.updates.some(u => !u || typeof u.topic !== 'string' || u.topic.startsWith('$'))) return denied;
    const registry = ctx.topic(policy.registryTopic);
    const branches = registry && typeof registry === 'object' && registry.branches;
    const branch = branches && typeof branches === 'object' &&
      Object.prototype.hasOwnProperty.call(branches, source.logId) ? branches[source.logId] : null;
    if (branch && branch.logId === source.logId && branch.parentLogId === ctx.logId && branch.status !== 'closed') {
      if (branch.status === 'included') return { ok: true };
      if (branch.status === 'registered' && Array.isArray(branch.selectedOpIds) && branch.selectedOpIds.includes(source.opId)) {
        return { ok: true };
      }
    }
  }
  return denied;
}
`.trimStart()
