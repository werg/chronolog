/**
 * Extended audited standard library modules seeded into CAS as `chronolog/*`:
 * - `chronolog/guards`: composable pre/post condition helpers + OCC/causal-chain guards
 * - `chronolog/quotas`: deterministic per-author rate limits and quotas driven by tx.authorTimestampMs
 * - `chronolog/queue`: deterministic job queue with time-based leases and dead-letter handling
 * - `chronolog/votes`: weighted voting, quorum polls, ranked/approval tallies, timelocked close
 * - `chronolog/schema`: deterministic JSON schema validator and versioned state migrations
 * - `chronolog/audit`: hash-chained tamper-evident audit trail reducer
 */
/**
 * Composable pre/post conditions over explicit state. Receipt and revision helpers read the
 * invocation's committed execution-state roots; they never inspect an operation-history stream.
 */

export function requireAuthorChain(ctx, tx, expectedLastOpId) {
  const actual = ctx.authorLastOpId(tx.author);
  if (actual !== expectedLastOpId) {
    return {
      ok: false,
      code: 'guard:author_history_mismatch',
      detail: 'Author ' + tx.author + ' expected last op ' + String(expectedLastOpId) + ', got ' + String(actual),
    };
  }
  return { ok: true };
}

export function requireOpsAccepted(ctx, opIds) {
  if (!Array.isArray(opIds)) return { ok: true };
  for (const id of opIds) {
    const st = ctx.opOutcome(id);
    if (st === null) return { ok: false, code: 'guard:missing_op', detail: 'Required op ' + id + ' not present' };
    if (st !== 'accepted') return { ok: false, code: 'guard:op_rejected', detail: 'Required op ' + id + ' was rejected' };
  }
  return { ok: true };
}

export function requireTopicVersion(ctx, topic, expectedLastOpId) {
  const actual = ctx.topicLastOpId(topic);
  if (actual !== expectedLastOpId) {
    return {
      ok: false,
      code: 'guard:topic_modified',
      detail: 'Topic ' + topic + ' expected last op ' + String(expectedLastOpId) + ', got ' + String(actual),
    };
  }
  return { ok: true };
}

export function checkPostInvariant(predicate, nextState, tx, ctx, code = 'guard:postcondition_failed', detail = 'Postcondition failed') {
  const res = predicate(nextState, tx, ctx);
  if (res === true) return { ok: true };
  if (res && typeof res === 'object' && res.ok === true) return { ok: true };
  if (res && typeof res === 'object' && res.ok === false) {
    return { ok: false, code: res.code || code, detail: res.detail || detail };
  }
  return { ok: false, code, detail };
}

/**
 * Higher-order reducer wrapper enforcing declarative pre/post conditions around any reducer.
 */
export function guardReducer(reducer, options = {}) {
  const preList = Array.isArray(options.pre) ? options.pre : (options.pre ? [options.pre] : []);
  const postList = Array.isArray(options.post) ? options.post : (options.post ? [options.post] : []);
  return {
    ...reducer,
    reduce(state, tx, ctx) {
      for (const check of preList) {
        const res = check(state, tx, ctx);
        if (res && res.ok === false) return res;
        if (res === false) return { ok: false, code: 'guard:precondition_failed' };
      }
      const out = reducer.reduce(state, tx, ctx);
      if (!out || out.ok !== true) return out;
      for (const check of postList) {
        const res = check(out.state, tx, ctx, state);
        if (res && res.ok === false) return res;
        if (res === false) return { ok: false, code: 'guard:postcondition_failed' };
      }
      return out;
    },
  };
}

/** SQL precondition/postcondition builders compatible with chronolog/sql. */
export function sqlBasedOnRow(table, where, lastOpId, code) {
  return { kind: 'based_on_row', table, where, lastOpId, ...(code ? { code } : {}) };
}

export function sqlRowMatches(table, where, expect, code) {
  return { kind: 'row_matches', table, where, expect, ...(code ? { code } : {}) };
}

export function sqlRequireAuthorLastOp(expectedLastOpId, author, code = 'sql:author_history_mismatch') {
  if (expectedLastOpId === null) {
    return {
      sql: author ? 'SELECT chronolog_author_last_op(?) IS NULL' : 'SELECT chronolog_author_last_op() IS NULL',
      params: author ? [author] : [],
      expect: { firstValue: 1 },
      code,
    };
  }
  return {
    sql: author ? 'SELECT chronolog_author_last_op(?)' : 'SELECT chronolog_author_last_op()',
    params: author ? [author] : [],
    expect: { firstValue: expectedLastOpId },
    code,
  };
}

export function sqlPostInvariant(sql, params = [], expect = { firstValue: 1 }, code = 'sql:postcondition_failed') {
  return { sql, params, expect, code };
}

export default {
  requireAuthorChain,
  requireOpsAccepted,
  requireTopicVersion,
  checkPostInvariant,
  guardReducer,
  sqlBasedOnRow,
  sqlRowMatches,
  sqlRequireAuthorLastOp,
  sqlPostInvariant,
};
