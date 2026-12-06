/**
 * Deterministic weighted voting, quorum polls, and timelocked decision reducer.
 */

export const weightedVotes = {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' ? state : { polls: {} };
    const polls = { ...(cur.polls || {}) };
    const input = tx.payload || {};
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = input.action;

    if (action === 'create') {
      const id = String(input.id || tx.operationId || tx.opId);
      if (polls[id]) return { ok: false, code: 'votes:poll_exists' };
      const options = Array.isArray(input.options) ? input.options.map(String) : [];
      if (options.length < 2) return { ok: false, code: 'votes:options_required' };
      polls[id] = {
        id,
        title: String(input.title || id),
        options,
        quorum: Number(input.quorum || 1),
        weights: input.weights && typeof input.weights === 'object' ? input.weights : null,
        closesAtMs: typeof input.closesAtMs === 'number' ? input.closesAtMs : null,
        status: 'open',
        createdBy: tx.author,
        createdAtMs: nowMs,
        ballots: {},
      };
      return { ok: true, state: { polls }, events: [{ topic: 'votes.created', payload: { id } }] };
    }

    if (action === 'cast') {
      const id = String(input.id || '');
      const poll = polls[id];
      if (!poll) return { ok: false, code: 'votes:not_found' };
      if (poll.status !== 'open') return { ok: false, code: 'votes:closed' };
      if (poll.closesAtMs !== null && nowMs > poll.closesAtMs) return { ok: false, code: 'votes:deadline_passed' };
      const choice = String(input.choice || '');
      if (!poll.options.includes(choice)) return { ok: false, code: 'votes:invalid_option' };
      const weight = poll.weights ? Number(poll.weights[tx.author] || 0) : 1;
      if (weight <= 0) return { ok: false, code: 'votes:not_eligible' };
      polls[id] = { ...poll, ballots: { ...poll.ballots, [tx.author]: { choice, weight, atMs: nowMs } } };
      return { ok: true, state: { polls }, events: [{ topic: 'votes.cast', payload: { id, voter: tx.author, choice, weight } }] };
    }

    if (action === 'close') {
      const id = String(input.id || '');
      const poll = polls[id];
      if (!poll) return { ok: false, code: 'votes:not_found' };
      if (poll.status !== 'open') return { ok: false, code: 'votes:already_closed' };
      if (poll.createdBy !== tx.author && (poll.closesAtMs === null || nowMs < poll.closesAtMs)) {
        return { ok: false, code: 'votes:cannot_close_yet' };
      }
      polls[id] = { ...poll, status: 'closed', closedAtMs: nowMs };
      return { ok: true, state: { polls }, events: [{ topic: 'votes.closed', payload: { id } }] };
    }

    return { ok: false, code: 'votes:unknown_action' };
  },
  query(state, input) {
    const polls = (state && state.polls) || {};
    const tally = poll => {
      const counts = Object.fromEntries(poll.options.map(o => [o, 0]));
      let totalWeight = 0;
      for (const b of Object.values(poll.ballots || {})) {
        counts[b.choice] = (counts[b.choice] || 0) + b.weight;
        totalWeight += b.weight;
      }
      let winner = null;
      let best = -1;
      let tied = false;
      for (const [opt, score] of Object.entries(counts)) {
        if (score > best) { best = score; winner = opt; tied = false; }
        else if (score === best) { tied = true; }
      }
      return { ...poll, counts, totalWeight, quorumMet: totalWeight >= poll.quorum, winner: totalWeight >= poll.quorum && !tied ? winner : null };
    };
    if (input && typeof input.id === 'string') {
      const poll = polls[input.id];
      return poll ? tally(poll) : null;
    }
    return Object.values(polls).map(tally);
  },
};

export default weightedVotes;
