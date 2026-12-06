import { deriveAuthorityContext, AUTHORITY_CONTEXT } from '../../../../protocol/src/authority-model.ts';
const compare = (a, b) => {
  const at = BigInt(a.authorTimestampMs), bt = BigInt(b.authorTimestampMs);
  return at < bt ? -1 : at > bt ? 1 : a.author < b.author ? -1 : a.author > b.author ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
};
export const chronological = {
  orderKey(fact) {
    return [fact.author, fact.id];
  },
  derive(input) {
    return { commands: input.facts.slice().sort(compare).map(fact => fact.id), context: input.views };
  },
};
export const settlementOrder = {
  orderBatch(facts) {
    return facts.slice().sort(compare).map(fact => fact.id);
  },
  derive(input) {
    return { commands: input.facts.slice().sort(compare).map(fact => fact.id), context: input.views };
  },
};
export const authorityChronological = {
  derive(input, ctx) {
    const result = chronological.derive(input);
    const authority = deriveAuthorityContext({
      source: ctx.logId, policy: ctx.config && ctx.config.authority,
      facts: input.facts, commands: result.commands,
      knowledge: input.observations && input.observations.knowledge && input.observations.knowledge.authority || [],
    });
    const held = new Set(authority.view.coverage);
    const requirements = [...new Set(input.observations && input.observations.knowledge && input.observations.knowledge.authority || [])]
      .filter(id => !held.has(id)).sort();
    return { commands: result.commands, context: { ...result.context, [AUTHORITY_CONTEXT]: authority },
      ...(requirements.length ? { requirements } : {}) };
  },
};
export const proposalOrder = {
  derive(input, ctx) {
    const commands = input.proposalContext && input.proposalContext.commands;
    if (!Array.isArray(commands)) ctx.reject('interpretation:proposal_sequence_required');
    const available = new Set(input.facts.map(fact => fact.id));
    const seen = new Set();
    for (const id of commands) {
      if (!available.has(id) || seen.has(id)) ctx.reject('interpretation:invalid_proposal_sequence');
      seen.add(id);
    }
    return { commands, context: input.views };
  },
};
export default chronological;
