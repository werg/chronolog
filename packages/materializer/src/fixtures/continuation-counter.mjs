// Test descriptor using the real QuickJS/CAS/derivation path. All state is explicit.
import { get, put } from 'chronolog:cas';
function read(ref) {
  const { bytesHex } = JSON.parse(get(ref));
  let text = '';
  for (let i = 0; i < bytesHex.length; i += 2) text += String.fromCharCode(parseInt(bytesHex.slice(i, i + 2), 16));
  return JSON.parse(text);
}
export default {
  derive({ inputs }) {
    const state = read(inputs.stateRef);
    if (state.failAt === inputs.sequence) throw new Error('ordinary fixture failure');
    const delta = inputs.inputs.reduce((sum, item) => sum + read(item.ref), 1);
    const next = { ...state, count: state.count + delta, time: inputs.logicalTimeNanoseconds };
    const status = next.count >= state.stopAt ? state.finish : 'runnable';
    const stateRef = 'cas:sha256-' + put(JSON.stringify(next), []);
    return { output: { format: 'chronolog-continuation-output/v1', definition: inputs.definition,
      predecessor: inputs.predecessor, sequence: inputs.sequence, stateRef, status, intentionsRef: null },
      reads: { context: null } };
  },
  query(context, query) { return query.query === 'valid' && context === null && query.reads.context === null; },
};
