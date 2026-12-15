// A mailbox only. Consumers authenticate the enclosed proofs against their local authority cut.
export default {
  reduce(state, tx) {
    const { id, sealed } = tx.payload || {}
    if (typeof id !== 'string' || typeof sealed !== 'string') return { ok: false, code: 'track:invalid' }
    return { ok: true, state: { ...state, ['track/' + id]: sealed } }
  },
  query(state, input) {
    return state?.['track/' + input.id] ?? null
  },
}
