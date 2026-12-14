export default {
  reduce(state, tx) {
    return { ok: true, state: { ...state, [tx.payload.k]: tx.payload.v } }
  },
}
