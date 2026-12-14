export default {
  reduce(state, tx) { return { ok: true, state: [...state, tx.payload] } },
  query(state) { return state },
}
