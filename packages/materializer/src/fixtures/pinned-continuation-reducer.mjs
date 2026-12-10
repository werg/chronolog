import { derive } from 'chronolog:derive'

export default {
  reduce(state, tx, ctx) {
    const inputs = state === null ? ctx.config.seedRequest : tx.payload?.inputs
    if (state === null) {
      if (inputs.predecessor !== ctx.config.seedRef) return { ok: false, code: 'seed_not_authorized' }
    } else if (state.status !== 'runnable' || inputs?.sequence !== state.sequence + 1 ||
        inputs.definition !== state.definition || inputs.stateRef !== state.stateRef ||
        inputs.predecessor === ctx.config.seedRef) {
      return { ok: false, code: 'stale_predecessor' }
    }
    try {
      return { ok: true, state: derive({ fn: ctx.config.fn, inputs, context: null }) }
    } catch (error) {
      return { ok: true, state: { refused: String(error) } }
    }
  },
  query(state) { return state },
}
