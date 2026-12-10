import { derive } from 'chronolog:derive'

export default {
  reduce(state, tx, ctx) {
    if (state !== null) return { ok: false, code: 'already_advanced' }
    const inputs = ctx.config.seedRequest
    if (inputs.predecessor !== ctx.config.seedRef) return { ok: false, code: 'seed_not_authorized' }
    try {
      return { ok: true, state: derive({ fn: ctx.config.fn, inputs, context: null }) }
    } catch (error) {
      return { ok: true, state: { refused: String(error) } }
    }
  },
  query(state) { return state },
}
