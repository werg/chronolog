// The packages import each other's sources as `.js`; Node reads the `.ts` beside it.
import { registerHooks } from 'node:module'

registerHooks({
  resolve(name, context, next) {
    try {
      return next(name, context)
    } catch (e) {
      if (name.startsWith('.') && name.endsWith('.js')) return next(name.slice(0, -3) + '.ts', context)
      throw e
    }
  },
})
