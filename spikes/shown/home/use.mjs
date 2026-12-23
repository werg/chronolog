// The two hashes a checker makes itself (PROOFS_BY_DESIGN §3.2). Every field is always there, null where there is none, so nothing can be left out unnoticed.
import { digestOf } from './tree.mjs'
const FIELDS = ['asker', 'question', 'action', 'account', 'channel', 'until']
const exact = (given, fields) => {
  const names = Object.keys(given)
  if (names.length !== fields.length || fields.some((f) => given[f] === undefined)) throw new Error(`USE_FIELDS: exactly ${fields.join(', ')}`)
}
/** Same for everybody and every time: who asks whom what. The mark comes from it, so two marks of one person agree only within one question. */
export function scopeOf(scope) {
  exact(scope, ['log', 'asker', 'question'])
  return digestOf({ v: 'chronolog/scope/v1', ...scope })
}
/** What this one proof is for. */
export function useOf(use) {
  exact(use, FIELDS)
  return digestOf({ v: 'chronolog/use/v1', ...use })
}
