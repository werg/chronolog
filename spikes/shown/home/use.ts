// The two hashes a checker makes itself (PROOFS_BY_DESIGN §3.2). Every field is always there, null where there is none, so nothing can be left out unnoticed.
import { digestOf } from './tree.ts'

export interface ScopeFields {
  readonly log: string
  readonly asker: string
  readonly question: string
}

export interface UseFields {
  readonly asker: string
  readonly question: string
  readonly action: string | null
  readonly account: string | null
  readonly channel: string | null
  readonly until: number | null
}

const FIELDS = ['asker', 'question', 'action', 'account', 'channel', 'until'] as const
const exact = (given: object, fields: readonly string[]): void => {
  const record = given as Record<string, unknown>
  const names = Object.keys(record)
  if (names.length !== fields.length || fields.some(f => record[f] === undefined)) {
    throw new Error(`USE_FIELDS: exactly ${fields.join(', ')}`)
  }
}

/** Same for everybody and every time: who asks whom what. The mark comes from it, so two marks of one person agree only within one question. */
export function scopeOf(scope: ScopeFields): Uint8Array {
  exact(scope, ['log', 'asker', 'question'])
  return digestOf({ v: 'chronolog/scope/v1', ...scope })
}

/** What this one proof is for. */
export function useOf(use: UseFields): Uint8Array {
  exact(use, FIELDS)
  return digestOf({ v: 'chronolog/use/v1', ...use })
}
