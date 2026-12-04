import { canonicalJson, normalizeAuthorityQuery, normalizeJsonValue, type JsonValue, type AuthorityQuery } from '@chronolog/protocol'
import type { SequenceProgram } from './sequence-proof.js'

/** Bounded public program schema, matching the pinned guest's expression grammar. */
export function normalizeSequenceProgram(raw: unknown): SequenceProgram {
  const invalid = (): never => { throw new Error('SEQUENCE_PROGRAM_INVALID') }
  const obj = (value: unknown): Record<string, unknown> => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return invalid()
    return value as Record<string, unknown>
  }
  const keys = (value: Record<string, unknown>, names: readonly string[]) => {
    if (Object.keys(value).length !== names.length || names.some(name => !Object.hasOwn(value, name))) invalid()
  }
  const scalar = (v: unknown) => v === null || typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isSafeInteger(v))
  const p = obj(normalizeJsonValue(raw))
  if (new TextEncoder().encode(canonicalJson(p as JsonValue)).length > 16384) invalid()
  keys(p, ['profile', 'filter', 'output', ...(Object.hasOwn(p, 'result') ? ['result'] : [])])
  const profile = obj(p.profile)
  if (profile.kind === 'authority') {keys(profile,['kind','query']);normalizeAuthorityQuery(profile.query)}
  else {
    keys(profile,['kind'])
    if(profile.kind!=='records' && profile.kind!=='signed-updates')invalid()
  }
  let budget = 128
  const expr = (raw: unknown, depth = 0): void => {
    if (depth > 16 || --budget < 0) invalid()
    const e = obj(raw)
    if (e.op === 'literal') { keys(e, ['op', 'value']); if (!scalar(e.value)) invalid() }
    else if (e.op === 'field' || e.op === 'exists') {
      keys(e, ['op', 'path'])
      if (!Array.isArray(e.path) || e.path.length > 16 || e.path.some(x => typeof x !== 'string' || new TextEncoder().encode(x).length > 256)) invalid()
    } else if (e.op === 'and' || e.op === 'or') {
      keys(e, ['op', 'args'])
      if (!Array.isArray(e.args) || e.args.length > 32) invalid()
      for (const arg of e.args as unknown[]) expr(arg, depth + 1)
    } else if (e.op === 'not') { keys(e, ['op', 'arg']); expr(e.arg, depth + 1) }
    else if (e.op === 'contains') { keys(e, ['op', 'text', 'part']); expr(e.text, depth + 1); expr(e.part, depth + 1) }
    else if (['eq', 'lt', 'le', 'add', 'sub', 'mul'].includes(e.op as string)) {
      keys(e, ['op', 'left', 'right']); expr(e.left, depth + 1); expr(e.right, depth + 1)
    } else invalid()
  }
  expr(p.filter)
  const output = obj(p.output)
  if (['count', 'any', 'all', 'snapshot'].includes(output.kind as string)) keys(output, ['kind'])
  else if (['sum', 'min', 'max', 'last'].includes(output.kind as string)) { keys(output, ['kind', 'value']); expr(output.value) }
  else invalid()
  if (p.result !== undefined) expr(p.result)
  return p as unknown as SequenceProgram
}

/** Exact program for standalone historical authority receipt checks.
 * Current authority observations use native replay until matching proofs qualify. */
export function authorityQueryProgram(query: AuthorityQuery): SequenceProgram {
  return normalizeSequenceProgram({profile:{kind:'authority',query:normalizeAuthorityQuery(query)},filter:{op:'literal',value:true},output:{kind:'last',value:{op:'field',path:['value']}}})
}
