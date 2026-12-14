/**
 * An independent evaluation of a page-sequence statement (docs/VERIFIABLE_SHARING.md): what the
 * page core (`proofs/sequence/page/core`, the guests and `page-replay.wasm`) states for a program
 * over signed page facts, written again from the rules in TypeScript, sharing no code with the core.
 * Signatures are checked by the kernel's ML-DSA-65 (noble), fact ids by its codec. The differential
 * (`page-sequence-differential.test.ts`) runs both over generated facts.
 *
 * The rules:
 * - every fact targets this log (`log`) or the family it is the root of (`family`), carries the
 *   domain's label, is signed by its author and appears once; else the run is refused;
 * - facts fold in authored order `(authorTime, factId)`; facts by authors outside `authors` stay in
 *   coverage and make no rows;
 * - `signed-updates` makes one row per command part; `records` folds one topic's `put {key, value}`
 *   and `remove {key}` (a retried `(author, commandId)` applies once, invalid commands do nothing)
 *   and makes one row per record, in key order;
 * - `filter`, `distinct` (the last row per key), the output and `result` follow the expression rules.
 */
import { sha256Sync, utf8 } from '@chronolog/canonical'
import { computeFactId, verifySignedFact, type SignedFact } from '@chronolog/kernel'

const MAX_SAFE = Number.MAX_SAFE_INTEGER

export type RefValue = null | boolean | number | string | RefValue[] | { [k: string]: RefValue }
export type RefExpr =
  | { op: 'literal'; value: RefValue }
  | { op: 'field' | 'exists'; path: string[] }
  | { op: 'eq' | 'lt' | 'le' | 'add' | 'sub' | 'mul'; left: RefExpr; right: RefExpr }
  | { op: 'and' | 'or'; args: RefExpr[] }
  | { op: 'not'; arg: RefExpr }
  | { op: 'contains'; text: RefExpr; part: RefExpr }
export interface RefProgram {
  profile: { kind: 'signed-updates' } | { kind: 'records'; topic: string }
  authors?: string[]
  filter: RefExpr
  distinct?: RefExpr
  output:
    | { kind: 'count' | 'any' | 'all' | 'snapshot' }
    | { kind: 'sum' | 'min' | 'max' | 'last'; value: RefExpr }
    | { kind: 'tally'; key: RefExpr }
  result?: RefExpr
}

/** A refusal, with the core's code. */
export class RefRefusal extends Error {
  constructor(readonly code: string) { super(code) }
}
const need = (ok: boolean, code: string): void => { if (!ok) throw new RefRefusal(code) }

const hex = (b: Uint8Array): string => [...b].map(x => x.toString(16).padStart(2, '0')).join('')
const isInt = (v: RefValue): v is number => typeof v === 'number' && Number.isSafeInteger(v)
const scalar = (v: RefValue): boolean => v === null || typeof v === 'boolean' || isInt(v) ||
  (typeof v === 'string' && v.length <= 8192 && /^[\x20-\x7e]*$/u.test(v))
const name = (s: unknown): s is string => typeof s === 'string' && /^[A-Za-z0-9_-]{1,64}$/u.test(s)
const isObject = (v: unknown): v is Record<string, RefValue> => v !== null && typeof v === 'object' && !Array.isArray(v)

function lookup(row: RefValue, path: readonly string[]): RefValue | undefined {
  let r: RefValue | undefined = row
  for (const k of path) {
    if (!isObject(r) || !Object.hasOwn(r, k)) return undefined
    r = r[k]
  }
  return r
}
const integer = (v: RefValue): number => { need(isInt(v), 'integer_required'); return v as number }
const boolean = (v: RefValue): boolean => { need(typeof v === 'boolean', 'boolean_required'); return v as boolean }
const safe = (n: number): number => { need(Number.isSafeInteger(n) && Math.abs(n) <= MAX_SAFE, 'integer_overflow'); return n }

export function evaluate(e: RefExpr, row: RefValue): RefValue {
  switch (e.op) {
    case 'literal': return e.value
    case 'field': { const v = lookup(row, e.path); need(v !== undefined, 'field_missing'); return v! }
    case 'exists': return lookup(row, e.path) !== undefined
    case 'eq': {
      const a = evaluate(e.left, row), b = evaluate(e.right, row)
      need(scalar(a) && scalar(b), 'scalar_required')
      return a === b
    }
    case 'lt': return integer(evaluate(e.left, row)) < integer(evaluate(e.right, row))
    case 'le': return integer(evaluate(e.left, row)) <= integer(evaluate(e.right, row))
    // Exact on safe integers: a result past 2^53 is an overflow, as the core's checked i64 refuses
    case 'add': return safe(integer(evaluate(e.left, row)) + integer(evaluate(e.right, row)))
    case 'sub': return safe(integer(evaluate(e.left, row)) - integer(evaluate(e.right, row)))
    case 'mul': return safe(integer(evaluate(e.left, row)) * integer(evaluate(e.right, row)))
    case 'and': { for (const a of e.args) if (!boolean(evaluate(a, row))) return false; return true }
    case 'or': { for (const a of e.args) if (boolean(evaluate(a, row))) return true; return false }
    case 'not': return !boolean(evaluate(e.arg, row))
    case 'contains': {
      const a = evaluate(e.text, row), b = evaluate(e.part, row)
      need(typeof a === 'string' && typeof b === 'string', 'text_required')
      return (a as string).includes(b as string)
    }
  }
}

/** JSON with object keys sorted at every level and no spaces (the commitment's encoding). */
function sortedJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(sortedJson).join(',')}]`
  if (isObject(v)) return `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${sortedJson(v[k])}`).join(',')}}`
  return JSON.stringify(v)
}
/** `H(domain, bytes)`: SHA-256 of u32be(|domain|) ‖ domain ‖ 0 ‖ bytes. */
function domainHash(domain: string, bytes: Uint8Array): string {
  const d = utf8(domain)
  const out = new Uint8Array(4 + d.length + 1 + bytes.length)
  new DataView(out.buffer).setUint32(0, d.length)
  out.set(d, 4)
  out.set(bytes, 4 + d.length + 1)
  return hex(sha256Sync(out))
}
export function referenceSnapshotCommitment(source: string, coverage: readonly string[], state: RefValue, salt: Uint8Array): string {
  need(salt.length === 32, 'snapshot_salt_length')
  return domainHash('chronolog/sequence-snapshot/v1', utf8(sortedJson([source, coverage, [...salt], state])))
}

interface Fact { id: string; author: string; time: number; commandId: string | null; commands: [string, string, RefValue][] }

function records(facts: readonly Fact[], topic: string): Record<string, RefValue> {
  const state = new Map<string, Record<string, RefValue>>()
  const requests = new Set<string>()
  for (const f of facts) {
    if (f.commandId !== null) {
      const handle = `${f.author}\0${f.commandId}`
      if (requests.has(handle)) continue
      requests.add(handle)
    }
    for (const [t, command, input] of f.commands) {
      if (t !== topic || !isObject(input) || !name(input.key)) continue
      const keys = Object.keys(input)
      if (command === 'remove' && keys.length === 1) state.delete(input.key)
      else if (command === 'put' && keys.length === 2 && isObject(input.value)) {
        const value = input.value
        const entries = Object.entries(value)
        if (entries.length > 16 || entries.some(([k, v]) => !name(k) || !scalar(v) || (typeof v === 'string' && v.length > 128))) continue
        if (!state.has(input.key) && state.size >= 256) continue
        state.set(input.key, value)
      }
    }
  }
  return Object.fromEntries([...state].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
}

export interface ReferenceStatement { readonly coverage: string[]; readonly output: RefValue }

/** The statement for `program` over `facts` of `source` under `label`, or a `RefRefusal`. */
export function referencePageSequence(input: {
  readonly source: string
  readonly label: string
  readonly program: RefProgram
  readonly facts: readonly SignedFact[]
  readonly snapshotSalt?: Uint8Array
}): ReferenceStatement {
  const { source, label, program } = input
  const facts: Fact[] = []
  for (const f of input.facts) {
    const t = f.target as { kind: string; logId?: string; rootLogId?: string }
    need(t.kind === 'log' || t.kind === 'family', 'unsupported_target')
    need((t.kind === 'log' ? t.logId : t.rootLogId) === source, 'source_mismatch')
    need(f.label === label, 'label_mismatch')
  }
  for (const f of input.facts) need(verifySignedFact(f), 'invalid_signature')
  const seen = new Set<string>()
  for (const f of input.facts) {
    const id = computeFactId(f)
    need(!seen.has(id), 'duplicate_fact')
    seen.add(id)
    const commands: [string, string, RefValue][] = []
    for (const p of f.parts) if (p.kind === 'command') commands.push([p.topic, p.command, p.input as RefValue])
    facts.push({ id, author: hex(sha256Sync(f.author)), time: f.authorTime ?? 0, commandId: f.commandId ?? null, commands })
  }
  facts.sort((a, b) => a.time - b.time || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  const coverage = [...seen].sort()
  const eligible = facts.filter(f => program.authors === undefined || program.authors.includes(f.author))
  let state: Record<string, RefValue> | null = null
  const rows: RefValue[] = program.profile.kind === 'signed-updates'
    ? eligible.flatMap(f => f.commands.map(([topic, command, inp], part) =>
      ({ id: f.id, author: f.author, time: f.time, commandId: f.commandId, part, topic, command, input: inp })))
    : Object.entries(state = records(eligible, program.profile.topic)).map(([key, value]) => ({ key, value }))
  const matched = rows.filter(r => boolean(evaluate(program.filter, r)))
  let selected = matched
  if (program.distinct !== undefined) {
    const keys = matched.map(r => { const k = evaluate(program.distinct!, r); need(scalar(k), 'scalar_required'); return JSON.stringify(k) })
    const last = new Map(keys.map((k, i) => [k, i]))
    selected = matched.filter((_, i) => last.get(keys[i]!) === i)
  }
  const o = program.output
  let output: RefValue
  if (o.kind === 'snapshot') {
    need(program.result === undefined && program.distinct === undefined && state !== null &&
      JSON.stringify(program.filter) === JSON.stringify({ op: 'literal', value: true }), 'snapshot_requires_complete_state')
    output = { commitment: referenceSnapshotCommitment(source, coverage, state, input.snapshotSalt ?? new Uint8Array(0)) }
  } else {
    need((input.snapshotSalt?.length ?? 0) === 0, 'unused_snapshot_salt')
    let result: RefValue = null
    const tally = new Map<string, number>()
    for (const row of selected) {
      if (o.kind === 'sum') result = safe(((result as number | null) ?? 0) + integer(evaluate(o.value, row)))
      else if (o.kind === 'min' || o.kind === 'max') {
        const n = integer(evaluate(o.value, row))
        result = result === null ? n : o.kind === 'min' ? Math.min(result as number, n) : Math.max(result as number, n)
      } else if (o.kind === 'last') { result = evaluate(o.value, row); need(scalar(result), 'scalar_output_required') }
      else if (o.kind === 'tally') {
        const k = evaluate(o.key, row)
        need(typeof k === 'string' && k.length <= 128, 'tally_key_invalid')
        tally.set(k as string, (tally.get(k as string) ?? 0) + 1)
      }
    }
    output = o.kind === 'count' ? selected.length : o.kind === 'any' ? selected.length > 0 : o.kind === 'all' ? matched.length === rows.length
      : o.kind === 'sum' && selected.length === 0 ? 0 : o.kind === 'tally' ? Object.fromEntries(tally) : result
  }
  if (program.result !== undefined) {
    output = evaluate(program.result, { value: output, count: selected.length, total: rows.length })
    need(scalar(output), 'scalar_output_required')
  }
  return { coverage, output }
}
