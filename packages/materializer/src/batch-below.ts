/**
 * What the runner knows of topics with programs of their own below a program ("Programs below a program" in docs/BATCH_PROGRAMS.md): whose a topic is by its name,
 * what a fact may touch altogether, and the row by which each such topic is held.
 */
import { bytesToHex, compareBytes, decodeCanonicalCbor, encodeCanonicalCbor, equalBytes, hexToBytes, utf8, type CborMapKey, type CborValue } from '@chronolog/canonical'
import { MESSAGE_LIMITS } from './batch-messages.js'
import type { TopicNow } from './batch-state.js'
import { Stopped } from './batch-stopped.js'
import { MAX_BATCH_NAME_BYTES, MAX_BATCH_SIGNERS, MAX_BATCH_USES, type BatchAsk, type BatchBegins, type BatchBound, type BatchHeld, type BatchNext, type BatchTestedLaw, type BatchUse } from './batch-types.js'

const wrong = (what: string): Stopped => new Stopped('message', what)

// ---- names ----

/** The whole name of what a program at `at` calls `name`. */
export const nameAt = (at: string | undefined, name: string): string => at === undefined ? name : name === '' ? at : `${at}/${name}`

/** Whether `name` is a place where programs are kept (`is`), or lies inside one. */
export function placeIn(below: readonly string[], name: string): 'is' | 'inside' | null {
  const steps = name.split('/')
  for (const place of below) {
    const want = place.split('/')
    if (want.length > steps.length || !want.every((w, i) => w === '*' && i === want.length - 1 ? steps[i] !== '' : w === steps[i])) continue
    return want.length === steps.length ? 'is' : 'inside'
  }
  return null
}
/** Whether no name could lie in two of these places. */
export function apart(below: readonly string[]): boolean {
  return below.every((a, i) => a.split('/').every((step, n, all) => step !== '' && (!step.includes('*') || step === '*' && n === all.length - 1)) && below.every((b, j) => {
    if (i === j) return true
    const [x, y] = [a.split('/'), b.split('/')]
    return !x.every((step, n) => n < y.length && (step === y[n] || step === '*' || y[n] === '*'))
  }))
}

// ---- what a fact may touch ----

/** Both at once. Nothing is `spends`, `fixed` or `row` that isn't so for both, and it comes as late as the later of them. */
function both(a: BatchUse, b: BatchUse): BatchUse {
  const how = a.how === b.how ? a.how : 'write', turn = Math.max(a.turn ?? 0, b.turn ?? 0)
  return {
    name: a.name, how, ...(how === 'read' && a.fixed === true && b.fixed === true ? { fixed: true } : {}), ...(how === 'read' && a.row === true && b.row === true ? { row: true } : {}), ...(how === 'write' && a.spends === true && b.spends === true ? { spends: true } : {}),
    ...(turn > 0 ? { turn } : {}),
  }
}
/**
 * The bound of a fact with all that it asks below, or `Stopped` where the program at `at` said something that it may not. What is asked comes after all that the program uses itself:
 * others use those topics too.
 */
export function withAsks(own: BatchBound, below: readonly string[], at: string | undefined): BatchBound {
  const { asks = [] } = own, uses = new Map<string, BatchUse>()
  const add = (use: BatchUse): void => {
    if (use.name === '' && at === undefined || utf8(nameAt(at, use.name)).length > MAX_BATCH_NAME_BYTES) throw wrong('a name of a topic that is none')
    const known = uses.get(use.name)
    uses.set(use.name, known === undefined ? use : both(known, use))
  }
  for (const use of own.uses) {
    const place = below.length === 0 ? null : placeIn(below, use.name)
    if (place !== null && use.how !== 'read' && !(place === 'is' && use.how === 'write')) throw wrong(`it writes in ${use.name}, which has a program of its own`)
    add(use)
  }
  if (asks.length === 0) return own
  const signers = new Map(own.signers.map(id => [bytesToHex(id), id])), after = 1 + Math.max(0, ...own.uses.map(u => u.turn ?? 0))
  let fuel = own.fuel
  for (const ask of asks) {
    if (placeIn(below, ask.topic) !== 'is') throw wrong(`it asks ${ask.topic}, where it does not say that it keeps programs`)
    for (const use of ask.uses) add({ ...use, name: nameAt(ask.topic, use.name), turn: after + (use.turn ?? 0) })
    // The runner looks at its row, or writes one. Nothing that is added there changes that
    if (ask.begins !== undefined || uses.get(ask.topic)?.how !== 'write') add({ name: ask.topic, ...(ask.begins === undefined ? { how: 'read', row: true } : { how: 'write', spends: true }), turn: after })
    for (const id of ask.signers) signers.set(bytesToHex(id), id)
    fuel += ask.fuel
  }
  const list = [...uses.values()].map(use => [utf8(use.name), use] as const).sort(([a], [b]) => compareBytes(a, b)).map(([, use]) => use)
  if (list.length > MAX_BATCH_USES || list.some(u => (u.turn ?? 0) > MAX_BATCH_USES) || signers.size > MAX_BATCH_SIGNERS || !Number.isSafeInteger(fuel)) throw wrong('too much for one fact')
  return {
    fuel, uses: list, signers: [...signers.values()].sort(compareBytes), ...(own.entry === undefined ? {} : { entry: own.entry }), asks, own: { fuel: own.fuel, uses: own.uses, signers: own.signers },
  }
}
/** Whether an ask allows all of what the program asked says of itself. */
export function allows(ask: BatchAsk, bound: BatchBound): boolean {
  const may = new Map(ask.uses.map(u => [u.name, u.how])), signers = new Set(ask.signers.map(bytesToHex))
  return bound.uses.every(({ name, how }) => may.get(name) === how || may.get(name) === 'write') && bound.signers.every(id => signers.has(bytesToHex(id)))
}

// ---- the row ----

const record = (fields: Readonly<Record<string, CborValue | undefined>>): CborValue => new Map<CborMapKey, CborValue>(Object.entries(fields).filter((f): f is [string, CborValue] => f[1] !== undefined))
const encodeLaws = (laws: readonly string[] | undefined): CborValue | undefined => laws === undefined || laws.length === 0 ? undefined : laws.map(hexToBytes)
const encodeTested = (tested: readonly BatchTestedLaw[] | undefined): CborValue | undefined => tested === undefined || tested.length === 0 ? undefined : tested.map(t => record({
  law: t.law === undefined ? undefined : hexToBytes(t.law), module: hexToBytes(t.module),
}))
/** `next` also if it holds by now: what a row says at a time follows from that time. */
interface Row { readonly program: string; readonly config: Uint8Array; readonly notice: number; readonly laws?: readonly string[]; readonly tested?: readonly BatchTestedLaw[]; readonly next?: BatchNext }
export const rowBytes = ({ program, config, notice, laws, tested, next }: Row): Uint8Array => encodeCanonicalCbor(record({
  program: hexToBytes(program), config, notice: BigInt(notice), laws: encodeLaws(laws), tested: encodeTested(tested), next: next && record({
    from: BigInt(next.fromMs), program: next.program === undefined ? undefined : hexToBytes(next.program), config: next.config, notice: next.notice === undefined ? undefined : BigInt(next.notice),
    laws: encodeLaws(next.laws), tested: encodeTested(next.tested), end: next.end,
  }),
}))
/** Only the runner writes there, so it has this form. In evidence that somebody else made it may have another one, and then the step is none. */
function readRow(bytes: Uint8Array): Row {
  const map = (value: CborValue | undefined): ReadonlyMap<CborMapKey, CborValue> => { if (!(value instanceof Map)) throw wrong('a row that is none'); return value as ReadonlyMap<CborMapKey, CborValue> }
  const row = map(decodeCanonicalCbor(bytes, MESSAGE_LIMITS)), next = row.get('next'), n = next === undefined ? undefined : map(next)
  const blob = (value: CborValue | undefined): Uint8Array => { if (!(value instanceof Uint8Array)) throw wrong('a row that is none'); return value }
  const whole = (value: CborValue | undefined): number => { if (typeof value !== 'bigint') throw wrong('a row that is none'); return Number(value) }
  const readLaws = (value: CborValue | undefined): readonly string[] | undefined => {
    if (value === undefined) return undefined
    if (!Array.isArray(value)) throw wrong('a row that is none')
    return (value as readonly CborValue[]).map(v => bytesToHex(blob(v)))
  }
  const readTested = (value: CborValue | undefined): readonly BatchTestedLaw[] | undefined => {
    if (value === undefined) return undefined
    if (!Array.isArray(value)) throw wrong('a row that is none')
    return (value as readonly CborValue[]).map(v => {
      const m = map(v)
      return { ...(m.has('law') ? { law: bytesToHex(blob(m.get('law'))) } : {}), module: bytesToHex(blob(m.get('module'))) }
    })
  }
  const some = <T>(name: string, read: (value: CborValue | undefined) => T): T | undefined => n?.has(name) === true ? read(n.get(name)) : undefined
  const [program, config, notice] = [some('program', blob), some('config', blob), some('notice', whole)]
  const laws = readLaws(row.get('laws')), tested = readTested(row.get('tested'))
  const nextLaws = some('laws', readLaws), nextTested = some('tested', readTested)
  return {
    program: bytesToHex(blob(row.get('program'))), config: blob(row.get('config')), notice: whole(row.get('notice')),
    ...(laws === undefined ? {} : { laws }), ...(tested === undefined ? {} : { tested }),
    ...(n === undefined ? {} : { next: {
      fromMs: whole(n.get('from')), ...(program === undefined ? {} : { program: bytesToHex(program) }), ...(config === undefined ? {} : { config }), ...(notice === undefined ? {} : { notice }),
      ...(nextLaws === undefined ? {} : { laws: nextLaws }), ...(nextTested === undefined ? {} : { tested: nextTested }),
      ...(n.get('end') === true ? { end: true as const } : {}),
    } }),
  }
}
/** Whether a topic stands as `begins` would have it: with this program and config, and with all that was promised of it or more. */
export function standsSo(held: BatchHeld, program: string, { config, notice, laws = [], tested = [] }: BatchBegins): boolean {
  return !held.ended && held.program === program && equalBytes(held.config, config) && held.notice >= notice && laws.every(law => held.laws?.includes(law) === true)
    && tested.every(t => held.tested?.some(has => has.module === t.module && has.law === t.law) === true)
}
/** What a topic is held by at a time, which is a fact's and never this device's. Null: nothing began there. */
export function heldAt(topic: TopicNow, atMs: number): BatchHeld | null {
  const bytes = topic.row()
  if (bytes === null) return null
  const { program, config, notice, laws, tested, next } = readRow(bytes)
  const base = { ...(laws === undefined ? {} : { laws }), ...(tested === undefined ? {} : { tested }) }
  if (next === undefined) return { program, config, notice, ...base, ended: false }
  if (next.fromMs > atMs) return { program, config, notice, ...base, ended: false, next }
  const mergedLaws = laws === undefined && next.laws === undefined ? undefined : [...new Set([...(laws ?? []), ...(next.laws ?? [])])].sort()
  const mergedTested = next.tested ?? tested
  return {
    program: next.program ?? program, config: next.config ?? config, notice: next.notice ?? notice,
    ...(mergedLaws === undefined ? {} : { laws: mergedLaws }), ...(mergedTested === undefined ? {} : { tested: mergedTested }),
    ended: next.end === true,
  }
}
