/**
 * What a log runs, shown to somebody outside of it (docs/SHOWN.md §8): which program is bound to a topic, by the signatures of the log's own signers, and since when
 * nobody changed it. The check needs the proof and the log's id. It takes the word of no service and of no device.
 */
import { bytesToHex, equalBytes, type Path, ROOT_TOPIC, templateOf } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, type EntryPart, type GivenRow, keysBeside, readShown, shownPart, type WholeKey } from '@chronolog/kernel'
import { readWord, ShownError, ShownKeyMissing, takeShown } from '@chronolog/state-tree/shown'
import { registerRowPath } from './authority-index.js'
import { AUTHORITY_DOMAIN, type AuthorityRegisters } from './datalog-authority.js'
import type { ShownWithKeys } from './log-session-types.js'
import { type BoundProgram, bindingProgramHash, programBytes, readProgram } from './named-bytes.js'
import type { ShowRow } from './show-rows.js'

export const SHOWN_BINDING_FORMAT = 'chronolog-shown-binding/v1' as const

export interface ShownBinding {
  readonly format: typeof SHOWN_BINDING_FORMAT
  /** The topic, or the template (`account/*`), as its `bind` named it. */
  readonly topic: string
  /** The bytes that the binding's `programHash` is of (`programBytes`): module, imports, configuration and interpreter. */
  readonly program: Uint8Array
  readonly shown: ShownWithKeys
}

/** What a binding was at one time. Later than `throughMs` the proof says nothing. */
export interface BoundThen {
  readonly program: BoundProgram
  readonly programHash: string
  readonly domain: string
  /** How often it changed since it was first bound. */
  readonly revision: number
  /** Since when it runs this program, by the date of the entry that bound it. */
  readonly sinceMs: number
  /**
   * Whether a rule without ways holds back `bind` on the way to the topic, so that nobody changes the binding while it stands. At `/` it stands for good. Below that
   * whoever governs above its place can lift it.
   */
  readonly sealed: boolean
  /** The time of the log up to which its signers signed this. */
  readonly throughMs: number
  /** How much of its signers' weight did. That it is enough by the log's own rule is checked. */
  readonly weight: number
}

export interface ExpectedBinding {
  readonly log: string
  readonly topic: string
  /** The program must have this module. */
  readonly module?: string
  readonly programHash?: string
  /** The same program must have run since this time or longer. */
  readonly unchangedSinceMs?: number
  /** The proof must reach this time. */
  readonly throughMs?: number
  /** A rule has to seal it. */
  readonly sealed?: true
}

export type BindingRefusal = 'BINDING_FORMAT' | 'BINDING_LOG' | 'BINDING_TOPIC' | 'BINDING_PROGRAM' | 'BINDING_CHANGED' | 'BINDING_OLD' | 'BINDING_OPEN' | 'BINDING_PROOF'
export class BindingRefused extends Error {
  constructor(readonly code: BindingRefusal, reason: string) { super(`${code}: ${reason}`); this.name = 'BindingRefused' }
}

type Field = 'bindings' | 'ruleAt' | 'rules'
const register = (field: Field, key: string): Path => ['registers', registerRowPath({ kind: 'm', field, key })]
const FIELDS = ['programHash', 'domain', 'revision', 'sinceMs'] as const

/** What stands in a register's row, or at a path inside it. */
type Look = (field: 'ruleAt' | 'rules', key: string, ...inside: readonly (string | number)[]) => Pick<GivenRow, 'found' | 'value'>
const count = ({ found, value }: ReturnType<Look>): number => {
  if (found !== 'list') throw new BindingRefused('BINDING_FORMAT', 'a rule has lists')
  return value as number
}
const text = ({ found, value }: ReturnType<Look>): string => {
  if (found !== 'value' || typeof value !== 'string') throw new BindingRefused('BINDING_FORMAT', 'a rule has names')
  return value
}

/** Every place whose rules hold for `topic`, from `/` down and each once: all topics, each topic above it with what begins below that, its template, and itself. */
function placesTo(topic: string, domain: string): Iterable<string> {
  if (topic === ROOT_TOPIC) return [topic]
  const all = new Set([ROOT_TOPIC, '*']), family = templateOf(topic, domain)
  for (let at = topic.indexOf('/'); at >= 0; at = topic.indexOf('/', at + 1)) all.add(topic.slice(0, at)).add(`${topic.slice(0, at)}/*`)
  if (family !== undefined) all.add(family)
  return all.add(topic)
}
/** Whether a rule lets nobody put another program there: it has no ways, holds back `rebind`, `bind` or every word (`*`), and not just giving them to somebody (`to`). */
function seals(look: Look, id: string): boolean {
  if (count(look('rules', id, 'ways')) > 0 || look('rules', id, 'to').found !== false) return false
  // The words are in ascending order, so none after this one needs to be shown
  for (let n = 0; ; n++) {
    const word = look('rules', id, 'may', n)
    if (word.found === false) return false
    const name = text(word)
    if (name === '*' || name === 'bind' || name === 'rebind') return true
    if (name > 'rebind') return false
  }
}
/**
 * Whether a rule seals the binding of `topic`. It looks at every place on the way and at each rule that is named there, always in the same order: so who shows
 * a binding and who checks it mean the same rows, and no rule can be kept quiet. `rust/core/bound-code` has the same for programs.
 */
function isSealed(look: Look, topic: string, domain: string): boolean {
  let sealed = false
  for (const place of placesTo(topic, domain)) {
    const named = look('ruleAt', place)
    if (named.found === false) continue
    for (let n = 0, all = count(named); n < all; n++) if (seals(look, text(look('ruleAt', place, n)))) sealed = true
  }
  return sealed
}

/** The rows of `topic`'s binding and of the rules on the way to it, and the bytes of its program. Null: nothing is bound to that name. */
export function bindingRows(registers: Pick<AuthorityRegisters, 'bindings' | 'rules' | 'ruleAt'>, topic: string): { readonly rows: readonly ShowRow[]; readonly program: Uint8Array } | null {
  for (const [key, bound] of registers.bindings) {
    const at = bound.topics.indexOf(topic)
    if (at < 0) continue
    const row = register('bindings', key), paths: Path[] = [[...row, 'topics', at], ...FIELDS.map(field => [...row, field])]
    isSealed((field, name, ...inside) => {
      paths.push([...register(field, name), ...inside])
      let value: unknown = registers[field].get(name)
      for (const step of inside) value = (value as Readonly<Record<string | number, unknown>> | undefined)?.[step]
      return value === undefined ? { found: false, value: null } : Array.isArray(value) ? { found: 'list', value: value.length } : { found: 'value', value }
    }, topic, bound.domain)
    return { rows: paths.map(path => ({ path, taker: null })), program: programBytes(bound) }
  }
  return null
}

/** What rows say of the binding of `topic`, whoever signed them. Throws unless they are those of `bindingRows`, all of them and no others. */
export function readBinding(rows: readonly GivenRow[], topic: string): Pick<BoundThen, 'programHash' | 'domain' | 'revision' | 'sinceMs' | 'sealed'> {
  const [named, ...rest] = rows, [top, row, list, at, ...more] = named?.path ?? []
  if (named?.found !== 'value' || named.value !== topic || top !== 'registers' || list !== 'topics' || typeof at !== 'number' || more.length > 0 || typeof row !== 'string' || !row.startsWith('m/bindings/')) {
    throw new BindingRefused('BINDING_TOPIC', 'the binding does not name this topic')
  }
  let read = 0
  const next = (path: Path): GivenRow => {
    const shown = rest[read++]
    if (shown === undefined || !equalBytes(encodeKernelCbor(shown.path), encodeKernelCbor(path))) throw new BindingRefused('BINDING_FORMAT', `${path.slice(1).join(' ')} is not shown`)
    return shown
  }
  const [programHash, domain, revision, sinceMs] = FIELDS.map(field => {
    const { found, value } = next(['registers', row, field])
    if (found !== 'value') throw new BindingRefused('BINDING_FORMAT', `${field} is not shown`)
    return value
  }) as [string, string, number, number]
  const sealed = isSealed((field, key, ...inside) => next([...register(field, key), ...inside]), topic, domain)
  if (read < rest.length) throw new BindingRefused('BINDING_FORMAT', 'more is shown than the binding and the rules on the way to it')
  return { programHash, domain, revision, sinceMs, sealed }
}

/** A binding's proof as bytes, for a file, a request or another program. */
export function encodeShownBinding({ topic, program, shown }: ShownBinding): Uint8Array {
  if (shown.rows.length !== 1) throw new BindingRefused('BINDING_FORMAT', 'it is one part')
  return encodeKernelCbor([SHOWN_BINDING_FORMAT, topic, program, shownPart(0, shown.rows[0]!), shown.keys])
}
/** What `encodeShownBinding` wrote. `checkBinding` says what it is worth. */
export function decodeShownBinding(bytes: Uint8Array): ShownBinding {
  const refuse = (): never => { throw new BindingRefused('BINDING_FORMAT', 'these bytes are no shown binding') }
  let value: unknown
  try { value = decodeKernelCbor(bytes) } catch { return refuse() }
  if (!Array.isArray(value) || value.length !== 5) return refuse()
  const [format, topic, program, part, keys] = value as readonly unknown[]
  if (format !== SHOWN_BINDING_FORMAT || typeof topic !== 'string' || !(program instanceof Uint8Array) || !Array.isArray(part) || !Array.isArray(keys)) return refuse()
  const row = (() => { try { return readShown(part as unknown as EntryPart) } catch { return null } })()
  return row === null ? refuse() : { format, topic, program, shown: { rows: [row], keys: keys as WholeKey[] } }
}

/** Check what a log showed of a binding. Throws `BindingRefused` for anything that is not shown or not as expected. */
export function checkBinding(said: ShownBinding, expect: ExpectedBinding): BoundThen {
  const refuse = (code: BindingRefusal, reason: string): never => { throw new BindingRefused(code, reason) }
  const [part, ...more] = said.format === SHOWN_BINDING_FORMAT ? said.shown.rows : []
  if (part === undefined || more.length > 0 || !Array.isArray(part.of)) return refuse('BINDING_FORMAT', 'it is one part, of a log that introduces itself')
  if (said.topic !== expect.topic) refuse('BINDING_TOPIC', `it is about ${said.topic}`)
  if (part.of[0] === 'self' || bytesToHex(part.of[0] as Uint8Array) !== expect.log || part.of[1] !== AUTHORITY_DOMAIN) refuse('BINDING_LOG', 'it is of another log, or not of its authority')
  const keyOf = keysBeside(said.shown.keys)
  const { given } = (() => {
    try { return takeShown(part, null, null, (of, root, word) => readWord(of, root, word, keyOf)) } catch (error) {
      if (error instanceof ShownError || error instanceof ShownKeyMissing) return refuse('BINDING_PROOF', error.message)
      throw error
    }
  })()
  const { programHash, domain, revision, sinceMs, sealed } = readBinding(given.rows, expect.topic)
  const program = (() => { try { return readProgram(said.program) } catch { return null } })()
  if (program === null || !equalBytes(programBytes(program), said.program) || bindingProgramHash(program) !== programHash) return refuse('BINDING_PROGRAM', 'these are not the bytes of the program that is bound')
  if ((expect.module ?? program.module) !== program.module || (expect.programHash ?? programHash) !== programHash) refuse('BINDING_PROGRAM', `another program is bound: ${program.module}`)
  if (expect.unchangedSinceMs !== undefined && sinceMs > expect.unchangedSinceMs) refuse('BINDING_CHANGED', `it runs this program only since ${sinceMs}`)
  const { throughMs, weight } = given.by!
  if (expect.throughMs !== undefined && throughMs < expect.throughMs) refuse('BINDING_OLD', `it was signed for the time up to ${throughMs}`)
  if (expect.sealed === true && !sealed) refuse('BINDING_OPEN', 'no rule seals it')
  return { program, programHash, domain, revision, sinceMs, sealed, throughMs, weight }
}
