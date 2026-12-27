/**
 * What a log runs, shown to somebody outside of it (docs/SHOWN.md §8): which program is bound to a topic, by the signatures of the log's own signers, and since when
 * nobody changed it. The check needs the proof and the log's id. It takes the word of no service and of no device.
 */
import { bytesToHex, equalBytes, type Path, templateOf } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, type EntryPart, keysBeside, readShown, shownPart, type WholeKey } from '@chronolog/kernel'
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

/** What a binding was at one time. Later than `throughMs` the proof says nothing, unless `sealed`. */
export interface BoundThen {
  readonly program: BoundProgram
  readonly programHash: string
  readonly domain: string
  /** How often it changed since it was first bound. */
  readonly revision: number
  /** Since when it runs this program, by the date of the entry that bound it. */
  readonly sinceMs: number
  /** Whether it is shown that nobody can change it any more. False: it isn't shown, and may be so all the same. */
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
  /** Nobody may be able to change it any more. */
  readonly sealed?: true
}

export type BindingRefusal = 'BINDING_FORMAT' | 'BINDING_LOG' | 'BINDING_TOPIC' | 'BINDING_PROGRAM' | 'BINDING_CHANGED' | 'BINDING_OLD' | 'BINDING_OPEN' | 'BINDING_PROOF'
export class BindingRefused extends Error {
  constructor(readonly code: BindingRefusal, reason: string) { super(`${code}: ${reason}`); this.name = 'BindingRefused' }
}

const register = (kind: 'm' | 's', field: string, key: string): Path => ['registers', registerRowPath({ kind, field, key })]
const FIELDS = ['programHash', 'domain', 'revision', 'sinceMs'] as const
const sealsOf = (topic: string, domain: string): readonly string[] => [topic, templateOf(topic, domain)].flatMap(name => (name === undefined ? [] : [`bind:${name}`]))

/** The rows of `topic`'s binding and the bytes of its program. Null: nothing is bound to that name. */
export function bindingRows(registers: Pick<AuthorityRegisters, 'bindings' | 'seals'>, topic: string): { readonly rows: readonly ShowRow[]; readonly program: Uint8Array } | null {
  for (const [key, bound] of registers.bindings) {
    const at = bound.topics.indexOf(topic)
    if (at < 0) continue
    const row = register('m', 'bindings', key), seal = sealsOf(topic, bound.domain).find(s => registers.seals.has(s))
    const paths = [[...row, 'topics', at], ...FIELDS.map(field => [...row, field]), ...(seal === undefined ? [] : [register('s', 'seals', seal)])]
    return { rows: paths.map(path => ({ path, taker: null })), program: programBytes(bound) }
  }
  return null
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
  const [named, ...rest] = given.rows, [, row, list, at] = named?.path ?? []
  if (named?.found !== 'value' || named.value !== expect.topic || list !== 'topics' || typeof at !== 'number' || typeof row !== 'string' || !row.startsWith('m/bindings/')) return refuse('BINDING_TOPIC', 'the binding does not name this topic')
  const same = (path: Path, other: Path) => equalBytes(encodeKernelCbor(path), encodeKernelCbor(other))
  const [programHash, domain, revision, sinceMs] = FIELDS.map((field, i) => {
    const shown = rest[i]
    return shown?.found === 'value' && same(shown.path, ['registers', row, field]) ? shown.value : refuse('BINDING_FORMAT', `${field} is not shown`)
  }) as [string, string, number, number]
  const seal = rest[FIELDS.length], sealed = seal !== undefined && seal.found === 'value' && seal.value === true && sealsOf(expect.topic, domain).some(s => same(seal.path, register('s', 'seals', s)))
  const program = (() => { try { return readProgram(said.program) } catch { return null } })()
  if (program === null || !equalBytes(programBytes(program), said.program) || bindingProgramHash(program) !== programHash) return refuse('BINDING_PROGRAM', 'these are not the bytes of the program that is bound')
  if ((expect.module ?? program.module) !== program.module || (expect.programHash ?? programHash) !== programHash) refuse('BINDING_PROGRAM', `another program is bound: ${program.module}`)
  if (expect.unchangedSinceMs !== undefined && sinceMs > expect.unchangedSinceMs) refuse('BINDING_CHANGED', `it runs this program only since ${sinceMs}`)
  const { throughMs, weight } = given.by!
  if (expect.throughMs !== undefined && throughMs < expect.throughMs) refuse('BINDING_OLD', `it was signed for the time up to ${throughMs}`)
  if (expect.sealed === true && !sealed) refuse('BINDING_OPEN', 'it is not shown that nobody can change it')
  return { program, programHash, domain, revision, sinceMs, sealed, throughMs, weight }
}
