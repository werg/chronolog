/** What changed from one state to the next, as edits of the tree. */
import { hasMembers, type Path, type Step } from './value.js'

/**
 * One edit: a value or a record of 64 bytes at `path`, or nothing there any more. A list grows by an edit right after its end, and only its end
 * can go. Every place an edit goes through must exist.
 *
 * `known` is the root of a state of its own that stands there from then on, as a map's entry only. The tree gets the same root as with the whole content, and
 * what is in it is `missing`. `private` says whether that is a private state, made with the keys of this place (`Tree.keysAt`); it has to be of the same kind
 * as this one. **Nothing checks the root,** so it has to come from whoever made that state.
 */
export type Edit = { readonly path: Path } & (
  { readonly value: unknown } | { readonly record: Uint8Array } | { readonly known: Uint8Array; readonly private: boolean } | { readonly gone: true })

/** The edits that lead from `before` to `after`, which stand at `at` in the state. Parts that are the same object cost nothing. */
export function changes(before: unknown, after: unknown, at: Path = []): Edit[] {
  const edits: Edit[] = []
  compare(before, after, at, edits)
  return edits
}

/** What is no map is one edit as it is, and refused there if it is no value. */
const isMap = (value: unknown): value is object => typeof value === 'object' && value !== null && !Array.isArray(value) && hasMembers(value)

function compare(before: unknown, after: unknown, path: Path, edits: Edit[]): void {
  if (Object.is(before, after)) return
  if (Array.isArray(before) && Array.isArray(after)) {
    for (let i = 0; i < after.length; i++) {
      if (i < before.length) compare(before[i] ?? null, after[i] ?? null, [...path, i], edits)
      else edits.push({ path: [...path, i], value: after[i] })
    }
    for (let i = after.length; i < before.length; i++) edits.push({ path: [...path, i], gone: true })
  } else if (isMap(before) && isMap(after)) {
    if (before instanceof Map || after instanceof Map) compareMaps(before, after, path, edits)
    else compareObjects(before as Fields, after as Fields, path, edits)
  } else if (!(before instanceof Uint8Array && after instanceof Uint8Array && before.length === after.length && before.every((b, i) => b === after[i]))) {
    edits.push({ path, value: after })
  }
}

type Fields = Readonly<Record<string, unknown>>
/** An object's own member; `undefined` is none. A member named like one of `Object.prototype` must not find that. */
const own = (value: Fields, key: string): unknown => (Object.hasOwn(value, key) ? value[key] : undefined)

function compareObjects(before: Fields, after: Fields, path: Path, edits: Edit[]): void {
  // A state may have 100,000 members of which one changed, so nothing is built for the others
  for (const key of Object.keys(after)) {
    const value = after[key]
    const was = own(before, key)
    if (value === was || value === undefined) continue
    if (was === undefined) edits.push({ path: [...path, key], value })
    else compare(was, value, [...path, key], edits)
  }
  for (const key of Object.keys(before)) if (before[key] !== undefined && own(after, key) === undefined) edits.push({ path: [...path, key], gone: true })
}

/** The keys of a `Map` are of three kinds, and byte strings are equal by content. */
function compareMaps(before: object, after: object, path: Path, edits: Edit[]): void {
  const old = members(before)
  const now = members(after)
  for (const [name, [step, value]] of now) {
    const was = old.get(name)
    if (was === undefined) edits.push({ path: [...path, step], value })
    else compare(was[1] ?? null, value ?? null, [...path, step], edits)
  }
  for (const [name, [step]] of old) if (!now.has(name)) edits.push({ path: [...path, step], gone: true })
}

/** The members under a name each. */
function members(value: object): ReadonlyMap<string, readonly [Step, unknown]> {
  const all = value instanceof Map ? [...value as Map<Step, unknown>] : Object.entries(value).filter(([, v]) => v !== undefined)
  return new Map(all.map(([key, v]): [string, readonly [Step, unknown]] => [nameOf(key), [key, v]]))
}

const nameOf = (step: Step): string => Array.isArray(step) ? `a${step[0]}${nameOf(step[1] as Step)}` : typeof step === 'string' ? `t${step}` : step instanceof Uint8Array ? `b${String(step)}` : `n${step as number}`
