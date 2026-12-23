/**
 * Circles: a few members who share a key nobody else can read with, not even whoever governs the
 * page (docs/AUTHORITY_MODEL.md, "Circles"). A circle is a key group like a private domain's: epochs,
 * boxes and what makes a new key due are the same. Only who is in it is said differently: it is listed
 * here, by its own keepers. So on `keys:<circle>` no role, grant, group or quorum counts, only this list
 * and `read` on the page (`can` in `@chronolog/authority`).
 *
 * Its members are single keys: a member's new device is in no circle until a keeper adds it, or a
 * device of the same person that is in it.
 */
import { principalIdOfKeyHex } from '@chronolog/canonical'
import { isCircle } from '@chronolog/protocol/primitives'

/** Members of one circle, devices and codes counted singly: each gets a box with every new key. */
export const CIRCLE_MAX_MEMBERS = 256
/** Circles one key started that still have members. */
export const CIRCLE_MAX_STARTED = 256

/** A circle's members by principal id, in hex, and whether each keeps it: adds and removes others. */
export type Circle = ReadonlyMap<string, boolean>
export type Circles = ReadonlyMap<string, Circle>

/**
 * Who is in circle `circle` from now on: each id is in one of the lists, and each list is sorted. The
 * first entry with an id nobody used starts the circle, and only the key named in the id can write it.
 */
export interface CircleAssertion {
  readonly relation: 'circle'
  /** `circle:<principal id of who starts it>:<16 random bytes>`, both in hex. */
  readonly circle: string
  /** In it, and may add and remove others. */
  readonly keepers: readonly string[]
  /** In it. */
  readonly members: readonly string[]
  /** Not in it any more. */
  readonly gone: readonly string[]
}

/** The id of the circle that the key with principal id `starter` starts with `random` (16 bytes in hex). */
export const circleId = (starter: string, random: string): string => `circle:${starter}:${random}`

const ID = /^[0-9a-f]{64}$/u
const inOrder = (ids: readonly string[]): boolean => ids.every((id, i) => ID.test(id) && (i === 0 || ids[i - 1]! < id))

export const circleTuple = (a: CircleAssertion): string[] => [a.circle, a.keepers.join(), a.members.join(), a.gone.join()]
/** The assertion a tuple holds, in its one form, or null. */
export function circleOfTuple(t: readonly unknown[]): CircleAssertion | null {
  if (t.length !== 4 || !t.every(v => typeof v === 'string' && v.length <= 65 * CIRCLE_MAX_MEMBERS) || !isCircle(t[0] as string)) return null
  const [keepers, members, gone] = (t.slice(1) as string[]).map(list => (list === '' ? [] : list.split(','))) as [string[], string[], string[]]
  const all = [...keepers, ...members, ...gone]
  if (all.length === 0 || new Set(all).size < all.length || ![keepers, members, gone].every(inOrder)) return null
  return { relation: 'circle', circle: t[0] as string, keepers, members, gone }
}

export interface CircleRefusal { readonly code: 'AUTHORITY_MALFORMED' | 'AUTHORITY_UNAUTHORIZED'; readonly reason: string }

/** The circles after `author`'s assertion, or why it is refused. `same`: whether a key is of the same person as the author's. */
export function changeCircle(circles: Circles, author: string, a: CircleAssertion, same: (id: string) => boolean): Circles | CircleRefusal {
  const circle = circles.get(a.circle)
  if (circle === undefined) {
    if (!a.circle.startsWith(circleId(author, ''))) return { code: 'AUTHORITY_UNAUTHORIZED', reason: 'only its members change a circle, and only the key named in its id starts it' }
    if (!a.keepers.includes(author) || a.gone.length > 0) return { code: 'AUTHORITY_MALFORMED', reason: 'whoever starts a circle keeps it, and nobody has left it yet' }
    let started = 0
    for (const id of circles.keys()) if (id.startsWith(circleId(author, ''))) started++
    if (started >= CIRCLE_MAX_STARTED) return { code: 'AUTHORITY_UNAUTHORIZED', reason: `one key starts at most ${CIRCLE_MAX_STARTED} circles` }
  } else {
    const keeps = circle.get(author)
    if (keeps === undefined) return { code: 'AUTHORITY_UNAUTHORIZED', reason: 'only its members change a circle' }
    if (!keeps && (a.keepers.length > 0 || ![...a.members, ...a.gone].every(id => id === author || same(id)))) {
      return { code: 'AUTHORITY_UNAUTHORIZED', reason: 'only a keeper changes who else is in the circle' }
    }
  }
  const now = new Map(circle)
  for (const id of a.keepers) now.set(id, true)
  for (const id of a.members) now.set(id, false)
  for (const id of a.gone) now.delete(id)
  if (now.size > CIRCLE_MAX_MEMBERS) return { code: 'AUTHORITY_MALFORMED', reason: `a circle has at most ${CIRCLE_MAX_MEMBERS} members` }
  return withCircle(circles, a.circle, now)
}

/** A circle nobody is in any more is gone. */
function withCircle(circles: Circles, id: string, circle: Circle): Circles {
  const out = new Map(circles)
  if (circle.size === 0) out.delete(id)
  else out.set(id, circle)
  return out
}

/**
 * The circles after a fact, without those who do not read the page: `stranger` is one the fact itself
 * put into a circle, for which it is refused. `changed` are the circles that lost or gained somebody and
 * still have members: nothing more is sealed to them before one of these starts a new epoch.
 */
export function settleCircles(before: Circles, after: Circles, reads: (id: string) => boolean): { readonly circles: Circles; readonly changed: readonly string[]; readonly stranger?: string } {
  const known = new Map<string, boolean>()
  const isReader = (id: string): boolean => {
    let yes = known.get(id)
    if (yes === undefined) known.set(id, (yes = reads(id)))
    return yes
  }
  let circles = after
  const changed: string[] = []
  for (const [id, circle] of after) {
    const was = before.get(id)
    const out = [...circle.keys()].filter(m => !isReader(m))
    const stranger = out.find(m => was?.has(m) !== true)
    if (stranger !== undefined) return { circles, changed, stranger }
    if (out.length > 0) circles = withCircle(circles, id, new Map([...circle].filter(([m]) => isReader(m))))
    const now = circles.get(id)
    if (now !== undefined && (was === undefined || was.size !== now.size || [...now.keys()].some(m => !was.has(m)))) changed.push(id)
  }
  return { circles, changed }
}

/** Whether the key is in the circle. */
export const inCircle = (registers: { readonly circles: Circles }, circle: string, keyHex: string): boolean => registers.circles.get(circle)?.has(principalIdOfKeyHex(keyHex)) === true

/** A circle as the page's members see it: who is in it, by their keys (`LogApplicationSession.circles`). */
export interface LogCircle {
  readonly id: string
  /** In it, and may add and remove others. */
  readonly keepers: readonly string[]
  readonly members: readonly string[]
}

/**
 * The circles nobody could add to any more once the keys `leaving` are gone: a page asks before it
 * removes them, and offers to name another keeper first.
 */
export const circlesLeftWithoutKeeper = (circles: readonly LogCircle[], leaving: ReadonlySet<string>): LogCircle[] =>
  circles.filter(c => c.keepers.length > 0 && c.keepers.every(k => leaving.has(k)) && c.members.some(k => !leaving.has(k)))

/** A cell only a circle's members can open (`LogApplicationSession.sealFor`). Which circle it is for, everybody sees. */
export type SealedCell = { readonly circle: string; readonly epoch: number; readonly nonce: string; readonly sealed: string }

/** Whether a value has the form of a sealed cell. Whether it opens, only the circle's members can tell. */
export function isSealedCell(value: unknown): value is SealedCell {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const { circle, epoch, nonce, sealed, ...rest } = value as Record<string, unknown>
  return typeof circle === 'string' && isCircle(circle) && Number.isSafeInteger(epoch) && (epoch as number) > 0 &&
    typeof nonce === 'string' && typeof sealed === 'string' && Object.keys(rest).length === 0
}
