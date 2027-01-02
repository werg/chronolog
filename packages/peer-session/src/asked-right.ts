/** How a session, a view and a client of either are asked for a right. Nothing here reads the log, so a page that only calls loads little. */
import { principalOf, type PrincipalId } from '@chronolog/canonical'
import type { WhoMay } from '@chronolog/kernel'
import { COMMAND_WORD, isLogWord, isWord, placeOf } from '@chronolog/protocol'
import type { AuthorityAt } from './log-authority-view.js'
import type { WireRights } from './log-owner-protocol.js'
import { SessionError } from './operation-error.js'

/**
 * Where and whose a right is. `at`: a topic by its name, `/` for the whole page, or `topic:`, `branch:`, `keys:` with a name; default: the whole page.
 * `who`: a key or its id; default: this device.
 */
export interface AskingRight { readonly at?: string; readonly who?: string }

interface AskedRight { readonly at: string; readonly who: PrincipalId }

/** The place and the key that are meant. Anything but an object is refused: a key given alone would otherwise be a question about this device. */
export function askedRight(asking: AskingRight | undefined, self: string): AskedRight {
  const given = asking ?? {}
  if (typeof given !== 'object' || Object.entries(given).some(([name, value]) => (name !== 'at' && name !== 'who') || (value !== undefined && typeof value !== 'string'))) {
    throw new SessionError('capability:asking', 'capability:asking: a right is asked for with { at, who }')
  }
  const at = placeOf(given.at ?? '/', undefined)
  if (at === null) throw new SessionError('capability:place', `capability:place: ${JSON.stringify(given.at)} is no place`)
  return { at, who: principalOf(given.who ?? self) }
}

const unknownWord = (word: string): SessionError =>
  new SessionError('capability:unknown', `capability:unknown: ${JSON.stringify(word)} is no word of this log`)

/** Whether somebody with these words on the whole page is in. `device` alone is no sign of that: everybody with an account has it for themselves, also with nothing left here. */
export const isInWith = (words: readonly string[]): boolean => words.some(word => word !== 'device')

/** What `whoMay` says to it. A word that the log doesn't know is a mistake of whoever asks, and never a no. */
export function mayBy(whoMay: Pick<WhoMay, 'can'>, word: string, { at, who }: AskedRight): boolean {
  const held = whoMay.can(who, word, at)
  if (held === null) throw unknownWord(word)
  return held
}

/** The same where no authority says anything: `held` for every word there could be. */
export function mayWithout(held: boolean, word: string): boolean {
  if (!isWord(word)) throw unknownWord(word)
  return held
}

/** What a client knows of it. What it wasn't told it says: that is no no, and the owner's `rights` has the answer. */
export function mayByWire(rights: WireRights, self: string, word: string, { at, who }: AskedRight): boolean {
  const asCommand = COMMAND_WORD.test(word)
  if (!asCommand && !isLogWord(word) && !rights.declared.includes(word)) throw unknownWord(word)
  const words = who === principalOf(self) && Object.hasOwn(rights.mine, at) ? rights.mine[at]!
    : at === placeOf('/', undefined) ? (Object.hasOwn(rights.page, who) ? rights.page[who]! : [])
      : null
  if (words === null) throw new SessionError('RIGHTS_NOT_HERE', `RIGHTS_NOT_HERE: ${who} at ${at}: ask for it with rights({ who, at })`)
  return words.includes(asCommand ? 'write' : word)
}

/** What a view answers rights by, for the port that serves it: a client has to be told them beforehand. */
export const rightsBehind = new WeakMap<object, { readonly whoMay: WhoMay; readonly at: AuthorityAt }>()
