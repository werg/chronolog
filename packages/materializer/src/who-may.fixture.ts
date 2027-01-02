import type { ByPower, WhoMay } from '@chronolog/kernel'
import { COMMAND_WORD, isLogWord, PROGRAM_WORD } from '@chronolog/protocol'

/**
 * Rights from a table of principals and their words, the same at every place. Whoever has `write` has every command's word (`do:…`). Besides the words of
 * the runtime this log knows those that the table gives to anybody. `circles`: who is in which, by its id. `powers`: by which one somebody has a word, where
 * that isn't one that was given to them, whose id is zeros.
 */
export function mayAll(table: Readonly<Record<string, readonly string[]>>, circles: Readonly<Record<string, readonly string[]>> = {}, powers: Readonly<Record<string, Readonly<Record<string, ByPower>>>> = {}): WhoMay {
  const wordsOf = (who: string): readonly string[] => Object.hasOwn(table, who) ? table[who]! : []
  const declared = new Set(Object.values(table).flat().filter(word => PROGRAM_WORD.test(word)))
  const can = (who: string, word: string): boolean | null =>
    COMMAND_WORD.test(word) ? wordsOf(who).includes('write') : isLogWord(word) || declared.has(word) ? wordsOf(who).includes(word) : null
  return {
    can,
    words: who => [...wordsOf(who)].sort(),
    holders: word => Object.keys(table).filter(who => can(who, word) === true).sort(),
    inCircle: (who, circle) => Object.hasOwn(circles, circle) && circles[circle]!.includes(who),
    via: (who, word) => can(who, word) === true ? powers[who]?.[word] ?? { power: '0'.repeat(64), head: null } : null,
    only: (who, word) => can(who, word) === true ? [[]] : [],
  }
}
