/**
 * Protocol constants with no dependencies, shared verbatim by host code and the standard
 * programs that run on the log (`std/programs/*`, bundled by `tools/compile-std-programs.ts`).
 * Import nothing here: every reducer that names one of these bundles this file as is.
 */

/** ML-DSA-65 (the one signature scheme): public key and signature sizes in bytes. */
export const MLDSA65_PUBLIC_KEY_BYTES = 1952
export const MLDSA65_SIGNATURE_BYTES = 3309
export const MLDSA65_SEED_BYTES = 32

/** ML-KEM-768 (the one key-wrap scheme): encapsulation key and ciphertext sizes in bytes. */
export const MLKEM768_PUBLIC_KEY_BYTES = 1184
export const MLKEM768_ENCAPSULATED_KEY_BYTES = 1088

/**
 * What the runtime judges by (docs/POWERS.md §4). A word's place in this list is its number in the rights module (`rust/core/rights/src/rows.rs`): `read` is 0,
 * `device` 4, `vouch` 12, `enter` 13 and `host` 14.
 */
export const LOG_WORDS = Object.freeze([
  'read', 'write', 'introduce', 'admit', 'device', 'courier', 'bind', 'govern', 'seal', 'anchor', 'decide', 'moderate', 'vouch', 'enter', 'host',
] as const)
export type LogWord = (typeof LOG_WORDS)[number]
/** A word that a program declares: `<ns>.<name>`. */
export const PROGRAM_WORD = /^[a-z][a-z0-9]{0,31}\.[a-z][a-z0-9_.-]{0,63}$/u
/** What a program says of a word that it declares (`describe().words`), and a binding keeps of it, since the log's rules run no program. */
export interface DeclaredWord {
  /** For people to read. At most 64 characters. */
  readonly label?: string
  /**
   * `never`: only who was given the word by its name has it, and no agent. So it is no part of `*`, and no device has it that a loan made. `once`: what is
   * lent of it is lent no further. Without it the word is lent like any other.
   */
  readonly lend?: 'never' | 'once'
}
/** By name, each `<ns>.<name>`. */
export type DeclaredWords = Readonly<Record<string, DeclaredWord>>
/** One command of a topic: `do:<command>`. */
export const COMMAND_WORD = /^do:[A-Za-z][A-Za-z0-9_./-]{0,127}$/u
export const isLogWord = (word: string): word is LogWord => (LOG_WORDS as readonly string[]).includes(word)
/** Whether it is written like a word at all. Whether a log declares it is another question. */
export const isWord = (word: string): boolean => isLogWord(word) || PROGRAM_WORD.test(word) || COMMAND_WORD.test(word)
/** The place that a program names, as the rights know it, or null where it names none. `here`: the topic that runs. */
export function placeOf(at: string | undefined, here: string | undefined): string | null {
  if (at === undefined) return here === undefined ? null : `topic:${here}`
  if (at === '/') return 'page'
  if (at === '') return null
  // A name with more than one `*` stands for many topics and is judged at its first (docs/POWERS.md §2)
  return /^(?:topic|branch|keys):./u.test(at) ? at : `topic:${at.replace(/(?<=\/\*)\/.*$/u, '')}`
}

/**
 * Whether a key group is a circle (`circle:<principal id of who started it>:<16 random bytes>`, both in hex): its
 * readers are listed by its own keepers. A program may ask for one like for a capability: whether somebody is in it.
 */
export const isCircle = (name: string): boolean => /^circle:[0-9a-f]{64}:[0-9a-f]{32}$/u.test(name)
/** Hex shapes of the keys above, for validators on both sides of the log. */
export const SIGNING_PUBLIC_KEY_HEX = new RegExp(`^[0-9a-f]{${MLDSA65_PUBLIC_KEY_BYTES * 2}}$`, 'u')
export const SIGNATURE_HEX = new RegExp(`^[0-9a-f]{${MLDSA65_SIGNATURE_BYTES * 2}}$`, 'u')
export const WRAP_KEY_HEX = new RegExp(`^[0-9a-f]{${MLKEM768_PUBLIC_KEY_BYTES * 2}}$`, 'u')
export const HASH_HEX = /^[0-9a-f]{64}$/u

