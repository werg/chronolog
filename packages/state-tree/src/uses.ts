/**
 * What a shown right is for (docs/AUTHORITY_MODEL.md §2.10): two hashes that whoever checks makes itself, from
 * what it asked and what it sees, never taking one from whoever shows. Each is the root of a map with exactly
 * these fields, null where there is nothing, so nothing can be left out unnoticed.
 */
import { Tree } from './index.js'

/** Who asks whom what. The same for everybody and every time, so a person has one mark for each question. */
export interface Scope {
  /** The log whose rights are asked about. */
  readonly log: string
  /** Who asks: the log of a page, or a Space. */
  readonly asker: string
  readonly question: string
}
/** What one showing is for. */
export interface Use {
  readonly asker: string
  readonly question: string
  /** The choice of a vote, or what a message pays for. */
  readonly action: string | null
  /** Who is signed in where it is shown. */
  readonly account: string | null
  /** The connection or session it opens. */
  readonly channel: string | null
  /** When it ends (ms). */
  readonly until: number | null
}

export const scopeOf = ({ log, asker, question }: Scope): Uint8Array => digest({ v: 'chronolog/scope/v1', log, asker, question })
export const useOf = ({ asker, question, action, account, channel, until }: Use): Uint8Array =>
  digest({ v: 'chronolog/use/v1', asker, question, action, account, channel, until })

function digest(fields: Readonly<Record<string, string | number | null>>): Uint8Array {
  // JavaScript callers may leave a field out; that is no null
  for (const [name, value] of Object.entries(fields)) if (value === undefined) throw new Error(`USE_FIELDS: ${name} is missing (null where there is none)`)
  const tree = Tree.of(fields)
  try { return tree.root } finally { tree.release() }
}
