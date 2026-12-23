/**
 * The root of a domain's state as the log's signers sign it: in their votes (docs/ENTRY_FORMAT.md §11). Whoever starts from it is shown the
 * step it stands under and the root, and nothing else of the vote: neither what it lists nor, in a private domain, the key it was sealed with.
 */
import { bytesToHex } from '@chronolog/canonical'
import { decodeEntry, readVoteRoot, showPart } from '@chronolog/kernel'
import { type LogSigners, type ShownEntry, type ShownStep, walkSteps } from '@chronolog/state-tree/path-check'
import type { OpenedEntry } from './entry-log.js'
import type { AuthorityRegisters } from './datalog-authority.js'

/** What a root says, with the root in hex. */
export interface NamedRoot { readonly stateRoot: string; readonly cut: { readonly throughMs: number; readonly authorityMs: number } }

/** The vote `opened` by `key`, with its root and nothing else. */
export function showRoot({ entry, sealing }: OpenedEntry, key: Uint8Array): ShownEntry {
  const { head, seed, parts, seal: { signatures, together } } = decodeEntry(entry)
  return {
    head, key, parts: ['under', 'root'].map(name => showPart(seed, parts, parts.findIndex(p => p[0] === name))),
    seal: { signatures: [signatures[0]!], ...(together === undefined ? {} : { together }) }, ...(sealing === null ? {} : { sealing }),
  }
}

/** What these votes say of the root, if they say anything. Nothing is checked (`checkRoot`). */
export function rootNamed(votes: readonly ShownEntry[]): NamedRoot | null {
  const said = votes[0] === undefined ? null : readVoteRoot(votes[0].parts.map(p => p.part))
  if (said === null || said.root.authority === null) return null
  const { through, authority, root } = said.root
  return { stateRoot: bytesToHex(root), cut: { throughMs: through, authorityMs: authority } }
}

/** Who signs for the log by its authority. */
export const signersOf = (log: string, { signers, signerLists }: Pick<AuthorityRegisters, 'signers' | 'signerLists'>): LogSigners => ({ log, signers, lists: signerLists })

/** Of two, the one after more steps. Both go back to the log's genesis. */
export const laterSigners = (a: LogSigners, b: LogSigners): LogSigners => (b.signers.step.number > a.signers.step.number ? b : a)

export { type LogSigners, type ShownEntry, type ShownStep, walkSteps }
