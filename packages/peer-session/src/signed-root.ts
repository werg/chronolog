/**
 * The root of a domain's state as the log's signers sign it: in their votes (docs/ENTRY_FORMAT.md §11). Whoever starts from it is shown the
 * step it stands under and the root, and nothing else of the vote: neither what it lists nor, in a private domain, the key it was sealed with.
 */
import { bytesToHex, compareBytes, type StepName } from '@chronolog/canonical'
import { decodeAnyEntry, decodeEntry, readVoteRoot, showParts, type VoteOut } from '@chronolog/kernel'
import { type LogSigners, rootsList, type ShownEntry, type ShownStep, walkSteps } from '@chronolog/state-tree/signers'
import type { OpenedEntry } from './entry-log.js'
import type { AuthorityRegisters } from './authority-registers.js'
import type { LogCheckpoint, OfferedCheckpoint, StoredLogEntry } from './log-session-types.js'

/** What a root says, with the root in hex. `under`: the log's last step for who signed it. */
export interface NamedRoot { readonly under: StepName; readonly stateRoot: string; readonly cut: { readonly throughMs: number; readonly authorityMs: number } }

/** A root that enough of the log's signers signed, though the entries of the log come to another state. */
export interface WrongRoot {
  readonly domain: string
  readonly stateRoot: string
  readonly throughMs: number
  readonly authorityMs: number
  /** The ids of those who signed it. */
  readonly signedBy: readonly string[]
}

/** The vote with its root and nothing else. */
export const showRoot = (vote: Pick<OpenedEntry, 'entry' | 'sealing'>): ShownEntry => showEntry(vote, ['under', 'root'])
/** The same of an early word, with whom it puts out (`out`). Null: one of `proofs` that names nobody, and puts out nobody. */
export function showEarly(vote: Pick<OpenedEntry, 'entry' | 'sealing'>, proofs: object): { readonly vote: ShownEntry; readonly out?: VoteOut } | null {
  const { head, parts } = decodeEntry(vote.entry), out = readVoteRoot(parts)?.out
  if (out === undefined) return bytesToHex(head.by) in proofs ? null : { vote: showRoot(vote) }
  return { vote: showEntry(vote, ['under', 'root', 'out']), out }
}

/** An entry with these of its parts, for somebody who gets no others. */
export function showEntry({ entry, sealing }: Pick<OpenedEntry, 'entry' | 'sealing'>, names: readonly string[]): ShownEntry {
  const { head, seed, parts, seal: { signatures, together } } = decodeEntry(entry)
  return {
    head, parts: showParts(seed, parts, names.map(name => parts.findIndex(p => p[0] === name))),
    seal: { signatures: [signatures[0]!], ...(together === undefined ? {} : { together }) }, ...(sealing === null ? {} : { sealing }),
  }
}

/** `checkpoint` for an answer that gives `rows` too: a vote that is among them isn't sent twice. One of a private domain stays, since only its readers can open the row. */
export function checkpointBeside(checkpoint: LogCheckpoint, rows: readonly StoredLogEntry[]): OfferedCheckpoint {
  const among: string[] = []
  const votes = checkpoint.votes.filter(({ head, seal, sealing }) => {
    const row = sealing !== undefined ? undefined : rows.find(({ at, entry }) => at === head.at && entry !== undefined && compareBytes(decodeAnyEntry(entry).seal?.signatures[0] ?? new Uint8Array(), seal.signatures[0]!) === 0)
    if (row !== undefined) among.push(row.copy)
    return row === undefined
  })
  return among.length === 0 ? checkpoint : { ...checkpoint, votes, among }
}

/** The checkpoint with those votes again. One that isn't there after all is left out: without enough of them nobody takes the root. */
export function checkpointWhole({ among = [], ...checkpoint }: OfferedCheckpoint, rows: readonly StoredLogEntry[]): LogCheckpoint {
  const shown = among.flatMap(copy => { const entry = rows.find(row => row.copy === copy)?.entry; return entry === undefined ? [] : [showRoot({ entry, sealing: null })] })
  return { ...checkpoint, votes: [...shown, ...checkpoint.votes] }
}

/** What these votes say of the root, if they say anything. Nothing is checked (`checkRoot`). */
export function rootNamed(votes: readonly ShownEntry[]): NamedRoot | null {
  const said = votes[0] === undefined ? null : readVoteRoot(votes[0].parts.map(p => p.part))
  if (said === null || said.root.authority === null) return null
  const { through, authority, root } = said.root
  return { under: said.under, stateRoot: bytesToHex(root), cut: { throughMs: through, authorityMs: authority } }
}

/** Who signs for the log by its authority. */
export const signersOf = (log: string, { signers, signerLists, signersBefore }: Pick<AuthorityRegisters, 'signers' | 'signerLists' | 'signersBefore'>): LogSigners => ({ log, signers, lists: signerLists, before: signersBefore })

/** Of two, the one after more steps. Both go back to the log's genesis. */
export const laterSigners = (a: LogSigners, b: LogSigners): LogSigners => (b.signers.step.number > a.signers.step.number ? b : a)

export { type LogSigners, rootsList, type ShownEntry, type ShownStep, walkSteps }
