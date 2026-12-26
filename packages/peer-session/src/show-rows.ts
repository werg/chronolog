/** What a log shows of itself to another one, to a page or to Postgres (docs/SHOWN.md): rows under a root that enough of its signers signed, and whose word that is. */
import { AUTHORITY_DOMAIN, AuthorityRegisters } from './datalog-authority.js'
import { bytesToHex, hexToBytes, NO_STEP, type Path, type PrincipalId, sameStep, type StepName } from '@chronolog/canonical'
import type { StepRecord } from '@chronolog/authority'
import { MAX_SHOWN_ROWS, namesTwice, shownSigners, type ShownRow, type ShownRows } from '@chronolog/kernel'
import { type EarlyVote, inHistory, pathsOf, readRows, selfWordValues, ShownError, wordValues, type WordStart } from '@chronolog/state-tree/shown'
import { type OpenedEntry, readOpened } from './entry-log.js'
import type { AuthorityTree } from './authority-tree.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { CheckpointHints } from './log-session-checkpoint-format.js'
import type { DomainStates } from './log-session-states.js'
import type { BootCheckpoint, DomainLogGenesis, ShownWithKeys } from './log-session-types.js'
import { showGenesis } from './genesis-parts.js'
import { type KeyOf, wholeKeys } from './log-keys.js'
import type { SettledOutcomes } from './past-reads.js'
import { historyAt, type HistoryThere, itemPath, proveThrough, rowMissing } from './show-outcomes.js'
import { type LogSigners, rootNamed, showEntry, type ShownEntry, type ShownStep, signersOf, walkSteps } from './signed-root.js'

export interface ShowRowsAccess {
  readonly logId: string
  readonly keyOf: KeyOf
  readonly states: Pick<DomainStates, 'reading'>
  logGenesis(): Promise<DomainLogGenesis>
  /** The authority as this device knows it. */
  registers(): AuthorityRegisters
  /** Entries of the authority by their ids, whole. */
  authorityEntries(ids: ReadonlySet<string>): Promise<readonly OpenedEntry[]>
  /** The authority's tree, good until this is asked again. */
  treeOf(registers: AuthorityRegisters): AuthorityTree
  /** What came of each entry of a domain that is final here. Null where this device can't fold them again. */
  outcomes(domain: string): Promise<SettledOutcomes | null>
}
/** A row to be shown: what stands at `path` in the state, or in what came of an entry (docs/SHOWN.md §2). */
export type ShowRow = ShownRow | (ShownRow & { readonly entry: string })
/** What the votes stand for: a domain's state, or the authority's registers, from a checkpoint or as this device has them. */
export type SignedState = Pick<CheckpointHints, 'state' | 'authority'> & { readonly registers?: AuthorityRegisters }
export interface ShowRowsOptions {
  /** The name the reading domain has for this one. Left out: the log introduces itself. */
  readonly as?: string
  /** Sibling-domain shortcut (`of: ['self', domain]`): emits compact votes word without foreign genesis/steps. */
  readonly self?: boolean
  /** The last step of this log that the reader has seen. Left out: it knows the log's id and nothing else. */
  readonly from?: StepName
  /** In a private domain, that nothing stands somewhere shows the places of others. */
  readonly neighbours?: boolean
}

/** One step for somebody who sees nothing else of the authority, after the one that it went back over where one act was enough for that. */
async function stepsShown(session: ShowRowsAccess, registers: AuthorityRegisters, number: number): Promise<ShownStep[]> {
  const made = registers.signerSteps.get(String(number))
  if (made === undefined) throw new Error(`SHOW_STEP_MISSING:${number}`)
  return Promise.all([...(made.over === undefined ? [] : [made.over]), made].map(step => stepShown(session, registers, number, step)))
}
async function stepShown(session: ShowRowsAccess, registers: AuthorityRegisters, number: number, made: Pick<StepRecord, 'ask' | 'words'>): Promise<ShownStep> {
  const missing = () => new Error(`SHOW_STEP_MISSING:${number}`)
  const names = [made.ask, ...made.words], entries = new Map((await session.authorityEntries(new Set(names))).map(e => [bytesToHex(readOpened(session.logId, AUTHORITY_DOMAIN, e).id), e]))
  const [ask, ...words] = names.map((name): ShownEntry => {
    const entry = entries.get(name)
    if (entry === undefined) throw missing()
    return showEntry(entry, ['say/0'])
  })
  const kinds: Record<string, 'device' | 'keyring'> = {}
  for (const { part: [, , said] } of ask!.parts) for (const change of (said as { readonly changes: readonly object[] }).changes) {
    if ('admit' in change) kinds[change.admit as string] = registers.keyringScopes.has(change.admit as PrincipalId) ? 'keyring' : 'device'
  }
  return { ask: ask!, words, kinds }
}

/** Rows of `domain` for others. `checkpoint` is one of this log with the word of enough signers, `hints` what came beside it or what this device made it of. */
export async function showRows(session: ShowRowsAccess, { domain, votes }: { readonly domain: string; readonly votes: BootCheckpoint['votes'] | EarlyVote }, hints: SignedState, asked: readonly ShowRow[], { as, self = false, from = NO_STEP, neighbours = false }: ShowRowsOptions = {}): Promise<ShownWithKeys> {
  const named = rootNamed('vote' in votes ? [votes.vote] : votes), genesis = await session.logGenesis(), registers = session.registers(), last = registers.signers.step
  if (named === null) throw new Error('CHECKPOINT_VOTES_INVALID')
  if (!sameStep(named.under, last)) throw new Error('SHOW_STEP_OLD: these votes stand under an earlier step of the log')
  if (!self && as === undefined && from.number !== 0) throw new Error('SHOW_FROM: who does not know this log begins at its genesis')
  const settled = domain !== AUTHORITY_DOMAIN && hints.state?.root === named.stateRoot && asked.some(row => 'entry' in row || inHistory(row.path)) ? await session.outcomes(domain) : null
  const history = settled === null ? null : await historyAt(session.states, domain, hints.state!, settled)
  const rows = asked.map((row): ShownRow => {
    if (!('entry' in row)) { if (history === null && inHistory(row.path)) throw rowMissing(); return row }
    const at = history === null ? null : itemPath(history, row.entry)
    if (at === null) throw rowMissing()
    return { path: [...at, ...row.path], taker: row.taker }
  })
  if (namesTwice(rows.map(r => r.path))) throw new Error('SHOW_ROWS: a row is asked for twice')
  const root = hexToBytes(named.stateRoot)
  let word: unknown
  if (self) {
    if ('vote' in votes) throw new Error('SHOW_SELF_EARLY: sibling domain shown requires final votes')
    word = selfWordValues(votes)
  } else {
    const steps: ShownStep[] = []
    for (let n = from.number + 1; n <= last.number; n++) steps.push(...await stepsShown(session, registers, n))
    let at: LogSigners = signersOf(session.logId, registers), start: WordStart
    if (steps.length > 0) {
      at = signersOf(session.logId, AuthorityRegisters.initial(authorityGenesisOf(genesis)))
      for (let n = 1; n <= from.number; n++) at = walkSteps(at, await stepsShown(session, registers, n), session.keyOf, undefined, true)
    }
    if (from.number === 0) start = { genesis: showGenesis(genesis, 'start') }
    else {
      const made = registers.signerSteps.get(String(from.number))
      if (made?.hash !== from.hash) throw new Error('SHOW_FROM: this log did not take that step, or went back over it')
      start = { number: from.number, before: from.number === 1 ? NO_STEP.hash : registers.signerSteps.get(String(from.number - 1))!.hash, changes: made.changes }
    }
    word = wordValues(start, at, domain, steps, votes)
  }
  const shown: ShownRows[] = []
  if (!self && as === undefined && rows.length > MAX_SHOWN_ROWS) throw new Error(`SHOW_ROWS: a log that introduces itself shows ${MAX_SHOWN_ROWS} rows at a time`)
  // The word stands once. After it the reader's record holds the root
  for (let i = 0; i === 0 || i < rows.length; i += MAX_SHOWN_ROWS) {
    const some = rows.slice(i, i + MAX_SHOWN_ROWS)
    const of: ShownRows['of'] = self ? ['self', domain] : as ?? [hexToBytes(session.logId), domain]
    const part: ShownRows = { of, root, word: i === 0 || self ? word : null, rows: some, proof: some.length === 0 ? new Uint8Array() : await proofOf(session, domain, named.stateRoot, hints, some, neighbours, history) }
    // Whoever gets it would refuse it
    if (some.some(r => r.taker !== null || inHistory(r.path))) try { readRows(part, null) } catch (error) {
      if (error instanceof ShownError && error.code === 'shown:path') throw rowMissing()
      throw error
    }
    shown.push(part)
  }
  return { rows: shown, keys: wholeKeys(shownSigners(shown).map(bytesToHex), session.keyOf) }
}

async function proofOf(session: ShowRowsAccess, domain: string, root: string, { state, authority, registers = authority && AuthorityRegisters.fromRecord(authority.registers) }: SignedState, rows: readonly ShownRow[], neighbours: boolean, history: HistoryThere | null): Promise<Uint8Array> {
  const other = () => new Error('SHOW_STATE: this is not the state they signed'), paths = pathsOf(rows)
  // That a row has no member `ends` shows its other members, which are shown anyway. So what is refused without `neighbours` is said of the rows alone
  const taken = rows.some(r => r.taker !== null), plain = rows.map(r => r.path)
  if (domain !== AUTHORITY_DOMAIN) {
    if (state?.root !== root) throw other()
    return session.states.reading(domain, state, async tree => {
      const under = (paths: readonly Path[], neighbours: boolean) => tree.prove(state, paths, { neighbours })
      // The history itself is there, whoever looks into it
      const beside = plain.filter(path => !inHistory(path))
      if (taken && !neighbours && beside.length > 0) await under(beside, neighbours)
      return proveThrough(paths, paths => under(paths, neighbours || taken), history)
    }, true)
  }
  if (registers === undefined) throw other()
  const { tree } = session.treeOf(registers), record = (paths: readonly Path[], neighbours: boolean) => tree.record(tree => { for (const path of paths) tree.get(path) }, { neighbours })
  if (bytesToHex(tree.root) !== root) throw other()
  if (taken && !neighbours) record(plain, neighbours)
  return record(paths, neighbours || taken)
}
