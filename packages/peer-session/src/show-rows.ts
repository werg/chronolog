/** What a log shows of itself to another one, to a page or to Postgres (docs/SHOWN.md): rows under a root that enough of its signers signed, and whose word that is. */
import { AUTHORITY_DOMAIN, AuthorityRegisters } from './datalog-authority.js'
import { bytesToHex, hexToBytes, NO_STEP, type Path, type PrincipalId, sameStep, type StepName } from '@chronolog/canonical'
import { shownSigners, type ShownRow, type ShownRows } from '@chronolog/kernel'
import { pathsOf, wordValues, type WordStart } from '@chronolog/state-tree/shown'
import { type OpenedEntry, readOpened } from './entry-log.js'
import { AuthorityRoots } from './authority-roots.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { CheckpointHints } from './log-session-checkpoint-format.js'
import type { DomainStates } from './log-session-states.js'
import type { BootCheckpoint, DomainLogGenesis, ShownWithKeys } from './log-session-types.js'
import { showGenesis } from './genesis-parts.js'
import { type KeyOf, wholeKeys } from './log-keys.js'
import { type LogSigners, rootNamed, showEntry, type ShownEntry, type ShownStep, signersOf, walkSteps } from './signed-root.js'

export interface ShowRowsAccess {
  readonly logId: string
  readonly keyOf: KeyOf
  readonly states: DomainStates
  logGenesis(): Promise<DomainLogGenesis>
  /** The authority as this device knows it. */
  registers(): AuthorityRegisters
  /** Entries of the authority by their ids, whole. */
  authorityEntries(ids: ReadonlySet<string>): Promise<readonly OpenedEntry[]>
}
export interface ShowRowsOptions {
  /** The name the reading domain has for this one. Left out: the log introduces itself. */
  readonly as?: string
  /** The last step of this log that the reader has seen. Left out: it knows the log's id and nothing else. */
  readonly from?: StepName
  /** In a private domain, that nothing stands somewhere shows the places of others. */
  readonly neighbours?: boolean
}

/** One step for somebody who sees nothing else of the authority. */
async function stepShown(session: ShowRowsAccess, registers: AuthorityRegisters, number: number): Promise<ShownStep> {
  const made = registers.signerSteps.get(String(number)), missing = () => new Error(`SHOW_STEP_MISSING:${number}`)
  if (made === undefined) throw missing()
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
export async function showRows(session: ShowRowsAccess, { domain, votes }: Pick<BootCheckpoint, 'domain' | 'votes'>, hints: Pick<CheckpointHints, 'state' | 'authority'>, rows: readonly ShownRow[], { as, from = NO_STEP, neighbours = false }: ShowRowsOptions = {}): Promise<ShownWithKeys> {
  const named = rootNamed(votes), genesis = await session.logGenesis(), registers = session.registers(), last = registers.signers.step
  if (named === null) throw new Error('CHECKPOINT_VOTES_INVALID')
  if (!sameStep(named.under, last)) throw new Error('SHOW_STEP_OLD: these votes stand under an earlier step of the log')
  if (as === undefined && from.number !== 0) throw new Error('SHOW_FROM: who does not know this log begins at its genesis')
  const steps: ShownStep[] = []
  for (let n = from.number + 1; n <= last.number; n++) steps.push(await stepShown(session, registers, n))
  let at: LogSigners = signersOf(session.logId, registers), start: WordStart
  if (steps.length > 0) {
    at = signersOf(session.logId, AuthorityRegisters.initial(authorityGenesisOf(genesis)))
    for (let n = 1; n <= from.number; n++) at = walkSteps(at, [await stepShown(session, registers, n)], session.keyOf)
  }
  if (from.number === 0) start = { genesis: showGenesis(genesis, 'start') }
  else {
    const made = registers.signerSteps.get(String(from.number))
    if (made?.hash !== from.hash) throw new Error('SHOW_FROM: this log did not take that step, or went back over it')
    start = { number: from.number, before: from.number === 1 ? NO_STEP.hash : registers.signerSteps.get(String(from.number - 1))!.hash, changes: made.changes }
  }
  const root = hexToBytes(named.stateRoot)
  const shown: ShownRows = {
    of: as ?? [hexToBytes(session.logId), domain], root, word: wordValues(start, at, domain, steps, votes), rows,
    proof: rows.length === 0 ? new Uint8Array() : await proofOf(session, domain, named.stateRoot, hints, rows, neighbours),
  }
  return { rows: [shown], keys: wholeKeys(shownSigners([shown]).map(bytesToHex), session.keyOf) }
}

async function proofOf(session: ShowRowsAccess, domain: string, root: string, { state, authority }: Pick<CheckpointHints, 'state' | 'authority'>, rows: readonly ShownRow[], neighbours: boolean): Promise<Uint8Array> {
  const other = () => new Error('SHOW_STATE: this is not the state they signed'), paths = pathsOf(rows)
  // That a row has no member `ends` shows its other members, which are shown anyway. So what is refused without `neighbours` is said of the rows alone
  const taken = rows.some(r => r.taker !== null), plain = rows.map(r => r.path)
  if (domain !== AUTHORITY_DOMAIN) {
    if (state?.root !== root) throw other()
    return session.states.reading(domain, state, async tree => {
      if (taken && !neighbours) await tree.prove(state, plain, { neighbours })
      return tree.prove(state, paths, { neighbours: neighbours || taken })
    }, true)
  }
  const roots = new AuthorityRoots(), registers = authority === undefined ? null : AuthorityRegisters.fromRecord(authority.registers)
  try {
    if (registers === null || roots.rootOf(registers) !== root) throw other()
    const { tree } = roots.treeOf(registers), record = (paths: readonly Path[], neighbours: boolean) => tree.record(tree => { for (const path of paths) tree.get(path) }, { neighbours })
    if (taken && !neighbours) record(plain, neighbours)
    return record(paths, neighbours || taken)
  } finally { roots.close() }
}
