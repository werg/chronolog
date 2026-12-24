import { askNow, letsIn, type OwnerKeys, type SignerChange, type SignerList, type Signers, type SignersState } from '@chronolog/authority'
import { NO_STEP, principalOf, type PrincipalId, type StepName } from '@chronolog/canonical'
import type { AuthorityAssertion, AuthorityRegisters } from './datalog-authority.js'
import type { AuthorityFactResult } from './log-session-types.js'
import type { Approver } from './log-approver.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'

/** Something asked for, or being asked for, of who signs for the log (docs/AUTHORITY_MODEL.md §2.11). */
export interface SignersWaiting {
  /** The fact that asked: what `answerSigners` takes. */
  readonly ask: string
  readonly by: PrincipalId
  readonly changes: readonly SignerChange[]
  /** The owner's keys that said yes, and who did. */
  readonly keys: OwnerKeys
  readonly yes: readonly PrincipalId[]
  /** From when it holds if nobody stops it (ms). Null: more keys have to say yes first. */
  readonly dueMs: number | null
  /** The step it is to take the place of, where it isn't to be the next one. */
  readonly insteadOf?: StepName
}

/** What became of a change of who signs: the step it made, or from when it holds if nobody stops it (null: more keys have to say yes first). */
export interface SignersAnswer { readonly ask: string; readonly step: StepName | null; readonly dueMs: number | null }

export interface WhoSigns extends Signers { readonly lists: ReadonlyMap<string, SignerList> }

const stateOf = (regs: AuthorityRegisters): SignersState => ({ signers: regs.signers, lists: regs.signerLists, ended: regs.signersEnded, steps: regs.signerSteps, asks: regs.signersAsks, before: regs.signersBefore })

export function signersWaiting(regs: AuthorityRegisters): SignersWaiting[] {
  const state = stateOf(regs), next = (after: number): string => String(after + 1)
  return [...state.asks].sort(([, a], [, b]) => a.at - b.at).map(([ask, a]) => {
    const { keys, dueMs } = askNow(state, a), taken = a.after === state.signers.step.number ? undefined : { number: a.after + 1, hash: state.steps.get(next(a.after))!.hash }
    return { ask, by: principalOf(a.author), changes: a.changes, keys, yes: Object.keys(a.yes).map(principalOf), dueMs, ...(taken !== undefined ? { insteadOf: taken } : {}) }
  })
}

/** A key of the owner: one this device holds, or a passkey in the approval window. */
export type OwnersKey = LogPrincipalIdentity | Approver

/** What asks and answers go through: the state this device has, and facts signed by a key of the owner. */
export interface SignersDesk {
  regs(): AuthorityRegisters
  submitAs(author: OwnersKey, assertions: readonly AuthorityAssertion[]): Promise<AuthorityFactResult>
}

async function said(desk: SignersDesk, by: OwnersKey, assertion: AuthorityAssertion): Promise<string> {
  const res = await desk.submitAs(by, [assertion])
  if (!res.ok) throw Object.assign(new Error(`${res.code}: ${'reason' in res ? String(res.reason) : ''}`), { code: res.code })
  return res.entry.id
}

/** What became of what `ask` asked. */
export function cameOf(desk: SignersDesk, ask: string): SignersAnswer {
  const state = stateOf(desk.regs()), made = [...state.steps].find(([, s]) => s.ask === ask), waits = state.asks.get(ask)
  return { ask, step: made === undefined ? null : { number: Number(made[0]), hash: made[1].hash }, dueMs: made?.[1].at ?? (waits === undefined ? null : askNow(state, waits).dueMs) }
}

/** Ask for `changes` with the first of `by`, and say yes with the others. `insteadOf`: the step it is to take the place of; it needs more keys than that one had. */
export async function changeSigners(desk: SignersDesk, changes: readonly SignerChange[], by: readonly OwnersKey[], insteadOf?: StepName): Promise<SignersAnswer> {
  const [first, ...others] = by, { signers, signersBefore } = desk.regs()
  if (first === undefined) throw Object.assign(new Error('SIGNERS_UNAUTHORIZED: a key of the owner asks for it'), { code: 'SIGNERS_UNAUTHORIZED' })
  return answerWith(desk, await said(desk, first, asksFor(changes, insteadOf === undefined ? signers.step : (signersBefore.get(String(insteadOf.number))?.signers.step ?? NO_STEP))), others)
}

/** The statement that asks for `changes` after this step. */
export const asksFor = (changes: readonly SignerChange[], { number, hash }: StepName): AuthorityAssertion => ({ relation: 'signers_ask', changes, step: { number, hash } })
/** The one that says yes, or no, to what waits. */
export const answers = (regs: AuthorityRegisters, ask: string, no = false): AuthorityAssertion =>
  ({ relation: 'signers_say', ask, word: no ? { no: true } : { yes: {} }, step: askNow(stateOf(regs), regs.signersAsks.get(ask)!).step })

/** Say yes, or no, to something asked for, with each of `by` until it is settled. */
export async function answerWith(desk: SignersDesk, ask: string, by: readonly OwnersKey[], no = false): Promise<SignersAnswer> {
  for (const key of by) {
    const regs = desk.regs(), waits = regs.signersAsks.get(ask)
    if (waits === undefined) break
    if (!no && 'id' in key && key.id in waits.yes) continue
    await said(desk, key, answers(regs, ask, no))
  }
  return cameOf(desk, ask)
}

/** Whether a key is on any list, or one of the devices, or the one that it handed on its place to is. */
export const signsHere = (regs: AuthorityRegisters, id: string): boolean => id in regs.signers.handed || id in regs.signers.devices || [...regs.signerLists.values()].some(l => id in l.signers)

/** What lets `id` in where this log's devices sign. */
export const letIn = (regs: AuthorityRegisters, id: string): SignerChange => letsIn(stateOf(regs), id, regs.keyringScopes.has(principalOf(id)))

/** The fact that asked for just these changes after the step in force, or null: a second key says yes to it and does not ask again. */
export function askedFor(regs: AuthorityRegisters, changes: readonly SignerChange[]): string | null {
  const wanted = plain(changes)
  return [...regs.signersAsks].find(([, a]) => a.after === regs.signers.step.number && plain(a.changes) === wanted)?.[0] ?? null
}

/** Changes as one text, whatever order their fields came in. */
const plain = (value: unknown): string => JSON.stringify(value, (_, v: unknown) => (v !== null && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v))
