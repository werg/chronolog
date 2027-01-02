import { NO_STEP } from '@chronolog/canonical'
import type { FinalitySegment } from './authority-registers.js'
import type { DomainDecisions, HeldFact, NamedEnd } from './log-anchors.js'
import { type Settled, withSettled } from './log-session-members.js'
import type { VerifierBinding } from './log-session-types.js'

/** No verifier: nothing is final from where it starts. */
export const NO_VERIFIER: VerifierBinding = Object.freeze({ verifier: 'anchor-quorum', policy: 'none' })
/** Where a step has a domain go on, and the votes that decide up to there. */
export interface EndSaid extends NamedEnd { readonly votes: readonly string[] }
export const endsIn = (bindings: readonly FinalitySegment[]): readonly EndSaid[] => bindings.flatMap(({ from, goesOn }) => (goesOn === undefined ? [] : [{ throughMs: from - 1, ...goesOn }]))
export const nameOfEnd = (instance: string, { throughMs, atMs, votes }: EndSaid): string => [instance, throughMs, atMs, ...votes].join('\0')
/** Those that go for any time: two can begin at once where a step goes on from where another did. */
export const lasting = (bindings: readonly FinalitySegment[]): readonly FinalitySegment[] => bindings.filter((b, i) => bindings[i + 1]?.from !== b.from)
/** The bindings of the time that is over at `end`. */
export const upTo = (bindings: readonly FinalitySegment[], { throughMs }: NamedEnd): readonly FinalitySegment[] => [...bindings.filter(b => b.from <= throughMs), { from: throughMs + 1, verifier: NO_VERIFIER, by: { step: NO_STEP } }]
export const laterOf = (a: Settled | null, b: Settled | null): Settled | null =>
  a === null || b === null ? a ?? b : { throughMs: Math.max(a.throughMs, b.throughMs), of: fact => (fact.t <= a.throughMs ? a : b).of(fact) }
/** What stands while the votes that a step names are missing or don't reach the time it names: nothing after `settled` is decided. */
export const openAfter = (settled: Settled | null, facts: readonly HeldFact[]): DomainDecisions => {
  const open: DomainDecisions = { decisions: new Map(), finalThroughMs: null, waitingOn: [] }
  return settled === null ? open : withSettled(open, settled, facts.filter(f => f.t <= settled.throughMs))
}
export const refusedIn = ({ decisions }: DomainDecisions): ReadonlySet<string> => new Set([...decisions].flatMap(([id, d]) => (d === 'refused' ? [id] : [])))
