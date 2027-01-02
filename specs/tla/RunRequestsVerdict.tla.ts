// Who decides a dispute over an execution claim: votes in every order, of everybody who might try, with the functions of
// packages/derivations/src/execution-rules.ts themselves. The log's own rule is the worst it could be: one voice passes it.
import { settles, voteRefusal } from '../../packages/derivations/src/execution-rules.js'

type Who = 'executor' | 'challenger' | 'stranger' | 'v1' | 'v2' | 'v3'
type Output = 'claimed' | 'other'

// TLA-ts takes only a `let` for a state variable, also where only its fields change
// eslint-disable-next-line prefer-const
let votes: Record<Who, Output | 'none'> = { executor: 'none', challenger: 'none', stranger: 'none', v1: 'none', v2: 'none', v3: 'none' }
let settled: Output | 'none' = 'none'

const one = (says: string, output: string) => (says === output ? 1 : 0)
const agree = (output: string) =>
  one(votes.executor, output) + one(votes.challenger, output) + one(votes.stranger, output) + one(votes.v1, output) + one(votes.v2, output) + one(votes.v3, output)

/** @noDeadlock */
export const vote = (who: Who, output: Output) => {
  if (settled !== 'none' || votes[who] !== 'none') return
  if (voteRefusal(who === 'executor' || who === 'challenger', who !== 'stranger') !== null) return
  votes[who] = output
  const voices = agree(output)
  if (settles(voices >= 1, voices)) settled = output
}

/** Neither party has a voice, and nobody who isn't a verifier. */
export const noPartyDecides = () => votes.executor === 'none' && votes.challenger === 'none' && votes.stranger === 'none'
/** No single key settles it. */
export const nobodyAlone = () => settled === 'none' || agree(settled) >= 2
