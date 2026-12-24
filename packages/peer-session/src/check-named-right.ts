/** For whoever is shown a right (`shown-rights.ts`): another log, a page or a Space. */
import { principalIdSync } from '@chronolog/canonical'
import { verifyMLDSA65Sync } from '@chronolog/crypto'
import type { Use } from '@chronolog/state-tree'
import { checkRight, type HeldRight } from '@chronolog/state-tree/rights'
import { rightMessage, type NamedRight } from './shown-rights.js'

/**
 * Until when whoever shows `right` has what the audience `use.question` of `log` asks for, or null: not at `at`,
 * or the device did not sign this use. `root` is of that log's authority, from a point the asker took from the
 * log's signers; the asker makes `use` from its own question and connection. Throws a `WitnessError` for rows
 * that are not under the root.
 */
export function checkNamedRight(root: Uint8Array, ask: { readonly log: string; readonly use: Use; readonly at: number }, right: NamedRight): HeldRight | null {
  if (!verifyMLDSA65Sync(right.device, rightMessage(ask.log, ask.use), right.signature)) return null
  return checkRight(root, { audience: ask.use.question, device: principalIdSync(right.device), at: ask.at }, right)
}
