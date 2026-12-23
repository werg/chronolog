/**
 * A right somebody shows by name to another log, a page or a Space (docs/AUTHORITY_MODEL.md §2.10): two rows of
 * the log's authority under a root the asker knows from a signed point, and the device's own signature over
 * what it is for. Whoever is shown it learns the device's key, the seat's number and the one cohort.
 */
import { principalIdSync } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { scopeOf, useOf, type Use } from '@chronolog/state-tree'
import { checkRight, type HeldRight, type ShownRight } from '@chronolog/state-tree/rights'
import type { LogPrincipalIdentity } from './log-session-identity.js'

export interface NamedRight extends ShownRight {
  /** The device's public key and its signature over what the right is shown for. */
  readonly device: Uint8Array
  readonly signature: Uint8Array
}

const CONTEXT = new TextEncoder().encode('chronolog/shown-right/v1:')
function message(log: string, use: Use): Uint8Array {
  const out = new Uint8Array(CONTEXT.length + 64)
  out.set(CONTEXT)
  out.set(scopeOf({ log, asker: use.asker, question: use.question }), CONTEXT.length)
  out.set(useOf(use), CONTEXT.length + 32)
  return out
}

export const signRight = (log: string, use: Use, right: ShownRight, device: Pick<LogPrincipalIdentity, 'publicKey' | 'signingSeed'>): NamedRight =>
  ({ ...right, device: device.publicKey, signature: signMLDSA65Sync(device.signingSeed, message(log, use)) })

/**
 * Until when whoever shows `right` has what the audience `use.question` of `log` asks for, or null: not at `at`,
 * or the device did not sign this use. `root` is of that log's authority, from a point the asker took from the
 * log's signers; the asker makes `use` from its own question and connection. Throws a `WitnessError` for rows
 * that are not under the root.
 */
export function checkNamedRight(root: Uint8Array, ask: { readonly log: string; readonly use: Use; readonly at: number }, right: NamedRight): HeldRight | null {
  if (!verifyMLDSA65Sync(right.device, message(ask.log, ask.use), right.signature)) return null
  return checkRight(root, { audience: ask.use.question, device: principalIdSync(right.device), at: ask.at }, right)
}
