/**
 * A right somebody shows by name to another log, a page or a Space (docs/AUTHORITY_MODEL.md §2.10): two rows of
 * the log's authority under a root the asker knows from a signed point, and the device's own signature over
 * what it is for. Whoever is shown it learns the device's key, the seat's number and the one cohort, and checks it with `checkNamedRight`.
 */
import { signMLDSA65Sync } from '@chronolog/crypto'
import { scopeOf, useOf, type Use } from '@chronolog/state-tree'
import type { ShownRight } from '@chronolog/state-tree/rights'
import type { LogPrincipalIdentity } from './log-session-identity.js'

export interface NamedRight extends ShownRight {
  /** The device's public key and its signature over what the right is shown for. */
  readonly device: Uint8Array
  readonly signature: Uint8Array
}

const CONTEXT = new TextEncoder().encode('chronolog/shown-right/v1:')
/** What the device signs. */
export function rightMessage(log: string, use: Use): Uint8Array {
  const out = new Uint8Array(CONTEXT.length + 64)
  out.set(CONTEXT)
  out.set(scopeOf({ log, asker: use.asker, question: use.question }), CONTEXT.length)
  out.set(useOf(use), CONTEXT.length + 32)
  return out
}

export const signRight = (log: string, use: Use, right: ShownRight, device: Pick<LogPrincipalIdentity, 'publicKey' | 'signingSeed'>): NamedRight =>
  ({ ...right, device: device.publicKey, signature: signMLDSA65Sync(device.signingSeed, rightMessage(log, use)) })
