import { sha256Sync } from '@chronolog/canonical'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session-identity.js'

const KEYS = new WeakMap<Uint8Array, LogPrincipalIdentity>()

/** The key `device` orders with: its own beside its identity, and the same one each time (a device that comes back). */
export function orderingKeyOf(device: Pick<LogPrincipalIdentity, 'signingSeed'>): LogPrincipalIdentity {
  let key = KEYS.get(device.signingSeed)
  if (key === undefined) KEYS.set(device.signingSeed, key = createLogIdentity({ signingSeed: sha256Sync(device.signingSeed) }))
  return key
}
