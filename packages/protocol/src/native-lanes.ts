import { bytesToHex } from './bytes.js'
import { genesisLogId, type LogGenesis, type OperationCore } from './v2.js'
import { AUTHORITY_TOPIC, normalizeNativeAuthorityPolicy } from './native-authority.js'
import { nativeOutboxOperationIds } from './outbox.js'

/** Immutable protocol lanes cannot be hidden by ordinary history admission. */
export function nativeOperationIds(genesis: LogGenesis, inputs: readonly { readonly core: OperationCore; readonly opId: Uint8Array }[]): ReadonlySet<string> {
  const ids = new Set(nativeOutboxOperationIds(genesis, inputs))
  if (genesis.initialTopics[AUTHORITY_TOPIC] === undefined) return ids
  normalizeNativeAuthorityPolicy(genesis.initialTopics[AUTHORITY_TOPIC])
  const source = bytesToHex(genesisLogId(genesis))
  for (const {core, opId} of inputs) if (bytesToHex(core.logId) === source && core.visibility === 'public' && core.updates.some(u => u.topic === AUTHORITY_TOPIC)) ids.add(bytesToHex(opId))
  return ids
}
