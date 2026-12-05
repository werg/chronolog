import type { ContentAddressedStore } from '@chronolog/records'
import type { NativeBytesStore } from '@chronolog/records/native'

/** Remove access only after the actual strict native checkpoint commit, before application acceptance. */
export function suspendCheckpointAcceptance(store: NativeBytesStore, cas: ContentAddressedStore, proposal: string): { resume(): void; persisted(): boolean } {
  const batch = store.conditionalBatch.bind(store), get = cas.get.bind(cas)
  let blocked = false, armed = true, persisted = false
  cas.get = async (hash, partition, options) => blocked && hash === proposal ? null : get(hash, partition, options)
  store.conditionalBatch = async (condition, changes, options) => {
    const committed = await batch(condition, changes, options)
    if (committed && armed && condition.key.startsWith('chronolog-protocol:')) {
      const head = changes.find(change => change.key === condition.key)
      if (head?.value != null) {
        const record = JSON.parse(new TextDecoder().decode(head.value)) as {
          readonly record?: { readonly safety?: { readonly state?: { readonly native?: {
            readonly snapshot?: readonly number[]; readonly anchor?: { readonly checkpoint?: readonly number[] | null } | null
          } } } }
        }
        const native = record.record?.safety?.state?.native
        if ((native?.snapshot?.length ?? 0) > 0 || native?.anchor?.checkpoint != null) {
          blocked = true; armed = false; persisted = true
        }
      }
    }
    return committed
  }
  return { persisted: () => persisted, resume: () => { blocked = false; cas.get = get; store.conditionalBatch = batch } }
}
