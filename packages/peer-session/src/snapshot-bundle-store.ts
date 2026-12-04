import type { BytesStore, ContentAddressedStore } from '@chronolog/records'
import { replaceOwnedRecord } from './cas-ownership.js'

/** Retain the original signed bundle while its state depends on provisional or conditional trust. */
export class StoredSnapshotBundle {
  #stored = false
  #writes: Promise<void> = Promise.resolve()

  constructor(readonly store: BytesStore, readonly key: string, readonly cas: ContentAddressedStore) {}

  restaged(): void { this.#stored = true }
  get writes(): Promise<void> { return this.#writes }

  save(bytes: Uint8Array | null, roots: Iterable<string> = []): void {
    if (bytes === null && !this.#stored) return
    this.#stored = bytes !== null
    const value = bytes?.slice() ?? null
    const retained = [...roots]
    this.#writes = this.#writes.then(async () => {
      await replaceOwnedRecord({ cas: this.cas, store: this.store, key: this.key,
        expected: await this.store.get(this.key), writes: [{ key: this.key, value }], roots: value === null ? [] : retained })
    }).catch(() => undefined)
  }
}
