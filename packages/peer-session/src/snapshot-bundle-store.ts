import type { BytesStore } from '@chronolog/records'

/** Retain the original signed bundle while its state depends on provisional or conditional trust. */
export class StoredSnapshotBundle {
  #stored = false
  #writes: Promise<void> = Promise.resolve()

  constructor(readonly store: BytesStore, readonly key: string) {}

  restaged(): void { this.#stored = true }
  get writes(): Promise<void> { return this.#writes }

  save(bytes: Uint8Array | null): void {
    if (bytes === null && !this.#stored) return
    this.#stored = bytes !== null
    const value = bytes?.slice() ?? null
    this.#writes = this.#writes.then(async () => {
      if (value !== null) await this.store.put(this.key, value, { durability: 'relaxed' })
      else if (this.store.delete !== undefined) await this.store.delete(this.key, { durability: 'relaxed' })
      else await this.store.put(this.key, new Uint8Array(0), { durability: 'relaxed' })
    }).catch(() => undefined)
  }
}
