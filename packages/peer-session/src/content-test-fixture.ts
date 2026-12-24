import { ApplicationContent, type ContentAuthority } from './content.js'
import { createSigningIdentity } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { epochKeyCommitment } from '@chronolog/crypto'
import { generateEpochKey } from './log-session-identity.js'

export async function contentFixture(count = 2) {
  const fixture = {
    identities: await Promise.all(Array.from({ length: count }, () => createSigningIdentity())),
    stores: Array.from({ length: count }, () => new MemoryBytesStore()),
    applicationId: 'aa'.repeat(32),
    epochKey: generateEpochKey(),
  }
  const named = epochKeyCommitment(fixture.epochKey)
  const readers = new Set(fixture.identities.map(i => i.publicKey))
  const authorities: ContentAuthority[] = fixture.identities.map(() => ({
    applicationId: fixture.applicationId,
    isReader: (pk: string) => readers.has(pk),
    currentEpoch: () => named,
    epochKey: (epoch: string) => (epoch === named ? fixture.epochKey : null),
  }))
  const contents = fixture.stores.map((store, index) => new ApplicationContent({
    store,
    authority: authorities[index]!,
    identity: fixture.identities[index]!,
    storageId: `storage-${index}`,
  }))
  return {
    ...fixture,
    readers,
    authorities,
    contents,
    reopen: (index: number) => new ApplicationContent({
      store: fixture.stores[index]!,
      authority: authorities[index]!,
      identity: fixture.identities[index]!,
      storageId: `storage-${index}`,
    }),
    close: () => Promise.all(contents.map(content => content.close())),
  }
}

export function deferred<T>() {
  let resolve!: (value: T) => void, reject!: (error: unknown) => void
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no })
  return { promise, resolve, reject }
}

export function payload(size: number): Uint8Array {
  return Uint8Array.from({ length: size }, (_, index) => index % 251)
}
