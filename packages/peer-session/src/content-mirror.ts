import { decodeCasNode } from '@chronolog/records'
import { createCasMirrorClient } from './cas-mirror.js'
import { decodeContentManifest, type ContentManifest, type ContentReference, type ContentSource } from './content.js'

/**
 * A `session.content` source over untrusted HTTP CAS mirrors (`casMirrors`): a private content
 * object's `chronolog-enc-blob/v1` manifest and ciphertext chunks are public-partition CAS nodes,
 * so a mirror can hold and serve them without the key (a host keeping a group's private release,
 * for example). Every node is verified by its hash (`createCasMirrorClient`), the manifest against
 * the reference and every chunk against the manifest by the content layer, which decrypts.
 */
export function casMirrorContentSource(mirrors: readonly string[]): ContentSource {
  const clients = mirrors.map(url => createCasMirrorClient(url))
  const manifests = new Map<string, ContentManifest>()
  const node = async (hash: string): Promise<Uint8Array | null> => {
    for (const client of clients) {
      try {
        const found = await client.fetchNode(hash)
        if (found !== null) return decodeCasNode(found.bytes).bytes
      } catch { /* next mirror */ }
    }
    return null
  }
  const manifest = async (reference: ContentReference): Promise<ContentManifest | null> => {
    const known = manifests.get(reference.id)
    if (known !== undefined) return known
    const bytes = await node(reference.id)
    if (bytes === null) return null
    const decoded = decodeContentManifest(bytes)
    if (manifests.size >= 64) manifests.delete(manifests.keys().next().value!)
    manifests.set(reference.id, decoded)
    return decoded
  }
  return {
    manifest,
    async chunk(reference, index) {
      const m = await manifest(reference)
      const descriptor = m?.chunks[index]
      return descriptor === undefined ? null : node(descriptor.hash)
    },
  }
}
