/**
 * Content that a private domain's programs wrote, for others who read the domain. Its state names it by its own hash, and nobody but the readers may have it, so
 * the service keeps each node sealed under another hash. The part of the state that names it leads to its copy (domain-tree.ts), and each copy to those below.
 */
import { utf8 } from '@chronolog/canonical'
import { aes256GcmOpenSync, aes256GcmSealSync, hkdfSha256 } from '@chronolog/crypto'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { decodeCasNode, hashCasNode, prepareCasNode, type CasNode, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import type { StateKey, StateNode } from './domain-tree.js'

const NONCE = new Uint8Array(12)
/** A key for each node: its hash names its content, so none ever seals two things. */
const nodeKey = (key: StateKey, hash: string): Uint8Array => hkdfSha256(key.seal, utf8(hash), utf8('content'), 32)

/** Sealed copies of all nodes under `roots`, those below first, and where each is. `known`: where one lies that was made under this key before. */
export async function sealContent(cas: ContentAddressedStore, key: StateKey, roots: readonly string[], known: (hash: string) => string | undefined): Promise<{ readonly places: Map<string, string>; readonly nodes: StateNode[] }> {
  const places = new Map<string, string>(), nodes: StateNode[] = []
  const placeOf = (hash: string): string | undefined => places.get(hash) ?? known(hash)
  const opened = new Map<string, { readonly encoded: Uint8Array; readonly links: readonly string[]; readonly partition: CasPartition }>()
  const way = [...roots]
  // A node comes after those it names
  while (way.length > 0) {
    const hash = way.at(-1)!
    const made = placeOf(hash)
    if (made !== undefined) { places.set(hash, made); way.pop(); continue }
    let node = opened.get(hash)
    if (node === undefined) {
      const open = await cas.getRaw(hash, 'public'), encoded = open ?? await cas.getRaw(hash, 'private')
      if (encoded === null) throw new Error(`CONTENT_MISSING:${hash}`)
      opened.set(hash, node = { encoded, links: decodeCasNode(encoded).links, partition: open === null ? 'private' : 'public' })
      const below = node.links.filter(link => placeOf(link) === undefined)
      if (below.length > 0) { way.push(...below); continue }
    }
    const links = node.links.map(link => placeOf(link)!)
    const bytes = aes256GcmSealSync(nodeKey(key, hash), NONCE, new Uint8Array(), encodeKernelCbor([node.encoded, links, node.partition]))
    const at = prepareCasNode(bytes, links).hash
    nodes.push({ hash: at, bytes, links })
    places.set(hash, at)
    opened.delete(hash)
    way.pop()
  }
  return { places, nodes }
}

/** The content `roots` (its own hash, and where it is sealed) with all that is below, into `cas`. `read` gives the sealed nodes, in the order asked. */
export async function openSealedContent(cas: ContentAddressedStore, key: StateKey, roots: readonly (readonly [string, string])[], read: (hashes: readonly string[]) => Promise<readonly CasNode[]>): Promise<number> {
  const seen = new Set<string>(), nodes: { hash: string; bytes: Uint8Array; partition: CasPartition }[] = []
  for (let next = [...roots]; next.length > 0;) {
    const wanted = next.filter(([hash]) => !seen.has(hash) && seen.add(hash))
    next = []
    const sealed = wanted.length === 0 ? [] : await read(wanted.map(([, at]) => at))
    for (const [i, [hash]] of wanted.entries()) {
      const [encoded, links, partition] = decodeKernelCbor(aes256GcmOpenSync(nodeKey(key, hash), NONCE, new Uint8Array(), sealed[i]!.bytes)) as [Uint8Array, string[], CasPartition]
      if (hashCasNode(encoded) !== hash) throw new Error(`CONTENT_INVALID:${hash}`)
      nodes.push({ hash, bytes: encoded, partition })
      const names = decodeCasNode(encoded).links
      for (const [j, link] of names.entries()) if (typeof links[j] === 'string' && await cas.getRaw(link) === null) next.push([link, links[j]])
    }
  }
  // The ones below first: a node that is there has all it names
  await cas.putManyVerified(nodes.reverse())
  return nodes.length
}

