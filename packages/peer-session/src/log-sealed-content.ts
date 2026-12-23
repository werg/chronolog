/**
 * Content that a private domain's programs wrote, for others who read the domain. Its state names it by its own hash, and nobody but the readers may have it, so
 * the service keeps each node sealed under another hash. The part of the state that names it leads to its copy (domain-tree.ts), and each copy to those below.
 * The nodes of batch programs' topics are sealed in the same way (topic-nodes.ts).
 */
import { sha256Sync, utf8 } from '@chronolog/canonical'
import { aes256GcmOpenSync, aes256GcmSealSync, hkdfSha256, throwHostFault } from '@chronolog/crypto'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { CasMissingNodeError, decodeCasNode, hashCasNode, prepareCasNode, type CasNode, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import type { StateKey, StateNode } from './domain-tree.js'

const NONCE = new Uint8Array(12)
const EPOCH = 4, HEAD = EPOCH + 32
const keyBy = (key: StateKey, tag: Uint8Array): Uint8Array => hkdfSha256(key.seal, tag, utf8('sealed'), 32)

/**
 * `body` for the readers of a private domain alone:
 *
 *     the epoch of the key (4, the lower byte first) ‖ a tag (32) ‖ the body under AES-256-GCM
 *
 * The tag follows from the key and the body, and what the body is sealed with from the tag. So nothing ever seals two bodies, and the same one is the same on every
 * device. Whoever holds the group's keys can open it by itself, also after a new epoch.
 */
export function sealBody(key: StateKey, body: Uint8Array): Uint8Array {
  const tag = hkdfSha256(key.seal, sha256Sync(body), utf8('tag'), 32), sealed = aes256GcmSealSync(keyBy(key, tag), NONCE, new Uint8Array(), body), out = new Uint8Array(HEAD + sealed.length)
  new DataView(out.buffer).setUint32(0, key.epoch, true)
  out.set(tag, EPOCH)
  out.set(sealed, HEAD)
  return out
}
/** The epoch that something sealed names. */
export const sealedEpoch = (bytes: Uint8Array): number => bytes.length < HEAD ? 0 : new DataView(bytes.buffer, bytes.byteOffset).getUint32(0, true)
/** Throws if it isn't sealed under `key`. */
export const openBody = (key: StateKey, bytes: Uint8Array): Uint8Array => aes256GcmOpenSync(keyBy(key, bytes.subarray(EPOCH, HEAD)), NONCE, new Uint8Array(), bytes.subarray(HEAD))

/** Sealed copies of all nodes under `roots`, those below first, and where each is. `known`: where one lies that was made before. */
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
    const bytes = sealBody(key, encodeKernelCbor([node.encoded, links, node.partition]))
    const at = prepareCasNode(bytes, links).hash
    nodes.push({ hash: at, bytes, links })
    places.set(hash, at)
    opened.delete(hash)
    way.pop()
  }
  return { places, nodes }
}

/** The content `roots` (its own hash, and where it is sealed) with all that is below, into `cas`. `read` gives the sealed nodes, in the order asked. */
export async function openSealedContent(cas: ContentAddressedStore, keyOf: (epoch: number) => StateKey, roots: readonly (readonly [string, string])[], read: (hashes: readonly string[]) => Promise<readonly CasNode[]>): Promise<number> {
  const seen = new Set<string>(), nodes: { hash: string; bytes: Uint8Array; partition: CasPartition }[] = []
  for (let next = [...roots]; next.length > 0;) {
    const wanted = next.filter(([hash]) => !seen.has(hash) && seen.add(hash))
    next = []
    const sealed = wanted.length === 0 ? [] : await read(wanted.map(([, at]) => at))
    for (const [i, [hash]] of wanted.entries()) {
      const [encoded, links, partition] = decodeKernelCbor(openBody(keyOf(sealedEpoch(sealed[i]!.bytes)), sealed[i]!.bytes)) as [Uint8Array, string[], CasPartition]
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

/**
 * What a fact of a private domain declares as `id`: the hash of the content that lies sealed there, with all of it opened into `cas`. Or `id` itself, if that is no
 * copy for the readers, or something in it isn't what it says. That follows from what `id` leads to alone, which `cas` holds already, so all readers find the same.
 * `keyOf`: null for an epoch that wasn't yet.
 */
export async function openDeclared(cas: ContentAddressedStore, keyOf: (epoch: number) => StateKey | null, id: string): Promise<string> {
  const nodes: { hash: string; bytes: Uint8Array; partition: CasPartition }[] = [], seen = new Set<string>()
  let own: string | null = null
  for (const way: { readonly at: string; readonly name: string | null }[] = [{ at: id, name: null }]; way.length > 0;) {
    const { at, name } = way.pop()!, copy = await cas.get(at, 'public')
    if (copy === null) throw new CasMissingNodeError(at, 'public')
    const key = keyOf(sealedEpoch(copy.bytes))
    if (key === null) return id
    try {
      const [bytes, places, partition] = decodeKernelCbor(openBody(key, copy.bytes)) as [Uint8Array, string[], CasPartition], hash = hashCasNode(bytes), names = decodeCasNode(bytes).links
      if (name !== null && name !== hash || names.length !== places.length || places.some(place => !copy.links.includes(place)) || partition !== 'public' && partition !== 'private') return id
      own ??= hash
      if (seen.has(at)) continue
      seen.add(at)
      nodes.push({ hash, bytes, partition })
      names.forEach((link, i) => { way.push({ at: places[i]!, name: link }) })
    } catch (error) { throwHostFault(error); return id }
  }
  await cas.putManyVerified(nodes.reverse())
  return own!
}
