/**
 * The content of private domains on one device: finding where it lies sealed (`ContentPlaces`), opening it, and sealing what is new. A page without a private
 * domain never loads this.
 */
import { throwHostFault } from '@chronolog/crypto'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { decodeCasNode, hashCasNode, prepareCasNode, type CasNode, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { lookUp } from './content-map.js'
import type { StateKey, StateNode } from './domain-tree.js'
import { openBody, sealBody, sealedEpoch } from './log-sealed-content.js'
import type { ContentAccess, DomainStates } from './log-session-states.js'

export type Copies = { readonly places: Map<string, string>; readonly nodes: StateNode[] }
/** Sealed copies of all nodes under `roots`, those below first, and where each is. `known`: where one lies that anybody has already, its own hash if it is open. Null once the copies hold more than `most` bytes. */
export async function sealContent(cas: ContentAddressedStore, key: StateKey, roots: readonly string[], known: (hash: string) => Promise<string | undefined>): Promise<Copies>
export async function sealContent(cas: ContentAddressedStore, key: StateKey, roots: readonly string[], known: (hash: string) => Promise<string | undefined>, most: number): Promise<Copies | null>
export async function sealContent(cas: ContentAddressedStore, key: StateKey, roots: readonly string[], known: (hash: string) => Promise<string | undefined>, most = Infinity): Promise<Copies | null> {
  let size = 0
  const places = new Map<string, string>(), nodes: StateNode[] = []
  const opened = new Map<string, { readonly encoded: Uint8Array; readonly links: readonly string[]; readonly partition: CasPartition }>()
  const way = [...roots]
  // A node comes after those it names
  while (way.length > 0) {
    const hash = way.at(-1)!
    if (places.has(hash)) { way.pop(); continue }
    let node = opened.get(hash)
    if (node === undefined) {
      const at = await known(hash)
      if (at !== undefined) { places.set(hash, at); way.pop(); continue }
      const open = await cas.getRaw(hash, 'public'), encoded = open ?? await cas.getRaw(hash, 'private')
      if (encoded === null) throw new Error(`CONTENT_MISSING:${hash}`)
      if ((size += encoded.length) > most) return null
      opened.set(hash, node = { encoded, links: decodeCasNode(encoded).links, partition: open === null ? 'private' : 'public' })
      const below = node.links.filter(link => !places.has(link))
      if (below.length > 0) { way.push(...below); continue }
    }
    const links = node.links.map(link => places.get(link)!)
    const bytes = sealBody(key, encodeKernelCbor([node.encoded, links, node.partition]))
    const at = prepareCasNode(bytes, links).hash
    nodes.push({ hash: at, bytes, links })
    places.set(hash, at)
    opened.delete(hash)
    way.pop()
  }
  return { places, nodes }
}

/** A sealed copy opened: the node with its hash, and where each of those lies that it names. Throws if it isn't one. */
export function openSealed(keyOf: (epoch: string) => StateKey, sealed: CasNode): { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition; readonly below: readonly (readonly [string, string])[] } {
  const [bytes, places, partition] = decodeKernelCbor(openBody(keyOf(sealedEpoch(sealed.bytes)), sealed.bytes)) as [Uint8Array, string[], CasPartition], links = decodeCasNode(bytes).links
  if (places.length !== links.length || partition !== 'public' && partition !== 'private') throw new Error('CONTENT_INVALID: not a sealed copy')
  return { hash: hashCasNode(bytes), bytes, partition, below: links.map((link, i) => [link, places[i]!]) }
}

export class PrivateContent {
  readonly #states: DomainStates
  readonly #at: ContentAccess

  constructor(states: DomainStates, access: ContentAccess) { this.#states = states; this.#at = access }

  /** Nodes that this device has, in the clear or as it opened or made them. */
  #own(hashes: readonly string[], partition: 'public' | 'private'): Promise<readonly (CasNode | null)[]> { return Promise.all(hashes.map(async hash => await this.#at.cas()?.get(hash, partition) ?? null)) }

  /**
   * Where the content `hash` of `domain` lies. What names it says where, so this reads on from what is known until it is found, each copy once. `open`: also
   * through content in the clear, whose own is in the clear too. That finds nothing more to read, but nobody has to seal it. `look`: also in the maps of content
   * that states name, a few nodes of each. What nothing here names isn't asked about elsewhere.
   */
  async #placeOf(domain: string, hash: string, open = false, look = false): Promise<string | undefined> {
    const cas = this.#at.cas()!, places = this.#states.places(domain), later: (readonly [string, string])[] = []
    try { for (const clear of open ? [false, true] : [false]) for (;;) {
      const at = places.find(hash)
      if (at !== undefined) return at
      const next = places.unread(clear)
      if (next.length === 0) break
      const nodes = clear ? await this.#own(next.map(([own]) => own), 'public') : await this.#states.parts(domain).read(next.map(([, lies]) => lies))
      if (!clear) later.push(...await this.#readAgain(domain, next.filter((_, i) => nodes[i] === null)))
      for (const node of nodes) {
        // Only what is here, and names something
        if (node === null || node.links.length === 0) continue
        if (clear) { places.hear(node.links.map(link => [link, link])); continue }
        try { places.hear(openSealed(epoch => this.#states.keyNamed(domain, epoch), node).below) } catch (error) { throwHostFault(error) }
      }
    } } finally { places.later(later) }
    if (look) for (const map of [...places.maps].reverse()) {
      for (let lacking = await lookUp(cas, map, hash); lacking !== null; lacking = await lookUp(cas, map, hash)) {
        const at = await this.#placeOf(domain, lacking)
        if (at === undefined || at === lacking) break
        await cas.putManyVerified(await this.openContent(domain, [[lacking, at]]))
      }
      const at = await this.#placeOf(domain, hash)
      if (at !== undefined) return at
    }
    return places.before(hash)
  }

  /** What this device opened once and has, but no longer its sealed copy: that says where the content below it lies. The answer: those that nobody gives now. */
  async #readAgain(domain: string, gone: readonly (readonly [hash: string, at: string])[]): Promise<readonly (readonly [string, string])[]> {
    if (gone.length === 0) return []
    const own = await this.#own(gone.map(([hash]) => hash), 'private'), asked = gone.filter((_, i) => (own[i]?.links.length ?? 0) > 0)
    if (asked.length === 0) return []
    try { await this.openContent(domain, asked); return [] } catch (error) { throwHostFault(error); return asked }
  }

  /** Opens what claimers say that lies there, into this device's store. */
  async openClaimed(domain: string, claimed: readonly (readonly [hash: string, at: string])[]): Promise<void> {
    const ways = new Map<string, (readonly [string, string])[]>()
    for (const pair of claimed) ways.set(pair[0], [...ways.get(pair[0]) ?? [], pair])
    const take = async (asked: readonly (readonly [string, string])[]) => { await this.#at.cas()!.putManyVerified(await this.openContent(domain, asked)) }
    // One request for all. Where several claim the same, one whose copy is missing or wrong keeps nobody from the next
    try { await take([...ways.values()].map(([first]) => first!)) } catch (error) {
      throwHostFault(error)
      for (const pairs of ways.values()) if (pairs.length > 1) for (const pair of pairs) {
        if (await take([pair]).then(() => true, (wrong: unknown) => { throwHostFault(wrong); return false })) break
      }
    }
  }

  /** Where the content `hash` lies sealed that a private state names. Undefined for what is open for anyone, and for what no state here names. */
  async #sealedAt(hash: string): Promise<{ readonly domain: string; readonly at: string } | undefined> {
    for (const domain of this.#states.privateDomains()) {
      const at = await this.#placeOf(domain, hash, false, true)
      if (at !== undefined && at !== hash) return { domain, at }
    }
    return undefined
  }

  /** Opens the sealed copies of content of `domain` that lie `at`, all with one request. One that is no copy of its content is forgotten, and throws. */
  async openContent(domain: string, asked: readonly (readonly [hash: string, at: string])[]): Promise<readonly ReturnType<typeof openSealed>[]> {
    const places = this.#states.places(domain), nodes = await this.#states.nodes(domain, asked.map(([, at]) => at))
    return asked.map(([hash, at], i) => {
      const open = openSealed(epoch => this.#states.keyNamed(domain, epoch), nodes[i]!)
      if (open.hash !== hash) throw new Error(`CONTENT_INVALID:${hash}`)
      places.tell([[hash, at]], [at])
      places.hear(open.below)
      return open
    })
  }

  /**
   * Where the readers of a private domain find `hashes`. What the service gives anyone who asks stays as it is; the rest is sealed for them (`sealContent`).
   * Nobody is asked what the service has: the name of a known file would say that it is in there. So what isn't known to be open is sealed, and that costs room only.
   */
  async seal(domain: string, key: StateKey, hashes: readonly string[]): Promise<Copies>
  /** Null if that takes copies of more than `most` bytes. */
  async seal(domain: string, key: StateKey, hashes: readonly string[], most: number): Promise<Copies | null>
  async seal(domain: string, key: StateKey, hashes: readonly string[], most = Infinity): Promise<Copies | null> {
    const cas = this.#at.cas()
    if (cas === undefined) throw new Error('SESSION_NO_MODULE_STORE')
    const missing: string[] = []
    for (const hash of hashes) if (await cas.getRaw(hash) === null && await this.#placeOf(domain, hash, false, true) === undefined) missing.push(hash)
    if (missing.length > 0) await this.#at.fetchContent(missing)
    const came = new Set(missing), places = this.#states.places(domain)
    return sealContent(cas, key, hashes, async hash => {
      const sure = places.sure(hash)
      if (sure !== undefined) return sure
      const own = await cas.getRaw(hash, 'private') !== null
      // It just came from there, or this device brought it there
      if (!own && (came.has(hash) || this.#at.hostHolds(hash))) return hash
      const at = await this.#placeOf(domain, hash, !own, !own)
      // Whoever sealed what names it said where it lies. If nobody did, it stands in something open that a program read, and is open too
      if (!own) return at ?? (await cas.getRaw(hash, 'public') === null ? hash : undefined)
      if (at === undefined) return undefined
      // Somebody else says so of what is here: another copy is only of use if it is one
      if (at === hash || (await this.#states.parts(domain).read([at]))[0] === null) return undefined
      return this.openContent(domain, [[hash, at]]).then(() => at, (error: unknown) => { throwHostFault(error); return undefined })
    }, most)
  }

  /**
   * Opens into `cas` what lies sealed for the readers of private domains: `hashes`, and with `links` all that is below them, a level with one request. The answer is
   * what lies in the clear: whoever sealed a node said so of what it names, and a node made here names nothing else that isn't here.
   */
  async open(cas: ContentAddressedStore, hashes: readonly string[], links: boolean): Promise<readonly string[]> {
    const open = new Set<string>(), seen = new Set<string>(), came: { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[] = []
    for (let level = hashes; level.length > 0;) {
      const wanted = level.filter(hash => !seen.has(hash) && seen.add(hash)), byDomain = new Map<string, [string, string][]>(), next: string[] = []
      for (const hash of wanted) {
        const here = await cas.getRaw(hash, 'private')
        if (here !== null) { if (links) next.push(...decodeCasNode(here).links); continue }
        const sealed = await this.#sealedAt(hash)
        if (sealed === undefined) open.add(hash)
        else byDomain.set(sealed.domain, [...byDomain.get(sealed.domain) ?? [], [hash, sealed.at]])
      }
      for (const [domain, asked] of byDomain) for (const node of await this.openContent(domain, asked)) {
        came.push(node)
        if (links) next.push(...node.below.map(([link]) => link))
      }
      level = next
    }
    // The ones below first: a node that came with all it names has them
    await cas.putManyVerified(came.reverse())
    return [...open]
  }
}
