/**
 * The content of private domains on one device: finding where it lies sealed (`ContentPlaces`), opening it, and sealing what is new. A page without a private
 * domain never loads this.
 */
import { throwHostFault } from '@chronolog/crypto'
import { decodeKernelCbor, encodeKernelCbor, TopicPageMiss } from '@chronolog/kernel'
import { ContentAddressedStore, contentResourceHashes, decodeCasNode, hashCasNode, MemoryBytesStore, plainCasTransferBody, prepareCasNode, trustedCasNodeLinks, type CasNode, type CasPartition } from '@chronolog/records'
import { lookUp } from './content-map.js'
import type { StateKey, StateNode } from './domain-tree.js'
import { walkContent } from './log-content-probe.js'
import { declaredContent } from './log-programs.js'
import { claimedContent } from './log-result-nodes.js'
import { openBody, sealBody, sealedEpoch } from './log-sealed-content.js'
import type { ContentAnswer } from './log-service-runtime.js'
import type { ContentAccess, DomainStates } from './log-session-states.js'
import { publicNames, type PublicName } from './public-name.js'

/** Waits for `work`, but no longer than until one of `ends` aborts, and then throws its reason. */
export async function unlessEnded(work: Promise<unknown>, ends: readonly AbortSignal[]): Promise<void> {
  const end = AbortSignal.any([...ends])
  let stop = () => {}
  await Promise.race([work, new Promise<void>(resolve => { stop = resolve; end.addEventListener('abort', stop); if (end.aborted) stop() })]).finally(() => { end.removeEventListener('abort', stop) })
  end.throwIfAborted()
}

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

/** What one request asks for by name. */
const MANY = 64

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
      const nodes = clear ? await this.#own(next.map(([own]) => own), 'public') : await this.#states.here(domain, next.map(([, lies]) => lies))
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

  /** Asks for those of `hashes` that may be asked for. The others count as absent. */
  async askNamed(hashes: readonly string[], ask: (names: readonly PublicName[]) => Promise<ContentAnswer>): Promise<ContentAnswer> {
    const known = await this.askable(hashes), names: ReadonlySet<string> = new Set(known), { nodes, absent } = known.length === 0 ? { nodes: [], absent: [] } : await ask(known)
    this.hear(nodes.flatMap(node => trustedCasNodeLinks(plainCasTransferBody(node.hash, node.encoded, Number.MAX_SAFE_INTEGER))))
    return { nodes, absent: [...absent, ...hashes.filter(hash => !names.has(hash))] }
  }

  /** Content that the log names in the clear and didn't before: what its entries and their claims declare, what is bound, and what the states of public domains name. */
  *#named(): Iterable<string> {
    for (const [domain, entries] of this.#at.entries()) {
      const label = this.#at.labelOf(domain)
      if (label !== undefined) for (const entry of entries.values()) if (!this.#read.has(entry)) {
        this.#read.add(entry)
        yield* declaredContent(entry, label)
        yield* claimedContent(entry, label)
      }
    }
    for (const binding of this.#at.bindings()) if (!this.#read.has(binding)) { this.#read.add(binding); yield* contentResourceHashes([binding]) }
    for (const states of this.#at.openStates()) for (const topic of states.keys()) {
      let state: unknown
      // One that nobody looked at yet named nothing to anybody here
      try { state = states.get(topic) } catch (error) { if (error instanceof TopicPageMiss) continue; throw error }
      if (state !== null && typeof state === 'object' && !this.#read.has(state)) { this.#read.add(state); yield* contentResourceHashes([state]) }
    }
  }
  readonly #read = new WeakSet<object>()

  /**
   * Fetches `hashes`, of which the service may be asked for `names` alone. The others are looked for here and with whoever reads the private domains (`ask`), with
   * `links` also what they name (`fetch`). Throws if one of them is nowhere.
   */
  async fetchUnknown(cas: ContentAddressedStore, hashes: readonly string[], names: readonly PublicName[], links: boolean, ask: (hashes: readonly string[]) => Promise<readonly { readonly hash: string; readonly bytes: Uint8Array }[]>, fetch: (hashes: readonly string[]) => Promise<unknown>): Promise<void> {
    const known: ReadonlySet<string> = new Set(names), unknown = new Set(hashes.filter(hash => !known.has(hash)))
    const lacking = async () => (await walkContent(cas, [...unknown], new Set(), links ? Infinity : unknown.size)).elsewhere
    const got = await ask((await lacking()).filter(hash => unknown.has(hash)))
    await cas.putManyVerified(got.map(node => ({ ...node, partition: 'public' as const })))
    const left = await lacking(), more = new Set([...names, ...links ? left.filter(hash => !unknown.has(hash)) : []]), nowhere = left.find(hash => unknown.has(hash))
    if (more.size > 0) await fetch([...more])
    if (nowhere !== undefined) throw Object.assign(new Error(`CONTENT_MISSING:${nowhere}: nothing says that it is public, or where it lies for the readers of a private domain, so the service isn't asked for it`), { code: 'CONTENT_MISSING' })
  }

  /** What somebody named to the service in the clear, and of that the nodes whose own names nobody looked at yet. */
  readonly #clear = new Set<string>()
  #unread: string[] = []
  /** The service has these from somebody, by these names. */
  hear(names: Iterable<string>): void { for (const hash of names) if (!this.#clear.has(hash)) { this.#clear.add(hash); this.#unread.push(hash) } }

  /**
   * Those of `hashes` whose names the service knows anyway. Asked for any other, it would learn which known content is in a private domain. It knows what stands
   * in the clear part of an entry, in the authority or in the state of a public domain, all that such content links, and what a private state says lies in the clear.
   */
  async askable(hashes: readonly string[]): Promise<readonly PublicName[]> {
    const left = new Set(hashes)
    for (const hash of hashes) {
      let open = this.#clear.has(hash) || this.#at.hostHolds(hash)
      if (!open) for (const domain of this.#states.privateDomains()) open ||= await this.#placeOf(domain, hash, true) === hash
      if (open) left.delete(hash)
    }
    if (left.size > 0) this.hear(this.#named())
    // Goes only as far down as it takes, and reads each node once
    const away: string[] = []
    for (;;) {
      for (const hash of left) if (this.#clear.has(hash)) left.delete(hash)
      if (left.size === 0 || this.#unread.length === 0) break
      const some = this.#unread.splice(0, 256), nodes = await this.#own(some, 'public')
      nodes.forEach((node, i) => { if (node === null) away.push(some[i]!); else this.hear(node.links) })
    }
    this.#unread.push(...away)
    return publicNames(hashes.filter(hash => !left.has(hash)))
  }

  /** Throws for one of `hashes` that this device knows from a private domain alone, when somebody reads it in a public one: the service would hear its name. */
  async refuseForeign(hashes: readonly string[]): Promise<void> {
    const hash = await this.foreign(hashes)
    if (hash !== undefined) {
      throw Object.assign(new Error(`CONTENT_PRIVATE:${hash}: this device knows it from a private domain alone, so nothing in a public domain can read it, and the service isn't asked for it`), { code: 'CONTENT_PRIVATE' })
    }
  }

  /** The first of `hashes` that this device knows as private alone. */
  async foreign(hashes: readonly string[]): Promise<string | undefined> {
    const known: ReadonlySet<string> = new Set(await this.askable(hashes)), own = await this.#own(hashes, 'private')
    for (const [i, hash] of hashes.entries()) if (!known.has(hash) && (own[i] != null || await this.#sealedAt(hash) !== undefined)) return hash
    return undefined
  }

  /** What the log names in the clear, as far as this device looked at it. All below that is open too. */
  named(): ReadonlySet<string> { this.hear(this.#named()); return this.#clear }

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
      return this.#copyOf(domain, hash, at)
    }, most)
  }

  /** `at`, where somebody said that a copy lies of `hash`, which is here itself: another one is only of use if it is here too, and is one. */
  async #copyOf(domain: string, hash: string, at: string | undefined): Promise<string | undefined> {
    if (at === undefined || at === hash || (await this.#states.here(domain, [at]))[0] === null) return undefined
    return this.openContent(domain, [[hash, at]]).then(() => at, (error: unknown) => { throwHostFault(error); return undefined })
  }

  /**
   * Where the readers of a private domain find what somebody on this device names. What it has as private is sealed, also where it has it as public too, and
   * what it has as public only stays open. Nothing is asked for that isn't here: its name could be all it takes to know what it is.
   */
  async sealNamed(domain: string, key: StateKey, hashes: readonly string[]): Promise<Copies> {
    const cas = this.#at.cas()!, places = this.#states.places(domain)
    return sealContent(cas, key, hashes, async hash => {
      const sure = places.sure(hash)
      if (sure !== undefined) return sure
      const own = await cas.getRaw(hash, 'private') !== null, open = !own && (await cas.getRaw(hash, 'public') !== null || this.#at.hostHolds(hash))
      const at = await this.#placeOf(domain, hash, false, !own && !open)
      if (own) return this.#copyOf(domain, hash, at)
      if (at === undefined && !open) throw new Error(`CONTENT_MISSING:${hash}: this device doesn't have it, so it can't bring it to ${domain}`)
      return at ?? hash
    })
  }

  /** What lies at `ids`, each node alone: what it is in truth, if it is a copy for the readers of `domain`, and that is here in the clear then. Any other is its own. */
  async openNamed(domain: string, ids: readonly string[]): Promise<readonly string[]> {
    const cas = this.#at.cas()!, places = this.#states.places(domain), nodes = await this.#states.here(domain, ids), came: ReturnType<typeof openSealed>[] = []
    const names = ids.map((id, i) => {
      const epoch = sealedEpoch(nodes[i]?.bytes ?? new Uint8Array())
      if (this.#states.numberOf(domain, epoch) === undefined) return id
      const key = this.#states.keyNamed(domain, epoch)
      try {
        const open = openSealed(() => key, nodes[i]!)
        places.tell([[open.hash, id]])
        places.hear(open.below)
        came.push(open)
        return open.hash
      } catch (error) { throwHostFault(error); return id }
    })
    await cas.putManyVerified(came)
    return names
  }

  /** Brings these copies with all below them here, in as few requests as that takes (or one bounded `maxBytes` RTT). */
  async #bring(domain: string, copies: readonly string[], maxBytes?: number): Promise<void> {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), all = Number.MAX_SAFE_INTEGER
    await this.#at.fetchOpen(cas, copies, true, maxBytes)
    if (maxBytes !== undefined) {
      const held: (CasNode & { readonly hash: string })[] = []
      const seen = new Set<string>()
      const queue = [...copies]
      for (let h = queue.pop(); h !== undefined; h = queue.pop()) {
        if (seen.has(h)) continue
        seen.add(h)
        const node = await cas.get(h, 'public')
        if (node === null) continue
        held.push({ hash: h, ...node })
        for (const link of node.links) if (!seen.has(link)) queue.push(link)
      }
      if (held.length > 0) this.#states.parts(domain).put(held)
      return
    }
    this.#states.parts(domain).put((await cas.collectSubgraph(copies, { allowedPartition: 'public', maxNodes: all, maxBytes: all })).map(({ hash, bytes }) => ({ hash, ...decodeCasNode(bytes) })))
  }

  /**
   * Opens into `cas` what lies sealed for the readers of private domains: `hashes`, and with `links` all that is below them, a level with one request, or at once
   * what is below nodes that name many of which most are lacking (a new package), so that the requests don't grow with their number. With `maxBytes`, brings one
   * bounded closure RTT up front and opens only what arrived locally (so a small SQLite DB loads in 1 RTT while a huge DB never over-fetches).
   */
  async open(cas: ContentAddressedStore, hashes: readonly string[], links: boolean, maxBytes?: number): Promise<readonly string[]> {
    const open = new Set<string>(), seen = new Set<string>(), came: { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[] = []
    let above = new Map<string, readonly string[]>() // copies of the level before
    let depth = 0
    for (let level = hashes; level.length > 0; depth++) {
      const wanted = level.filter(hash => !seen.has(hash) && seen.add(hash)), byDomain = new Map<string, [string, string][]>(), next: string[] = []
      for (const hash of wanted) {
        const here = await cas.getRaw(hash, 'private')
        if (here !== null) { if (links) next.push(...decodeCasNode(here).links); continue }
        const sealed = await this.#sealedAt(hash)
        if (sealed === undefined) open.add(hash)
        else byDomain.set(sealed.domain, [...byDomain.get(sealed.domain) ?? [], [hash, sealed.at]])
      }
      const over = above
      above = new Map()
      for (const [domain, asked] of byDomain) {
        if (maxBytes !== undefined) {
          if (depth === 0) {
            await this.#bring(domain, asked.map(([, at]) => at), maxBytes).catch(() => undefined)
          } else {
            const copies = await this.#states.here(domain, asked.map(([, at]) => at))
            const present = asked.filter((_, i) => copies[i] !== null)
            if (present.length === 0) continue
            for (const node of await this.openContent(domain, present)) {
              came.push(node)
              if (links) next.push(...node.below.map(([link]) => link))
            }
            continue
          }
        } else {
          const parents = over.get(domain)
          if (parents !== undefined && asked.length > MANY) {
            const copies = await this.#states.here(domain, asked.map(([, at]) => at)), lacking = copies.filter(copy => copy === null).length
            // Where that fails they are asked for one by one
            if (lacking > MANY && lacking * 2 > copies.length) await this.#bring(domain, parents).catch(() => undefined)
          }
        }
        for (const node of await this.openContent(domain, asked)) {
          came.push(node)
          if (links) next.push(...node.below.map(([link]) => link))
        }
        above.set(domain, asked.map(([, at]) => at))
      }
      level = next
    }
    // The ones below first: a node that came with all it names has them
    await cas.putManyVerified(came.reverse())
    return [...open]
  }
}
