/**
 * Content that somebody names by its own hash in a private domain: in a write (`submit({ content })`), or as the program of a topic (`bindTopic`). Where the
 * service sees such a name, that of the sealed copy stands (log-sealed-content.ts), and each reader of the domain opens it. It is loaded with the first such name.
 */
import { throwHostFault } from '@chronolog/crypto'
import { decodeKernelCbor, FoldInterruptedError, type DomainFoldContext } from '@chronolog/kernel'
import { CasMissingNodeError, contentHash, contentResourceHashes, decodeCasNode, encodeCasNode, hashCasNode, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import type { BindRegister } from './authority-registers.js'
import type { StateKey } from './domain-tree.js'
import { sealedEntryContent } from './log-programs.js'
import { openBody, sealedEpoch } from './log-sealed-content.js'
import type { DomainStates } from './log-session-states.js'

/** So many nodes are stored at once. */
const STORED = 512

export interface OwnContentAccess {
  readonly states: DomainStates
  cas(): ContentAddressedStore
  /** Content with all it links, as a program's modules come. */
  fetchContent(hashes: readonly string[]): Promise<unknown>
  /** Nodes that the service may know by these names; without `links` they alone. */
  fetchOpen(cas: ContentAddressedStore, hashes: readonly string[], links: boolean): Promise<unknown>
  /** Throws where something of `hashes` or below it can't go out openly, as `refusePrivate` does. */
  refusePrivate(hashes: readonly string[]): Promise<void>
  /** What the writes of `domain` declare that come after `atMs`. */
  declaredAfter(domain: string, atMs: number): readonly string[]
}

type Program = Pick<BindRegister, 'module' | 'imports' | 'config'>

/** `value` with other names for its content. */
function renamed<T>(value: T, names: ReadonlyMap<string, string>): T {
  const own = contentHash(value), to = own === null ? undefined : names.get(own)
  if (typeof value === 'string') return (to === undefined ? value : `cas:sha256-${to}`) as T
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) return value.map((item: unknown) => renamed(item, names)) as T
  return Object.fromEntries(Object.entries(value).map(([key, item]: [string, unknown]) => [key, to !== undefined && key === 'hash' ? to : renamed(item, names)])) as T
}

export class OwnContent {
  /** What was opened here, by store and by the copy's name: what it is, and the epochs of the keys that took. */
  readonly #opened = new WeakMap<ContentAddressedStore, Map<string, { readonly hash: string; readonly epochs: ReadonlySet<string> }>>()

  constructor(readonly access: OwnContentAccess) {}

  /**
   * What stands for `hashes` where the service sees it, for the readers of `domain` as of `atMs`. The copies lie in this device's store then, so they go out with
   * whatever names them. Content that this device has as public stays as it is, unless `all` is to be sealed that isn't known to lie open for anyone.
   */
  async names(domain: string, hashes: readonly string[], atMs = Number.MAX_SAFE_INTEGER, all = false): Promise<readonly string[]> {
    const { states } = this.access, cas = this.access.cas()
    let key: StateKey
    try { key = states.key(domain, states.epochOf(domain, atMs)!) } catch (error) {
      // A device that hasn't the group's key yet can name what is public all the same
      if (all || (await Promise.all(hashes.map(async hash => await cas.getRaw(hash, 'private') === null && await cas.getRaw(hash, 'public') !== null))).includes(false)) throw error
      await this.access.refusePrivate(hashes)
      return hashes
    }
    const { places, nodes } = await (all ? states.sealContent(domain, key, hashes) : (await states.content()).sealNamed(domain, key, hashes))
    if (!all) await this.access.refusePrivate([...places].flatMap(([hash, at]) => hash === at ? [hash] : []))
    await this.#store(nodes)
    states.places(domain).tell(places)
    const names = hashes.map(hash => places.get(hash)!)
    // A copy made earlier, for a state, goes out from here as well
    for (const [i, name] of names.entries()) if (name !== hashes[i] && await cas.getRaw(name, 'public') === null) await this.#store(await this.#below(domain, name))
    return names
  }

  /** The same for a write that nobody else gets: what `cas` has needs no copy, and of the rest this device has to know where it lies. */
  async tried(cas: ContentAddressedStore, domain: string, hashes: readonly string[]): Promise<readonly string[]> {
    const lacking = new Set(await this.#lacking(cas, hashes)), names = lacking.size === 0 ? [] : await this.names(domain, [...lacking]), at = new Map([...lacking].map((hash, i) => [hash, names[i]!]))
    return hashes.map(hash => at.get(hash) ?? hash)
  }

  async #store(nodes: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly links: readonly string[] }[]): Promise<void> {
    for (let i = 0; i < nodes.length; i += STORED) {
      await this.access.cas().putManyVerified(nodes.slice(i, i + STORED).map(({ hash, bytes, links }) => ({ hash, bytes: encodeCasNode(bytes, links), partition: 'public' as const })))
    }
  }

  /** The copies under `name` that are here, those below first. */
  async #below(domain: string, name: string): Promise<{ readonly hash: string; readonly bytes: Uint8Array; readonly links: readonly string[] }[]> {
    const seen = new Set([name]), out: { readonly hash: string; readonly bytes: Uint8Array; readonly links: readonly string[] }[] = []
    for (let level = [name]; level.length > 0;) {
      const nodes = await this.access.states.here(domain, level), next: string[] = []
      nodes.forEach((node, i) => {
        if (node === null) return
        out.push({ hash: level[i]!, bytes: node.bytes, links: node.links })
        for (const link of node.links) if (!seen.has(link)) { seen.add(link); next.push(link) }
      })
      level = next
    }
    return out.reverse()
  }

  /** What a write lets the programs of `domain` read. Its attachments it names by the ids that the service has, and nobody has to look at them. */
  async read(cas: ContentAddressedStore, domain: string, { updates, content, effectiveTimeMs }: Pick<DomainFoldContext, 'updates' | 'content' | 'effectiveTimeMs'>): Promise<readonly string[]> {
    const attached = sealedEntryContent({ commands: updates }), others = content.filter(id => !attached.includes(id))
    return others.length === 0 ? content : [...attached, ...await this.declared(cas, domain, others, effectiveTimeMs)]
  }

  /**
   * What a write of `domain` dated `atMs` lets its programs read that declares `ids`, with all of it in `cas`: the content of each sealed copy, and what is no copy
   * as it is, which stays where it lies unless `whole`.
   */
  async declared(cas: ContentAddressedStore, domain: string, ids: readonly string[], atMs: number, whole = false): Promise<readonly string[]> {
    const last = this.access.states.epochOf(domain, atMs)!
    try {
      const lacking = await this.#lacking(cas, ids)
      if (whole) await this.access.fetchOpen(cas, ids, true)
      else if (lacking.length > 0) {
        // One look at each says whether it is a copy. A device that catches up looks at those of the next writes with it
        const later = await this.#lacking(cas, this.access.declaredAfter(domain, atMs))
        await this.access.fetchOpen(cas, [...new Set([...lacking, ...later])], false).catch(() => this.access.fetchOpen(cas, lacking, false))
      }
      return await Promise.all(ids.map(id => this.#open(cas, domain, id, last)))
    } catch (cause) {
      throw cause instanceof FoldInterruptedError ? cause : new FoldInterruptedError({ reason: 'missing-content', missing: ids, detail: `DECLARED_CONTENT_MISSING:${domain}`, cause })
    }
  }

  async #lacking(cas: ContentAddressedStore, hashes: readonly string[]): Promise<readonly string[]> {
    const here = await Promise.all(hashes.map(async hash => await cas.getRaw(hash, 'any') !== null))
    return hashes.filter((_, i) => !here[i])
  }

  async #open(cas: ContentAddressedStore, domain: string, id: string, last: number): Promise<string> {
    const { states } = this.access, number = (epoch: string) => states.numberOf(domain, epoch) ?? Infinity, root = await cas.get(id, 'any')
    if (root === null) throw new CasMissingNodeError(id, 'public')
    if (number(sealedEpoch(root.bytes)) > last) return id
    let known = this.#opened.get(cas)
    if (known === undefined) this.#opened.set(cas, known = new Map<string, { readonly hash: string; readonly epochs: ReadonlySet<string> }>())
    const held = known.get(`${domain} ${id}`)
    if (held !== undefined && [...held.epochs].every(epoch => number(epoch) <= last)) return held.hash
    const epochs = new Set<string>(), keyOf = (epoch: string) => { epochs.add(epoch); return number(epoch) <= last ? states.keyNamed(domain, epoch) : null }
    const hash = await openDeclared(cas, keyOf, id).catch(async (error: unknown) => {
      if (!(error instanceof CasMissingNodeError)) throw error
      await this.access.fetchOpen(cas, [id], true)
      return openDeclared(cas, keyOf, id)
    })
    if (hash === id) return id
    states.places(domain).tell([[hash, id]])
    known.set(`${domain} ${id}`, { hash, epochs })
    return hash
  }

  /** A program as its binding names it to anybody. The first state stands there in the clear, so it can't name what this device alone has. */
  async bound<T extends { readonly module: string; readonly imports?: unknown; readonly config?: unknown }>(domain: string, program: T): Promise<T> {
    const { module, imports = {}, config = null } = program, hashes = contentResourceHashes([module, imports, config]), names = await this.names(domain, hashes)
    return { ...program, ...renamed({ module, ...(program.imports === undefined ? {} : { imports }), ...(program.config === undefined ? {} : { config }) }, new Map(hashes.map((hash, i) => [hash, names[i]!]))) }
  }

  /** What runs where a binding of a private domain names sealed copies: the modules whole, and of what its config names each node alone, since a run asks for the rest. */
  async runs({ domain, module, imports, config, topics }: BindRegister): Promise<Program> {
    const cas = this.access.cas(), modules = contentResourceHashes([module, imports]), others = contentResourceHashes([config ?? null]).filter(hash => !modules.includes(hash))
    try {
      const [whole, alone] = await Promise.all([this.#lacking(cas, modules), this.#lacking(cas, others)])
      await Promise.all([whole.length > 0 && this.access.fetchContent(whole), alone.length > 0 && this.access.fetchOpen(cas, alone, false)])
      const names = new Map<string, string>()
      for (const id of modules) names.set(id, await this.#open(cas, domain, id, Number.MAX_SAFE_INTEGER))
      for (const [i, hash] of (await (await this.access.states.content()).openNamed(domain, others)).entries()) names.set(others[i]!, hash)
      return renamed({ module, imports, ...(config === undefined ? {} : { config }) }, names)
    } catch (cause) {
      if (cause instanceof FoldInterruptedError) throw cause
      throw new FoldInterruptedError({ reason: 'missing-content', missing: await this.#lacking(cas, [...modules, ...others]), detail: `BIND_CONTENT_MISSING:${topics[0]!}`, cause })
    }
  }
}

/**
 * What a fact of a private domain declares as `id`: the hash of the content that lies sealed there, with all of it opened into `cas`. Or `id` itself, if that is no
 * copy for the readers, or something in it isn't what it says. That follows from what `id` leads to alone, which `cas` holds already, so all readers find the same.
 * `keyOf`: null for an epoch that wasn't yet.
 */
export async function openDeclared(cas: ContentAddressedStore, keyOf: (epoch: string) => StateKey | null, id: string): Promise<string> {
  const nodes: { hash: string; bytes: Uint8Array; partition: CasPartition }[] = [], seen = new Set<string>()
  let own: string | null = null
  for (const way: { readonly at: string; readonly name: string | null }[] = [{ at: id, name: null }]; way.length > 0;) {
    const { at, name } = way.pop()!, copy = await cas.get(at, 'public')
    if (copy === null) throw new CasMissingNodeError(at, 'public')
    // It lies in the clear, as all below it does
    if (at === name) continue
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
