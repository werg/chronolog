/**
 * Which part of a state each digest is that a batch program names, and the parts that one call makes. How a part lies in the content store:
 * state-node.ts.
 */
import type { NewNode } from './batch-messages.js'
import type { BatchHost, BatchKey, BatchNode } from './batch-types.js'
import { encodeStateNode, type StatePart } from './state-node.js'

/** What a part is called in one topic. Two topics can have the same content, and each has a part of its own. */
export const partName = (topic: string, part: StatePart): string => `${part.hash} ${part.level} ${part.near} ${topic}`

interface Known { readonly part: StatePart; readonly links: readonly StatePart[] }

/** What an instance knows of one topic: which part each digest was that it was handed or made. */
export class TopicNodes {
  readonly #known = new Map<string, Known>()
  /** Where its state comes from (`Program.#origin`), 0 while it has none. */
  origin = 0
  constructor(readonly all: KnownNodes, readonly name: string, readonly keys: readonly BatchKey[] | undefined) {}
  get(digest: string): Known | undefined { return this.#known.get(digest) }
  /** What the instance was handed or made last is what it means by a digest: another cut of the same part has other links. */
  set(digest: string, known: Known): void {
    if (!this.#known.has(digest)) this.all.size++
    this.#known.set(digest, known)
  }
  forget(digest: string): void { if (this.#known.delete(digest)) this.all.size-- }
}

/** As much of the topics as an instance itself may know. */
export class KnownNodes {
  readonly topics = new Map<string, TopicNodes>()
  /** Nodes that runs of this instance made. They are the caller's to keep, and it may have dropped them. */
  readonly #unsure = new Set<string>()
  size = 0
  /** Whether the content is still there that a node of this instance links. Only what was made here can be in doubt. */
  sure(topic: string, part: StatePart, host: BatchHost): boolean {
    const name = partName(topic, part)
    if (!this.#unsure.has(name)) return true
    if (host.node(part, topic) === null) return false
    this.#unsure.delete(name)
    return true
  }
  doubt(name: string): void { this.#unsure.add(name) }
}

/** The nodes that one call makes, by name, until it is known which of them its states need. */
export class MadeNodes {
  readonly #nodes = new Map<string, { readonly node: BatchNode; readonly below: readonly string[] }>()
  /** The digests that are known by a node made here. */
  readonly #digests: { readonly topic: TopicNodes; readonly digest: string; readonly name: string }[] = []

  get(name: string): BatchNode | undefined { return this.#nodes.get(name)?.node }
  /**
   * Take the new nodes of one message; `topics` is its list. The part of each, by topic number and digest, or what is wrong: a
   * link that is none, or one of a node that is unknown here.
   */
  take(list: readonly NewNode[], topics: readonly TopicNodes[], host: BatchHost): ReadonlyMap<string, StatePart> | 'link' | 'unknown' {
    const parts: StatePart[] = []
    const out = new Map<string, StatePart>()
    for (const node of list) {
      const topic = topics[node.topic]
      if (topic === undefined) return 'link'
      const links: StatePart[] = []
      for (const link of node.links) {
        if (typeof link === 'number') {
          if (link >= parts.length || list[link]!.topic !== node.topic) return 'link'
          links.push(parts[link]!)
          continue
        }
        const from = topic.get(link.from)
        if (from === undefined) return 'unknown'
        if (link.at + link.count > from.links.length) return 'link'
        for (let at = link.at; at < link.at + link.count; at++) {
          const part = from.links[at]!
          if (!this.#nodes.has(partName(topic.name, part)) && !topic.all.sure(topic.name, part, host)) return 'unknown'
          links.push(part)
        }
      }
      const made = encodeStateNode({ bytes: node.bytes, links, content: node.content })
      const part = { hash: made.prepared.hash, level: node.level, near: node.near }
      const name = partName(topic.name, part)
      parts.push(part)
      this.#nodes.set(name, { node: { ...made, topic: topic.name, level: node.level, near: node.near }, below: links.map(l => partName(topic.name, l)) })
      out.set(`${node.topic} ${node.digest}`, part)
      // A node that the state had before is no new one, though it may be in the list
      const known = topic.get(node.digest)
      if (known !== undefined && partName(topic.name, known.part) === name) continue
      topic.set(node.digest, { part, links })
      this.#digests.push({ topic, digest: node.digest, name })
    }
    return out
  }
  /** The nodes under the parts named in `tops` that were made here, the lower ones first. The instance forgets the others, since nobody keeps them. */
  under(tops: Iterable<string>): BatchNode[] {
    const out: BatchNode[] = []
    const seen = new Set<string>()
    // No recursion: a crowded place is up to 256 nodes deep
    const open: { readonly node: BatchNode; readonly below: readonly string[]; at: number }[] = []
    const enter = (name: string): void => {
      const made = this.#nodes.get(name)
      if (made === undefined || seen.has(name)) return
      seen.add(name)
      open.push({ ...made, at: 0 })
    }
    for (const top of tops) {
      enter(top)
      while (open.length > 0) {
        const last = open.at(-1)!
        const link = last.below[last.at++]
        if (link !== undefined) enter(link)
        else { out.push(last.node); open.pop() }
      }
    }
    for (const { topic, digest, name } of this.#digests) {
      const known = topic.get(digest)
      if (seen.has(name)) topic.all.doubt(name)
      else if (known !== undefined && partName(topic.name, known.part) === name) topic.forget(digest)
    }
    return out
  }
}
