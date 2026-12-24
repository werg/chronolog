/** Reading ahead in the maps of content that states name (`std/programs/shared/content-map.mjs`). */
import { utf8 } from '@chronolog/canonical'
import { TopicPageMiss, type LogEntry } from '@chronolog/kernel'
import { ProllyMissingNodeError, rangeProllyEntries } from '@chronolog/prolly'
import { contentMaps, contentResourceHashes, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { commandsOf, commandTopics } from './log-session-derivations.js'

/** So many of the contents that a fold's entries name are looked up ahead of the entries' programs. */
const NAMED_AHEAD = 1_024

/**
 * Reads of the map `map` of content (`{ profile: 'chronolog-content-map/v1' }` in a state) what it says of `hash`. The answer is a node that `cas` lacks for
 * that, or null once all are here: whoever opened them knows then where the content lies.
 */
export async function lookUp(cas: ContentAddressedStore, map: string, hash: string, partition: CasPartition = 'private'): Promise<string | null> {
  try {
    await rangeProllyEntries(cas, map, { partition, start: utf8(`${hash}/`), end: utf8(`${hash}0`), limit: 1 })
    return null
  } catch (error) {
    if (error instanceof ProllyMissingNodeError) return error.hash
    throw error
  }
}

/** What a write that names `more` enters into the map of content of the state `value`. None as long as there is room beside the map (`RECENT` in `content-map.mjs`). */
function contentToEnter(value: unknown, more: readonly string[]): { readonly map: string; readonly hashes: readonly string[] } | null {
  const content = (value as { content?: { map?: unknown; recent?: unknown } } | null | undefined)?.content, map = contentMaps([content])[0]
  if (map === undefined || !Array.isArray(content?.recent) || content.recent.length + more.length <= 32) return null
  return { map, hashes: [...new Set([...contentResourceHashes([content.recent]), ...more])] }
}

/**
 * Brings with `fetch` what `cas` lacks for the programs of `entries` to note the content that the entries name in the maps of their `states`, a level of all of
 * them with each request. They come to that last, and would otherwise ask for one node after the other.
 */
export async function readyToName(cas: ContentAddressedStore, states: ReadonlyMap<string, unknown>, entries: readonly LogEntry[], partition: CasPartition, fetch: (nodes: readonly string[]) => Promise<unknown>): Promise<void> {
  const state = (topic: string): unknown => { try { return states.get(topic) } catch (error) { if (error instanceof TopicPageMiss) return undefined; throw error } }
  const enter = [...new Set(entries.flatMap(commandTopics))].flatMap(topic => contentToEnter(state(topic), contentResourceHashes(entries.flatMap(entry => commandsOf(entry).filter(c => c.topic === topic).map(c => c.input))).slice(0, NAMED_AHEAD)) ?? [])
  for (let left = enter.flatMap(({ map, hashes }) => hashes.map(hash => [map, hash] as const)), before = ''; left.length > 0;) {
    const lacking = await Promise.all(left.map(([map, hash]) => lookUp(cas, map, hash, partition))), nodes = [...new Set(lacking)].filter(node => node !== null)
    // Nobody gave them: whoever needs them says so
    if (nodes.length === 0 || nodes.join() === before) return
    await fetch(nodes)
    before = nodes.join()
    left = left.filter((_, i) => lacking[i] !== null)
  }
}
