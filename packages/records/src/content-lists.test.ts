import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { CasContentInvalidError } from './cas-errors.js'
import { CONTENT_LIST_LINKS, contentListNodes, contentListText, openContentList } from './content-lists.js'
import { casRef, parseCasRef } from './cas-objects.js'
import { computeCasHash } from './cas.js'

const hash = (name: string): string => computeCasHash(utf8(name), [])
const TEXT = { profile: 'chronolog-blob-v2', visibility: 'public', hash: hash('text'), bytes: 1, mediaType: 'x/y' }
const names = (n: number): string[] => Array.from({ length: n }, (_, i) => casRef(hash(`file ${i}`)))
const list = (value: unknown) => {
  const { root, nodes } = contentListNodes(TEXT, value), byHash = new Map(nodes.map(node => [node.hash, node]))
  let loads = 0
  const open = (absent?: string) => openContentList(root, hashes => {
    loads++
    if (absent !== undefined && hashes.includes(absent)) throw new Error('absent')
    return hashes.map(h => byHash.get(h)!)
  })
  return { root, nodes, open, loads: () => loads }
}

it.each([0, 1, CONTENT_LIST_LINKS, CONTENT_LIST_LINKS + 1, 5000])('links the text and the %i names in it, few in each node', n => {
  const all = names(n), { root, nodes, open, loads } = list(all)
  expect(nodes.at(-1)!.hash).toBe(root)
  expect(contentListText(nodes.at(-1)!)).toEqual(TEXT)
  for (const node of nodes) {
    expect(node.hash).toBe(computeCasHash(node.bytes, node.links))
    expect(node.links.length).toBeLessThanOrEqual(CONTENT_LIST_LINKS + 1)
  }
  const linked = new Set(nodes.flatMap(node => node.links))
  for (const name of [hash('text'), ...all.map(ref => ref.slice(11))]) expect(linked.has(name)).toBe(true)
  expect(() => open().check(all.map(parseCasRef))).not.toThrow()
  // A request for each level, not for each node
  expect(loads()).toBeLessThanOrEqual(4)
  expect(() => open().check([...all.map(parseCasRef), hash('another')])).toThrow(CasContentInvalidError)
})

it('shares all but a few nodes with a list that names one more', () => {
  const before = new Set(list(names(5000)).nodes.map(node => node.hash))
  expect(list(names(5001)).nodes.filter(node => !before.has(node.hash)).length).toBeLessThanOrEqual(4)
})

it('is none without its format, a text it links, and groups it links; a node that is not here is no answer', () => {
  const open = (value: unknown, links: string[]) => () => openContentList('0'.repeat(64), () => [{ bytes: utf8(JSON.stringify(value)), links }])
  const format = 'chronolog-content-list/v1', text = casRef(hash('text')), group = hash('group')
  expect(open({ format, text }, [hash('text')])).not.toThrow()
  for (const [value, links] of [[{ text }, [hash('text')]], [null, []], [{ format }, []], [{ format, text }, []], [{ format, text, groups: [group] }, [hash('text')]], [{ format, text, groups: {} }, [hash('text')]]] as const) {
    expect(open(value, [...links])).toThrow(CasContentInvalidError)
  }
  const { nodes, open: openMany } = list(names(5000))
  expect(() => openMany(nodes[0]!.hash)).toThrow('absent')
})
