import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { wantedNeighbours } from './log-peer-mesh.js'
import { passOn } from './vote-spread.js'

const ids = (size: number) => Array.from({ length: size }, (_, i) => bytesToHex(sha256Sync(utf8(`${size}/${i}`)))).sort()

/** A vote of `from` in a group of `size`, with the links the mesh makes there. */
function spread(size: number, from: number, fanout: number, gone: ReadonlySet<number> = new Set()) {
  const members = ids(size), links = (id: string) => [...wantedNeighbours(id, members, fanout)].filter(l => !gone.has(members.indexOf(l)))
  let twice = 0
  const got = new Map<string, number>(), sent = new Map<string, number>()
  let tags = 0, last = [{ at: members[from]!, to: members.filter((_, i) => i !== from) }]
  for (let hop = 1; last.length > 0; hop++) {
    const next: typeof last = []
    for (const { at, to } of last) for (const [link, theirs] of passOn(at, links(at), to)) {
      if (got.has(link)) twice++
      else got.set(link, hop)
      sent.set(at, (sent.get(at) ?? 0) + 1)
      tags += theirs.length
      next.push({ at: link, to: theirs.filter(t => t !== link) })
    }
    last = next
  }
  return { got, twice, hops: Math.max(0, ...got.values()), tagsEach: tags / size, sent: Math.max(0, ...sent.values()) }
}

describe('a vote on its way round a group', () => {
  it.each([[2, 8], [6, 8], [20, 8], [166, 14], [192, 14], [500, 14], [555, 14]])('reaches each of %i once, over at most %i links', (size, fanout) => {
    for (const from of [0, 1, Math.floor(size / 2), size - 1]) {
      const { got, twice, hops, tagsEach, sent } = spread(size, from, fanout)
      expect(got.size).toBe(size - 1)
      expect(twice).toBe(0)
      expect(hops).toBeLessThanOrEqual(Math.ceil(Math.log2(size)) + 1)
      // 16 bytes each: far less than the signature that they stand for
      expect(tagsEach).toBeLessThan(8)
      expect(sent).toBeLessThanOrEqual(fanout)
      if (process.env['GROUP_COST'] !== undefined && from === 0) console.log(`${size}: at most ${hops} hops, ${([...got.values()].reduce((a, b) => a + b, 0) / got.size).toFixed(1)} on average, ${Math.round(tagsEach * 16)} bytes of tags each, at most ${sent} sent`)
    }
  })

  it('goes in no circles where devices are gone, and still reaches most', () => {
    for (let seed = 1; seed <= 20; seed++) {
      const gone = new Set(Array.from({ length: 50 }, (_, i) => 1 + (i * 97 + seed * 31) % 499)), { got, twice } = spread(500, 0, 14, gone)
      expect(got.size).toBeGreaterThan(0.9 * (499 - gone.size))
      expect(twice).toBeLessThan(25)
    }
  })
})
