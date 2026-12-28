import { bytesToHex } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { PagedFile } from './paged-file.js'
import { ENTRY_BYTES } from './wasi-held.js'
import { ProgramCache } from './wasi-proc-v3.js'

// The copies of an open file, against a model that copies all of its bytes.

const PAGE = 65_536
const store = { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), partition: 'public' as const, onMissingCas: (hash: string): never => { throw new Error(hash) } }
const filled = (length: number, value: number) => new Uint8Array(length).fill(value)

describe('a copy of an open file', () => {
  it('does not see what a write past its end, in room it had, went over', () => {
    const file = PagedFile.over(new Uint8Array(0), store)
    file.write(0, filled(5000, 1))
    file.write(5000, filled(100, 1))
    const outer = file.snapshot()
    file.write(8500, filled(100, 2))
    file.snapshot() // another one
    file.write(4096, filled(10, 3))
    expect(outer.bytes()).toEqual(filled(5100, 1))
    // A write further on leaves a hole that reads as zeros
    outer.write(9000, filled(1, 4))
    expect(outer.bytes().subarray(5100, 9000).every(byte => byte === 0)).toBe(true)
  })

  it('stays as it was, and may be written itself, whatever is written to the other or cut', () => {
    let state = 0
    const below = (n: number): number => { // mulberry32
      state = state + 0x6d2b79f5 | 0
      let t = Math.imul(state ^ state >>> 15, 1 | state)
      t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t
      return ((t ^ t >>> 14) >>> 0) % n
    }
    // Places on both sides of a page's end, in three pages
    const place = (): number => below(3) * PAGE + (below(2) > 0 ? below(300) : Math.max(0, PAGE - 1 - below(300)))
    for (let history = 1; history <= 1500; history++) {
      state = history * 7919
      // Every other one had content before the run
      let model: Uint8Array = history % 2 === 0 ? new Uint8Array(0) : filled(1 + place(), 7)
      let file = PagedFile.over(model.slice(), store)
      const copies: { file: PagedFile; model: Uint8Array }[] = [], log: string[] = []
      for (let step = 0; step < 30; step++) {
        const what = below(10)
        if (what < 5) {
          const at = below(4) > 0 ? place() : file.byteLength, bytes = filled(1 + below(100), below(4) > 0 ? 1 + below(255) : 0)
          log.push(`write ${at}+${bytes.length}`)
          file.write(at, bytes)
          const next = new Uint8Array(Math.max(model.length, at + bytes.length))
          next.set(model)
          next.set(bytes, at)
          model = next
        } else if (what === 5) {
          const length = place()
          log.push(`cut ${length}`)
          file.truncate(length)
          const next = new Uint8Array(length)
          next.set(model.subarray(0, length))
          model = next
        } else if (what < 8) {
          log.push('copy')
          copies.push({ file: file.snapshot(), model })
        } else if (copies.length > 0) {
          log.push('go on with the copy')
          const copy = copies.pop()!
          if (below(2) > 0) copies.unshift({ file, model })
          file = copy.file
          model = copy.model
        }
        if (file.byteLength !== model.length || Buffer.compare(file.bytes(), model) !== 0) expect(bytesToHex(file.bytes()), `${history}: ${log.join('; ')}`).toBe(bytesToHex(model))
      }
    }
  })

  it('says what a change will allocate: a page it has room in nothing, one a copy shows too all of it again', () => {
    const file = PagedFile.over(new Uint8Array(0), store)
    expect(file.allocates(3, 0, 3)).toBe(4 + ENTRY_BYTES)
    file.write(0, filled(PAGE, 1))
    expect(file.allocates(PAGE, 0, PAGE)).toBe(0)
    const before = file.snapshot()
    expect(file.allocates(PAGE, 10, 1)).toBe(PAGE)
    expect(file.allocates(10, 10, 0)).toBe(PAGE)
    file.write(10, filled(1, 2))
    expect(file.allocates(PAGE, 10, 1)).toBe(0)
    const held = new Set<ArrayBufferLike>()
    for (const one of [file, before]) one.walk({ first: () => true, bytes() {}, buffer: ({ buffer }) => { held.add(buffer) } })
    expect([...held].map(buffer => buffer.byteLength)).toEqual([PAGE, PAGE])
  })
})

describe('the cache of programs runs built', () => {
  it('lets the one used longest ago go past its bytes, and keeps the last whatever its size', () => {
    const cache = new ProgramCache<{ bytes: Uint8Array }>(() => 100), program = (size: number) => ({ bytes: new Uint8Array(size) })
    for (const key of ['a', 'b', 'c']) cache.set(key, program(30))
    cache.get('a')
    cache.set('d', program(30))
    expect(['a', 'b', 'c', 'd'].map(key => cache.get(key) !== undefined)).toEqual([true, false, true, true])
    // One with no room at all counts for half: beside it others stay up to the other half, and starting one of them doesn't cost it
    cache.set('large', program(500))
    expect(['a', 'c', 'd', 'large'].map(key => cache.get(key) !== undefined)).toEqual([false, false, true, true])
    cache.set('e', program(30))
    expect(['d', 'large', 'e'].map(key => cache.get(key) !== undefined)).toEqual([false, true, true])
    // Not used for longest, it goes like any other
    cache.get('e')
    cache.set('f', program(30))
    expect(['large', 'e', 'f'].map(key => cache.get(key) !== undefined)).toEqual([false, true, true])
  })
})
