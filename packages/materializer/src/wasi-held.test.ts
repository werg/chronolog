import { bytesToHex } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { BytesMarks, resizeFd, writeFd, type OpenBytes } from './wasi-held.js'
import { ProgramCache } from './wasi-proc-v3.js'

// Undoing what a child did to an open file, against a model that copies the file at each mark.

const opened = (): OpenBytes & { marks: BytesMarks } => ({ data: new Uint8Array(0), marks: new BytesMarks(() => {}) })
const filled = (length: number, value: number) => new Uint8Array(length).fill(value)

describe('the marks on an open file', () => {
  it('undo a page an inner level kept that goes on past the end the file had', () => {
    const file = opened()
    writeFd(file, 0, filled(5000, 1))
    writeFd(file, 5000, filled(100, 1))
    const before = file.data
    file.marks.mark(file.data)
    writeFd(file, 8500, filled(100, 2))
    expect(file.data.buffer).toBe(before.buffer) // written in the room past the end
    file.marks.mark(file.data)
    writeFd(file, 4096, filled(10, 3))
    file.marks.keep()
    file.marks.undo()
    file.data = before
    expect(file.data).toEqual(filled(5100, 1))
    // The room is zeros again: a write further on leaves a hole that reads as zeros
    writeFd(file, 9000, filled(1, 4))
    expect(file.data.subarray(5100, 9000).every(byte => byte === 0)).toBe(true)
  })

  it('give back every file as it was, whatever was written, cut, kept and undone', () => {
    let state = 0
    const below = (n: number): number => { // mulberry32
      state = state + 0x6d2b79f5 | 0
      let t = Math.imul(state ^ state >>> 15, 1 | state)
      t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t
      return ((t ^ t >>> 14) >>> 0) % n
    }
    // About one history in a thousand keeps a page that goes on past an outer level's end
    for (let history = 1; history <= 10_000; history++) {
      state = history * 7919
      const file = opened(), marks: { data: Uint8Array; model: Uint8Array }[] = [], log: string[] = []
      // Written twice, so its buffer has room past its end
      writeFd(file, 0, filled(5000, 1))
      writeFd(file, 5000, filled(100, 1))
      let model: Uint8Array = file.data.slice()
      for (let step = 0; step < 30; step++) {
        const what = below(10)
        if (what < 5) {
          const at = below(4) > 0 ? below(10_200) : file.data.length, bytes = filled(1 + below(100), 1 + below(255))
          log.push(`write ${at}+${bytes.length}`)
          writeFd(file, at, bytes)
          const next = new Uint8Array(Math.max(model.length, at + bytes.length))
          next.set(model)
          next.set(bytes, at)
          model = next
        } else if (what === 5) {
          const length = below(10_200)
          log.push(`cut ${length}`)
          resizeFd(file, length)
          const next = new Uint8Array(length)
          next.set(model.subarray(0, length))
          model = next
        } else if (what < 8) {
          log.push('mark')
          file.marks.mark(file.data)
          marks.push({ data: file.data, model })
        } else if (marks.length > 0) {
          const mark = marks.pop()!
          if (below(2) > 0) {
            log.push('undo')
            file.marks.undo()
            file.data = mark.data
            model = mark.model
          } else {
            log.push('keep')
            file.marks.keep()
          }
        }
        if (Buffer.compare(file.data, model) !== 0) expect(bytesToHex(file.data), `${history}: ${log.join('; ')}`).toBe(bytesToHex(model))
      }
    }
  })
})

describe('the cache of programs runs built', () => {
  it('lets the one used longest ago go past its bytes, and keeps the last whatever its size', () => {
    const cache = new ProgramCache<{ bytes: Uint8Array }>(100), program = (size: number) => ({ bytes: new Uint8Array(size) })
    for (const key of ['a', 'b', 'c']) cache.set(key, program(30))
    cache.get('a')
    cache.set('d', program(30))
    expect(['a', 'b', 'c', 'd'].map(key => cache.get(key) !== undefined)).toEqual([true, false, true, true])
    cache.set('large', program(500))
    expect(['a', 'c', 'd', 'large'].map(key => cache.get(key) !== undefined)).toEqual([false, false, false, true])
  })
})
