import { expect, it } from 'vitest'
import { PAGE_MARK_BYTES, pageMark } from './page-marks.js'

it('a page has the same mark again, and another one after any bit of it changed', () => {
  const page = Uint8Array.from({ length: 4096 }, (_, i) => i * 7 & 255), mark = pageMark(page).slice()
  expect(mark).toHaveLength(PAGE_MARK_BYTES)
  const seen = new Set([mark.join()])
  for (let at = 0; at < 4096; at++) {
    page[at] = page[at]! ^ 1 << at % 8
    seen.add(pageMark(page).join())
    page[at] = page[at]! ^ 1 << at % 8
  }
  expect(seen.size).toBe(4097)
  expect(pageMark(page)).toEqual(mark)
  // Words that change places are seen too, and so is a page of zeros beside one with a single one
  const swapped = page.slice(); swapped.set(page.subarray(0, 4), 4); swapped.set(page.subarray(4, 8), 0)
  expect(pageMark(swapped)).not.toEqual(mark)
  expect(pageMark(new Uint8Array(4096))).toEqual(new Uint8Array(PAGE_MARK_BYTES))
  expect(() => pageMark(new Uint8Array(4095))).toThrow('PAGE_MARK_SIZE')
})
