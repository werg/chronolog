import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { DueWork } from './due-work.js'

beforeEach(() => { vi.useFakeTimers() })
afterEach(() => { vi.useRealTimers() })

it('does what is due first under a name, once, and lets a later one come after it', async () => {
  const due = new DueWork(), done: string[] = [], work = (what: string) => () => { done.push(what) }
  due.in('look', 100, work('second'))
  due.in('look', 50, work('first'))
  due.in('look', 80, work('too late to be first'))
  due.in('other', 60, work('other'))
  await vi.advanceTimersByTimeAsync(1_000)
  expect(done).toEqual(['first', 'other'])
  expect(due.has('look')).toBe(false)
  due.in('look', 10, work('again'))
  await vi.advanceTimersByTimeAsync(10)
  expect(done).toEqual(['first', 'other', 'again'])
})

it('does nothing that was dropped, and nothing at all after its end', async () => {
  const due = new DueWork(), work = vi.fn()
  due.in('dropped', 10, work)
  due.drop('dropped')
  due.in('waits', 10, work)
  due.end()
  due.in('later', 10, work)
  await vi.advanceTimersByTimeAsync(1_000)
  expect(work).not.toHaveBeenCalled()
  expect(vi.getTimerCount()).toBe(0)
})
