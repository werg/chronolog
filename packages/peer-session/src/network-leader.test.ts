import { afterEach, describe, expect, it, vi } from 'vitest'
import { coordinateNetworkLeader } from './browser-tab-owner.js'

// A minimal in-process Web Locks: exclusive locks, FIFO queued requests (cancelled by `signal`),
// ifAvailable, and steal (the stolen request rejects with AbortError; the queue is untouched).
function installLocks(): () => void {
  type Held = { readonly steal: (error: Error) => void }
  const held = new Map<string, Held>()
  const queue = new Map<string, Array<() => void>>()
  const abortError = (message: string): Error => Object.assign(new Error(message), { name: 'AbortError' })
  const grantNext = (name: string): void => { queue.get(name)?.shift()?.() }
  const locks = {
    request(name: string, opts: { ifAvailable?: boolean; steal?: boolean; signal?: AbortSignal }, cb: (lock: unknown) => Promise<void>): Promise<void> {
      return new Promise<void>((resolve, reject) => {
        const grant = (): void => {
          let settled = false
          const entry: Held = { steal: error => { if (settled) return; settled = true; reject(error) } }
          held.set(name, entry)
          const release = (): void => {
            if (settled) return
            settled = true
            if (held.get(name) === entry) { held.delete(name); grantNext(name) }
            resolve()
          }
          void Promise.resolve(cb({ name })).then(release, release)
        }
        if (opts.signal?.aborted) { reject(abortError('aborted')); return }
        if (opts.steal) {
          const current = held.get(name)
          held.delete(name)
          current?.steal(abortError('stolen'))
          grant()
          return
        }
        if (!held.has(name)) { grant(); return }
        if (opts.ifAvailable) { void Promise.resolve(cb(null)).then(() => resolve(), reject); return }
        const pending = queue.get(name) ?? queue.set(name, []).get(name)!
        const item = (): void => grant()
        pending.push(item)
        opts.signal?.addEventListener('abort', () => {
          const index = pending.indexOf(item)
          if (index >= 0) { pending.splice(index, 1); reject(abortError('aborted')) }
        }, { once: true })
      })
    },
  }
  const prev = Object.getOwnPropertyDescriptor(globalThis, 'navigator')
  Object.defineProperty(globalThis, 'navigator', { value: { locks }, configurable: true })
  return () => { if (prev) Object.defineProperty(globalThis, 'navigator', prev); else delete (globalThis as { navigator?: unknown }).navigator }
}

// One tab's document: its visibility, switched by the test.
function tabDocument(visible: boolean) {
  const listeners = new Set<() => void>()
  const doc = {
    visibilityState: visible ? 'visible' : 'hidden',
    addEventListener(type: string, fn: () => void) { if (type === 'visibilitychange') listeners.add(fn) },
    removeEventListener(type: string, fn: () => void) { listeners.delete(fn) },
    set(next: boolean) { doc.visibilityState = next ? 'visible' : 'hidden'; for (const fn of listeners) fn() },
  }
  return doc
}

describe('coordinateNetworkLeader', () => {
  let restore: (() => void) | undefined
  afterEach(() => { restore?.(); restore = undefined })

  it('reports exactly one leader, and tells every follower tab false once instead of leaving it on its active default', async () => {
    restore = installLocks()
    const roles: boolean[][] = [[], [], []]
    const stops = roles.map((log, i) => coordinateNetworkLeader('profile-a', { tabId: `tab-${i}`, pingTimeoutMs: 20, onRole: active => log.push(active) }))
    await vi.waitFor(() => expect(roles.every(log => log.length > 0)).toBe(true), { timeout: 1000 })
    await new Promise(r => setTimeout(r, 100))
    expect(roles.map(log => log.at(-1)).filter(Boolean)).toHaveLength(1)
    expect(roles[0]).toEqual([true])
    expect(roles[1]).toEqual([false])
    expect(roles[2]).toEqual([false])
    for (const stop of stops) stop()
  })

  it('a single tab becomes leader without first reporting follower', async () => {
    restore = installLocks()
    const log: boolean[] = []
    const stop = coordinateNetworkLeader('profile-b', { onRole: active => log.push(active) })
    await vi.waitFor(() => expect(log).toEqual([true]))
    await new Promise(r => setTimeout(r, 50))
    expect(log).toEqual([true])
    stop()
  })

  it('a follower takes over once the leader stops', async () => {
    restore = installLocks()
    const a: boolean[] = []; const b: boolean[] = []
    const stopA = coordinateNetworkLeader('profile-c', { tabId: 'a', pingTimeoutMs: 20, onRole: v => a.push(v) })
    await vi.waitFor(() => expect(a).toEqual([true]))
    const stopB = coordinateNetworkLeader('profile-c', { tabId: 'b', pingTimeoutMs: 20, onRole: v => b.push(v) })
    await vi.waitFor(() => expect(b).toEqual([false]))
    stopA()
    await vi.waitFor(() => expect(b).toEqual([false, true]))
    stopB()
  })
  it('a hidden follower takes the free lock once its sibling leaves: no visibility condition', async () => {
    restore = installLocks()
    const a: boolean[] = []; const b: boolean[] = []
    const stopA = coordinateNetworkLeader('profile-d', { tabId: 'a', pingTimeoutMs: 20, document: tabDocument(true), onRole: v => a.push(v) })
    await vi.waitFor(() => expect(a).toEqual([true]))
    const stopB = coordinateNetworkLeader('profile-d', { tabId: 'b', pingTimeoutMs: 20, document: tabDocument(false), onRole: v => b.push(v) })
    await vi.waitFor(() => expect(b).toEqual([false]))
    stopA()
    await vi.waitFor(() => expect(b).toEqual([false, true]))
    stopB()
  })

  it('a hidden holder keeps the role while no visible tab wants it, and a visible tab takes it after the grace', async () => {
    restore = installLocks()
    const docA = tabDocument(true), docB = tabDocument(false)
    const a: boolean[] = []; const b: boolean[] = []
    const stopA = coordinateNetworkLeader('profile-e', { tabId: 'a', pingTimeoutMs: 20, hiddenGraceMs: 30, document: docA, onRole: v => a.push(v) })
    await vi.waitFor(() => expect(a).toEqual([true]))
    const stopB = coordinateNetworkLeader('profile-e', { tabId: 'b', pingTimeoutMs: 20, hiddenGraceMs: 30, document: docB, onRole: v => b.push(v) })
    await vi.waitFor(() => expect(b).toEqual([false]))
    docA.set(false)
    await new Promise(r => setTimeout(r, 150))
    expect(a).toEqual([true])
    expect(b).toEqual([false])
    docB.set(true)
    await vi.waitFor(() => expect(b).toEqual([false, true]))
    expect(a).toEqual([true, false])
    // The stolen tab follows, queued: it takes the role back when the thief leaves.
    stopB()
    await vi.waitFor(() => expect(a).toEqual([true, false, true]))
    stopA()
  })

  it('exactly one tab per profile holds the role through leaves, steals and visibility changes', async () => {
    restore = installLocks()
    const n = 4
    const docs = Array.from({ length: n }, (_, i) => tabDocument(i % 2 === 0))
    const role = new Array<boolean>(n).fill(false)
    const stops: Array<(() => void) | null> = docs.map((doc, i) => coordinateNetworkLeader('profile-f', {
      tabId: `t${i}`, pingTimeoutMs: 20, hiddenGraceMs: 20, document: doc, onRole: v => { role[i] = v },
    }))
    const holders = (): number => role.filter(Boolean).length
    const settle = async (): Promise<void> => {
      await vi.waitFor(() => expect(holders()).toBe(1), { timeout: 2000 })
      await new Promise(r => setTimeout(r, 80))
      expect(holders()).toBe(1)
    }
    await settle()
    for (const step of [
      () => docs[0]!.set(false), () => docs[1]!.set(true), () => docs[2]!.set(false), () => docs[3]!.set(true),
    ]) { step(); await settle() }
    for (const i of [role.indexOf(true), role.indexOf(true), role.indexOf(true)]) {
      const index = role.indexOf(true)
      void i
      stops[index]!(); stops[index] = null; role[index] = false
      await settle()
    }
    for (const stop of stops) stop?.()
  })
})
