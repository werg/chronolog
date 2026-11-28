import { afterEach, describe, expect, it, vi } from 'vitest'
import { coordinateNetworkLeader } from './browser-tab-owner.js'

// A minimal in-process Web Locks: exclusive locks, ifAvailable and steal.
function installLocks(): () => void {
  const held = new Map<string, { release: () => void }>()
  const queue = new Map<string, Array<() => void>>()
  const locks = {
    request(name: string, opts: { ifAvailable?: boolean; steal?: boolean }, cb: (lock: unknown) => Promise<void>): Promise<void> {
      const run = (): Promise<void> => new Promise<void>(done => {
        let released = false
        const release = (): void => {
          if (released) return
          released = true
          if (held.get(name)?.release === release) held.delete(name)
          const next = queue.get(name)?.shift()
          next?.()
          done()
        }
        held.set(name, { release })
        void cb({ name }).then(release, release)
      })
      if (opts.steal) { held.get(name)?.release(); return run() }
      if (!held.has(name)) return run()
      if (opts.ifAvailable) return cb(null)
      return new Promise<void>(resolve => { (queue.get(name) ?? queue.set(name, []).get(name)!).push(() => { void run().then(resolve) }) })
    },
  }
  const prev = Object.getOwnPropertyDescriptor(globalThis, 'navigator')
  Object.defineProperty(globalThis, 'navigator', { value: { locks }, configurable: true })
  return () => { if (prev) Object.defineProperty(globalThis, 'navigator', prev); else delete (globalThis as { navigator?: unknown }).navigator }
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
})
