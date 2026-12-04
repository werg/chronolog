import { describe, expect, it } from 'vitest'
import { createCrossLogWatcher } from './cross-log.js'

describe('createCrossLogWatcher', () => {
  it('enforces monotonic verified state and never trusts stale or spoofed hints', async () => {
    let remote = { revision: 2, digest: 'sha-2', updateAvailable: true, payload: { rev: 2 } }
    let calls = 0
    const watcher = createCrossLogWatcher({
      mode: 'hint-driven',
      checkOnStart: false,
      sources: [{
        sourceId: 'upstream-home',
        kind: 'release-head',
        async check() {
          calls++
          return remote
        },
      }],
    })

    await watcher.checkNow()
    expect(calls).toBe(1)
    expect(watcher.snapshot()['upstream-home']?.verified).toEqual(remote)
    expect(watcher.snapshot()['upstream-home']?.phase).toBe('update-available')

    // Stale hint (revision 1 <= 2) is ignored without re-checking.
    watcher.notifyHint({ sourceId: 'upstream-home', revision: 1 })
    await new Promise(r => setTimeout(r, 20))
    expect(calls).toBe(1)

    // Spoofed higher hint wakes a verified check, but if upstream returns a regressed revision (1 < 2),
    // monotonic guard refuses to regress verified state!
    remote = { revision: 1, digest: 'sha-1', updateAvailable: false, payload: { rev: 1 } }
    watcher.notifyHint({ sourceId: 'upstream-home', revision: 999 })
    await new Promise(r => setTimeout(r, 20))
    expect(calls).toBe(2)
    expect(watcher.snapshot()['upstream-home']?.verified?.revision).toBe(2)
    expect(watcher.snapshot()['upstream-home']?.verified?.digest).toBe('sha-2')

    // Legitimate newer revision advances state monotonically.
    remote = { revision: 3, digest: 'sha-3', updateAvailable: true, payload: { rev: 3 } }
    watcher.notifyHint({ sourceId: 'upstream-home', revision: 3 })
    await new Promise(r => setTimeout(r, 20))
    expect(calls).toBe(3)
    expect(watcher.snapshot()['upstream-home']?.verified?.revision).toBe(3)
    watcher.stop()
  })

  it('ignores external hints in poll (Paranoid) mode and supports explicit checkNow', async () => {
    let calls = 0
    const watcher = createCrossLogWatcher({
      mode: 'poll',
      checkOnStart: false,
      pollIntervalMs: 60_000,
      sources: [{
        sourceId: 'org-template',
        kind: 'observation',
        async check() {
          calls++
          return { revision: calls, digest: `d-${calls}`, updateAvailable: false, payload: null }
        },
      }],
    })

    watcher.notifyHint({ sourceId: 'org-template', revision: 10 })
    await new Promise(r => setTimeout(r, 20))
    expect(calls).toBe(0)

    await watcher.checkNow('org-template')
    expect(calls).toBe(1)
    expect(watcher.snapshot()['org-template']?.phase).toBe('current')
    watcher.stop()
  })

  it('coalesces bursty hints while a check is in flight into a single follow-up pass', async () => {
    let calls = 0
    let releaseFirst!: () => void
    const watcher = createCrossLogWatcher({
      mode: 'hint-driven',
      checkOnStart: false,
      sources: [{
        sourceId: 'template',
        kind: 'release-head',
        async check() {
          calls++
          if (calls === 1) await new Promise<void>(r => { releaseFirst = r })
          return { revision: calls, digest: `rev-${calls}`, updateAvailable: true, payload: calls }
        },
      }],
    })

    const first = watcher.checkNow('template')
    watcher.notifyHint({ sourceId: 'template', revision: 2 })
    watcher.notifyHint({ sourceId: 'template', revision: 3 })
    watcher.notifyHint({ sourceId: 'template', revision: 4 })
    releaseFirst()
    await first
    expect(calls).toBe(2)
    expect(watcher.snapshot()['template']?.verified?.revision).toBe(2)
    watcher.stop()
  })
})
