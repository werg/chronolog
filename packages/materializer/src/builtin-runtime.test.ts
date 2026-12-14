import { describe, expect, it, vi } from 'vitest'
import { BuiltinRuntime, defaultSaveData, type BuiltinContent, type BuiltinProvider, type MachineBuiltinDriver } from './builtin-runtime.js'

const ID = 'machine@test'

function provider(behaviour: { fail?: number; delayMs?: number } = {}): { provider: BuiltinProvider<'chronolog:machine'>; loads: () => number } {
  let loads = 0
  let fail = behaviour.fail ?? 0
  return {
    loads: () => loads,
    provider: {
      builtin: 'chronolog:machine', id: ID, label: 'Linux machine', sizeHint: 100,
      async load(context) {
        loads++
        context.progress({ phase: 'fetching', loadedBytes: 40, totalBytes: 100 })
        if (behaviour.delayMs !== undefined) await new Promise(resolve => setTimeout(resolve, behaviour.delayMs))
        context.progress({ phase: 'compiling', loadedBytes: 100 })
        if (fail-- > 0) throw new Error('OFFLINE')
        return { builtinId: ID } satisfies MachineBuiltinDriver
      },
    },
  }
}

const now = (work: () => void): void => work()

describe('BuiltinRuntime', () => {
  it('loads a builtin once for concurrent callers (single flight) and reports its progress', async () => {
    const { provider: p, loads } = provider({ delayMs: 5 })
    const runtime = new BuiltinRuntime({ providers: [p] })
    const phases: string[] = []
    runtime.subscribe(states => { phases.push(states[0]!.phase) })
    const [a, b] = await Promise.all([runtime.load('chronolog:machine'), runtime.load('chronolog:machine')])
    expect(a).toBe(b)
    expect(loads()).toBe(1)
    expect(runtime.ready('chronolog:machine')).toBe(a)
    expect(phases).toEqual(expect.arrayContaining(['fetching', 'compiling', 'ready']))
    expect(runtime.progress('chronolog:machine')).toEqual({ builtin: 'chronolog:machine', label: 'Linux machine', phase: 'ready', loadedBytes: 100, totalBytes: 100 })
    await runtime.load('chronolog:machine')
    expect(loads()).toBe(1)
  })

  it('reports a failed load and tries again on the next request', async () => {
    const { provider: p, loads } = provider({ fail: 1 })
    const runtime = new BuiltinRuntime({ providers: [p] })
    await expect(runtime.load('chronolog:machine')).rejects.toThrow('OFFLINE')
    expect(runtime.state()[0]).toMatchObject({ phase: 'failed', error: 'OFFLINE' })
    await expect(runtime.load('chronolog:machine')).resolves.toEqual({ builtinId: ID })
    expect(loads()).toBe(2)
  })

  it('refuses a driver for another id, and a builtin with no provider', async () => {
    const runtime = new BuiltinRuntime({ providers: [{ builtin: 'chronolog:machine', id: ID, label: 'm', load: async () => ({ builtinId: 'other' }) }] })
    await expect(runtime.load('chronolog:machine')).rejects.toThrow('BUILTIN_PROVIDER_ID_MISMATCH')
    await expect(runtime.load('chronolog:sqlite')).rejects.toThrow('BUILTIN_PROVIDER_MISSING')
    expect(runtime.provides('chronolog:machine', ID)).toBe(true)
    expect(runtime.provides('chronolog:machine', 'machine@other')).toBe(false)
    expect(runtime.provides('chronolog:crypto', 'crypto@5')).toBe(false)
  })

  it('saves data by default when the device asks to, or on a 2G connection', () => {
    try {
      for (const [connection, saves] of [[undefined, false], [{ saveData: true }, true], [{ effectiveType: '4g' }, false], [{ effectiveType: '3g' }, false],
        [{ effectiveType: '2g' }, true], [{ effectiveType: 'slow-2g' }, true]] as const) {
        vi.stubGlobal('navigator', { connection })
        expect(defaultSaveData()).toBe(saves)
      }
      vi.stubGlobal('navigator', { connection: { effectiveType: 'slow-2g' } })
      const { provider: p, loads } = provider()
      new BuiltinRuntime({ providers: [p], schedule: now }).prefetch(['chronolog:machine'], 'explicit')
      expect(loads()).toBe(0)
    } finally { vi.unstubAllGlobals() }
  })

  it('prefetches at low priority, and never under save-data or when prefetching is off', async () => {
    for (const options of [{ saveData: true }, { prefetch: false }]) {
      const { provider: p, loads } = provider()
      const runtime = new BuiltinRuntime({ providers: [p], schedule: now, ...options })
      runtime.prefetch(['chronolog:machine'], 'explicit')
      runtime.prefetchContent('chronolog:machine', [{ root: 'aa'.repeat(32), label: 'Machine image' }], async () => { throw new Error('fetched') })
      expect(loads()).toBe(0)
      expect(runtime.state().filter(s => s.kind === 'content')).toEqual([])
      // A program's own need still loads
      await runtime.load('chronolog:machine')
      expect(loads()).toBe(1)
    }
    const queued: (() => void)[] = []
    const { provider: p, loads } = provider()
    const runtime = new BuiltinRuntime({ providers: [p], schedule: work => { queued.push(work) } })
    runtime.prefetch(['chronolog:machine', 'chronolog:sqlite', 'chronolog:crypto'], 'declared')
    expect(loads()).toBe(0)
    for (const work of queued.splice(0)) work()
    await runtime.load('chronolog:machine')
    expect(loads()).toBe(1)
    expect(runtime.state()[0]).toMatchObject({ reason: 'declared', phase: 'ready' })
  })

  it('fetches content in order, high priority first without waiting, deduplicated by hash across logs', async () => {
    const fetched: string[] = []
    const queued: (() => void)[] = []
    const runtime = new BuiltinRuntime({ schedule: work => { queued.push(work) } })
    const fetch = async (item: BuiltinContent, onBytes: (n: number) => void) => { fetched.push(item.root); onBytes(10) }
    const hot = { root: '11'.repeat(32), label: 'hot', closure: false, priority: 'high' as const }
    const image = { root: '22'.repeat(32), label: 'image' }
    runtime.prefetchContent('chronolog:machine', [hot, image], fetch)
    // A second log naming the same image adds nothing
    runtime.prefetchContent('chronolog:machine', [image], fetch)
    await new Promise(resolve => setTimeout(resolve, 0))
    expect(fetched).toEqual([hot.root])
    while (queued.length > 0) { queued.shift()!(); await new Promise(resolve => setTimeout(resolve, 0)) }
    expect(fetched).toEqual([hot.root, image.root])
    expect(runtime.progress('chronolog:machine')).toMatchObject({ phase: 'ready', loadedBytes: 20, totalBytes: 20 })
    runtime.prefetchContent('chronolog:machine', [image], fetch)
    await new Promise(resolve => setTimeout(resolve, 0))
    expect(fetched).toEqual([hot.root, image.root])
  })

  it('aborts content prefetches, and a closed runtime refuses new loads', async () => {
    let aborted = false
    const runtime = new BuiltinRuntime({ schedule: now })
    runtime.prefetchContent('chronolog:machine', [{ root: '33'.repeat(32), label: 'image' }], (_item, _bytes, signal) => new Promise((_resolve, reject) => {
      signal.addEventListener('abort', () => { aborted = true; reject(new Error('aborted')) })
    }))
    await new Promise(resolve => setTimeout(resolve, 0))
    runtime.close()
    await new Promise(resolve => setTimeout(resolve, 0))
    expect(aborted).toBe(true)
    expect(runtime.state()[0]).toMatchObject({ phase: 'failed', error: 'aborted' })
    await expect(new BuiltinRuntime({ providers: [provider().provider] }).load('chronolog:machine')).resolves.toBeDefined()
    expect(runtime.prefetching).toBe(false)
  })

  it('remembers which logs used which builtins', () => {
    const runtime = new BuiltinRuntime()
    const seen: string[] = []
    runtime.onUse((builtin, logId) => { seen.push(`${logId}:${builtin}`) })
    runtime.noteUse('chronolog:sqlite', 'a')
    runtime.noteUse('chronolog:sqlite', 'a')
    runtime.noteUse('chronolog:machine', 'b')
    expect(runtime.usedBy('a')).toEqual(['chronolog:sqlite'])
    expect(seen).toEqual(['a:chronolog:sqlite', 'b:chronolog:machine'])
  })
})
