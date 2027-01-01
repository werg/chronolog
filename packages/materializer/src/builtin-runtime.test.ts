import { describe, expect, it } from 'vitest'
import type { SqliteBuiltinDriver } from './quickjs-sandbox.js'
import { BuiltinRuntime, type BuiltinProvider } from './builtin-runtime.js'

const ID = 'sqlite@test'

function provider(behaviour: { fail?: number; delayMs?: number } = {}): { provider: BuiltinProvider<'chronolog:sqlite'>; loads: () => number } {
  let loads = 0
  let fail = behaviour.fail ?? 0
  return {
    loads: () => loads,
    provider: {
      builtin: 'chronolog:sqlite', id: ID, label: 'SQLite', sizeHint: 100,
      async load(context) {
        loads++
        context.progress({ phase: 'fetching', loadedBytes: 40, totalBytes: 100 })
        if (behaviour.delayMs !== undefined) await new Promise(resolve => setTimeout(resolve, behaviour.delayMs))
        context.progress({ phase: 'compiling', loadedBytes: 100 })
        if (fail-- > 0) throw new Error('OFFLINE')
        return { builtinId: ID } as SqliteBuiltinDriver
      },
    },
  }
}

describe('BuiltinRuntime', () => {
  it('loads a builtin once for concurrent callers (single flight) and reports its progress', async () => {
    const { provider: p, loads } = provider({ delayMs: 5 })
    const runtime = new BuiltinRuntime({ providers: [p] })
    const phases: string[] = []
    runtime.subscribe(states => { phases.push(states[0]!.phase) })
    const [a, b] = await Promise.all([runtime.load('chronolog:sqlite'), runtime.load('chronolog:sqlite')])
    expect(a).toBe(b)
    expect(loads()).toBe(1)
    expect(runtime.ready('chronolog:sqlite')).toBe(a)
    expect(phases).toEqual(expect.arrayContaining(['fetching', 'compiling', 'ready']))
    expect(runtime.progress('chronolog:sqlite')).toEqual({ builtin: 'chronolog:sqlite', label: 'SQLite', phase: 'ready', loadedBytes: 100, totalBytes: 100 })
    await runtime.load('chronolog:sqlite')
    expect(loads()).toBe(1)
  })

  it('reports a failed load and tries again on the next request', async () => {
    const { provider: p, loads } = provider({ fail: 1 })
    const runtime = new BuiltinRuntime({ providers: [p] })
    await expect(runtime.load('chronolog:sqlite')).rejects.toThrow('OFFLINE')
    expect(runtime.state()[0]).toMatchObject({ phase: 'failed', error: 'OFFLINE' })
    await expect(runtime.load('chronolog:sqlite')).resolves.toEqual({ builtinId: ID })
    expect(loads()).toBe(2)
  })

  it('a load that comes while a cancelled prefetch ends gets a driver', async () => {
    let loads = 0
    const runtime = new BuiltinRuntime({
      schedule: task => { task() },
      providers: [{
        builtin: 'chronolog:sqlite', id: ID, label: 'SQLite',
        load: ({ signal }) => ++loads > 1 ? Promise.resolve({ builtinId: ID } as SqliteBuiltinDriver)
          : new Promise((_resolve, reject) => { signal.addEventListener('abort', () => { setTimeout(() => { reject(new Error('ABORTED')) }, 1) }) }),
      }],
    })
    runtime.prefetch(['chronolog:sqlite'])
    runtime.abortPrefetches()
    await expect(runtime.load('chronolog:sqlite')).resolves.toEqual({ builtinId: ID })
    expect(loads).toBe(2)
  })

  it('refuses a driver for another builtin id', async () => {
    const runtime = new BuiltinRuntime({ providers: [{ builtin: 'chronolog:sqlite', id: ID, label: 'm', load: async () => ({ builtinId: 'other' }) as SqliteBuiltinDriver }] })
    await expect(runtime.load('chronolog:sqlite')).rejects.toThrow('BUILTIN_PROVIDER_ID_MISMATCH')
  })
})
