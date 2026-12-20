import { afterEach, expect, it } from 'vitest'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { BuiltinRuntime } from './builtin-runtime.js'
import { createWorkerReducerHost, type ReducerWorkerEndpoint, type WorkerReducerHost } from './reducer-host.js'
import type { ReducerInvocationInput } from './quickjs-sandbox.js'
import type { SqliteBuiltinDriver } from './sqlite-driver.js'

// A page-log session's reducer workers take SQLite's compiled module from the session's builtin
// runtime (one download and compile per device), never compile their own: a worker that asks for
// SQLite gets the module posted before the answer, and a later worker gets it with its open.

const SQLITE_ID = DEFAULT_RUNTIME_MANIFEST.builtins['chronolog:sqlite']!
const MODULE = new WebAssembly.Module(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]))

type Message = { readonly t: string; readonly id?: number; readonly rid?: number; readonly module?: unknown; readonly options?: { readonly sessionSqlite?: boolean } }

/** A worker that, on each call, asks the session for SQLite (as a sandbox importing it would) when `asks`, then answers. */
function fakeWorker(log: Message[], asks: boolean): () => ReducerWorkerEndpoint {
  return () => {
    let toHost: ((message: unknown) => void) | undefined
    const post = (message: unknown) => { queueMicrotask(() => toHost?.(message)) }
    const done = (id: number) => post({ t: 'done', id, value: { ok: true, value: null }, puts: [], reads: [], perf: {} })
    const reads = new Map<number, number>()
    setTimeout(() => toHost?.({ t: 'ready' }), 0)
    return {
      postMessage: raw => {
        const message = raw as Message
        log.push(message)
        if (message.t === 'invoke') {
          if (!asks) { done(message.id!); return }
          reads.set(reads.size + 1, message.id!)
          post({ t: 'read', rid: reads.size, id: message.id, read: { kind: 'builtin', payload: { builtin: 'chronolog:sqlite' } } })
        }
        if (message.t === 'read' && reads.has(message.rid!)) done(reads.get(message.rid!)!)
      },
      onMessage: listener => { toHost = listener },
      onError: () => undefined,
      terminate: () => undefined,
    }
  }
}

function sessionRuntime(withSqlite: boolean): { readonly builtins: BuiltinRuntime; readonly loads: () => number } {
  let loads = 0
  const builtins = new BuiltinRuntime({
    prefetch: false,
    providers: withSqlite ? [{
      builtin: 'chronolog:sqlite', id: SQLITE_ID, label: 'SQLite',
      load: async () => { loads++; return { builtinId: SQLITE_ID, wasmModule: MODULE, openDb: () => { throw new Error('unused') } } as SqliteBuiltinDriver },
    }] : [],
  })
  return { builtins, loads: () => loads }
}

const hosts: WorkerReducerHost[] = []
afterEach(async () => { for (const host of hosts.splice(0)) await host.close() })

async function callOnWorker(builtins: BuiltinRuntime, log: Message[], asks: boolean): Promise<void> {
  const host = createWorkerReducerHost({ spawn: fakeWorker(log, asks), maxWorkers: 1, startupTimeoutMs: 5_000 })
  hosts.push(host)
  const sandbox = host.sandbox({ builtins })
  host.start()
  for (let i = 0; i < 500 && !host.workersReady; i++) await new Promise(resolve => setTimeout(resolve, 2))
  expect(host.workersReady).toBe(true)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const input = {
    imports: {}, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'app', exportName: 'default', method: 'reduce',
    state: null, logId: 'a'.repeat(64), publicOnly: false, executionState: null, topics: {}, cas, casPartition: 'public',
    tx: { logId: 'a'.repeat(64), author: 'b'.repeat(64), authorTimestampMs: 1, opId: 'c'.repeat(64), operationId: 'c'.repeat(64) },
    payload: null, maxFuel: 1_000, maxMemoryBytes: 1 << 24, readOnly: false,
  } as unknown as ReducerInvocationInput
  expect(await sandbox.invoke(input)).toEqual({ ok: true, value: null })
  expect(log.some(m => m.t === 'invoke')).toBe(true)
}

it('hands every reducer worker the session runtime\'s compiled SQLite module: before the answer to the first, with the open to the next', async () => {
  const { builtins, loads } = sessionRuntime(true)
  const first: Message[] = []
  await callOnWorker(builtins, first, true)
  expect(first.find(m => m.t === 'open')?.options?.sessionSqlite).toBe(true)
  const posted = first.findIndex(m => m.t === 'sqlite')
  expect(posted).toBeGreaterThanOrEqual(0)
  expect(first[posted]!.module).toBe(MODULE)
  // Posted before the read's answer: the worker instantiates it, never compiles its own
  expect(posted).toBeLessThan(first.findIndex(m => m.t === 'read'))
  expect(loads()).toBe(1)

  // A second worker gets the same module with its open, without asking or another load
  const second: Message[] = []
  await callOnWorker(builtins, second, false)
  const sent = second.findIndex(m => m.t === 'sqlite')
  expect(sent).toBeGreaterThanOrEqual(0)
  expect(second[sent]!.module).toBe(MODULE)
  expect(sent).toBeLessThan(second.findIndex(m => m.t === 'open'))
  expect(loads()).toBe(1)
})

it('sends no module and no session-SQLite flag when the session runtime has no SQLite provider', async () => {
  const { builtins } = sessionRuntime(false)
  const log: Message[] = []
  await callOnWorker(builtins, log, false)
  expect(log.find(m => m.t === 'open')?.options?.sessionSqlite).toBeUndefined()
  expect(log.some(m => m.t === 'sqlite')).toBe(false)
})
