import { afterEach, describe, expect, it } from 'vitest'
import { perfCounters, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { createWorkerReducerHost, type WorkerReducerHost } from '@chronolog/materializer/reducer-host'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { startPrograms, type NamedProgram } from './log-programs.js'
import { LogService, createLog, createLogIdentity } from './log-session.js'
import { createSourceReducerHost } from './test-reducer-host.js'

// A page's programs start while its log is still being asked for, and on a reducer worker that comes
// up after they ran in the page (docs/PERFORMANCE.md, "Programs started early"). Counted, never timed.

const COUNTER = (note: string): string => `// ${note}
import { step } from 'app/step';
export default {
  reduce(state, tx) { return { ok: true, state: { n: ((state && state.n) || 0) + step(tx.payload.by) } }; },
  query(state) { return state; },
};`
const STEP = 'export const step = by => Number(by);'
const count = (name: string): number => perfCounters()[name] ?? 0
const hosts: WorkerReducerHost[] = []
afterEach(async () => { for (const host of hosts.splice(0)) await host.close() })

async function appCode(cas: ContentAddressedStore, note: string): Promise<NamedProgram> {
  const [counter, step] = [await cas.put(utf8(COUNTER(note)), [], 'public'), await cas.put(utf8(STEP), [], 'public')]
  const module = `cas:sha256-${counter}`
  // Names in the order an app wrote them, not the one the log keeps
  return { module, exportName: 'default', imports: { 'app/step': `cas:sha256-${step}`, 'app/counter': module }, builtins: {}, config: undefined }
}

describe('programs started early', () => {
  it('a log that binds them compiles nothing at its first write; one that binds another version runs that one', async () => {
    for (const [app, bound, compiled] of [['one', 'one', 0], ['two', 'three', 1]] as const) {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const host = createWorkerReducerHost()
      hosts.push(host)
      const sandbox = host.sandbox({})
      await startPrograms([await appCode(cas, app)], { cas, sandbox })
      sandbox.dispose()

      const program = await appCode(cas, bound)
      const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity()
      const genesis = await createLog(service, { creator: owner, creatorAccountId: 'owner', domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
      const session = await LogApplicationSession.open({ genesis, identity: owner, host: service, store: new MemoryBytesStore(), cas, reducerHost: host, syncIntervalMs: 0 })
      try {
        const captures = count('vm.image.capture')
        await session.bindTopic({ domain: 'app', topic: 'counter', module: program.module, imports: program.imports, initialState: { n: 0 } })
        await session.sync()
        await (await session.submit({ updates: [{ topic: 'counter', command: 'add', input: { by: 2 } }] })).materialized()
        expect(session.topic('counter')).toEqual({ n: 2 })
        expect(count('vm.image.capture') - captures).toBe(compiled)
      } finally { await session.close() }
    }
  })

  it('stops between two programs once told to, and leaves one that does not load to its first call', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()
    const [first, second] = [await appCode(cas, 'first'), await appCode(cas, 'second')]
    const absent = { ...first, module: `cas:sha256-${'0'.repeat(64)}` }
    try {
      const before = count('vm.image.capture')
      const stop = new AbortController()
      const started = startPrograms([absent, first, second], { cas, sandbox, signal: stop.signal })
      while (count('vm.image.capture') === before) await new Promise(resolve => setTimeout(resolve, 0))
      stop.abort()
      await started
      expect(count('vm.image.capture') - before).toBe(1)
      await startPrograms([second], { cas, sandbox, signal: stop.signal })
      expect(count('vm.image.capture') - before).toBe(1)
    } finally { sandbox.dispose() }
  })

  it('a worker that comes up after a program ran in the page starts it, so the first call there compiles nothing', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const program = await appCode(cas, 'worker')
    const host = createSourceReducerHost({ deferStart: true, maxWorkers: 1 })
    hosts.push(host)
    const sandbox = host.sandbox({})
    const call = (by: number) => sandbox.invoke({
      imports: program.imports, builtins: {}, moduleSpecifier: program.module, exportName: 'default', method: 'reduce', state: null, payload: { by },
      logId: 'a'.repeat(64), topics: {}, executionState: null, publicOnly: false, cas, casPartition: 'public', maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1_000_000, readOnly: false,
      tx: { logId: 'a'.repeat(64), author: 'b'.repeat(3904), authorTimestampMs: 1, opId: 'c'.repeat(64), operationId: 'one' },
    })
    expect(await call(1)).toMatchObject({ ok: true, value: { state: { n: 1 } } })
    expect(host.poolStats()).toMatchObject({ workerCalls: 0, inProcessCalls: 1 })
    const starts = count('vm.start')
    host.start()
    for (let i = 0; i < 2_000 && count('vm.start') === starts; i += 1) await new Promise(resolve => setTimeout(resolve, 10))
    expect(count('vm.start') - starts).toBe(1)
    const captures = count('vm.image.capture')
    expect(await call(2)).toMatchObject({ ok: true, value: { state: { n: 2 } } })
    expect(host.poolStats().inProcessCalls, 'on the worker').toBe(1)
    expect(count('vm.image.capture') - captures).toBe(0)
  }, 60_000)
})
