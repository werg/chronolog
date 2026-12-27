// A device of `tools/test-paused-reads.ts`: a session in a Worker, with its store in IndexedDB, whose steps run in reducer
// Workers, as a page has it. They start from this same script. With `?starts-again` none of them can pause.
import { createLogIdentity, LogApplicationSession, resetPerfCounters } from '@chronolog/peer-session'
import { createBrowserReducerHost, isReducerWorkerScope } from '@chronolog/peer-session/worker'
import { connectLogService, decodeLogWire, IndexedDbBytesStore } from '../../packages/peer-session/src/log-service.js'
import { serveReducerWorkerScope, type ReducerWorkerScope } from '../../packages/peer-session/src/reducer-worker-serve.js'
import { known, runReader, stops } from '../../packages/verify/src/paused-reads.fixture.js'
import type { PausedReadsLog } from '../test-paused-reads.js'

const engine = WebAssembly as { Suspending?: unknown; promising?: unknown }
if (self.location.search === '?starts-again') delete engine.Suspending

function serveDevice() {
  let app: LogApplicationSession | undefined, log: PausedReadsLog | undefined, reducerHost: ReturnType<typeof createBrowserReducerHost> | undefined
  let calls = { workerCalls: 0, inProcessCalls: 0 }
  const device = (): LogApplicationSession => { if (app === undefined) throw new Error('DEVICE_CLOSED'); return app }
  const methods = {
    canPause: () => engine.Suspending !== undefined && engine.promising !== undefined,
    /** A session as the page has it when it is opened: what its store holds, and nothing in memory. */
    async open() {
      log ??= decodeLogWire(await (await fetch('/setup')).text()) as PausedReadsLog
      reducerHost = createBrowserReducerHost()
      app = await LogApplicationSession.open({ genesis: log.genesis, identity: createLogIdentity(log.seeds), host: connectLogService(`${self.location.origin}/log`, { signals: false }),
        store: await IndexedDbBytesStore.open('device', { create: true }), syncIntervalMs: 0, prefetch: false, reducerHost, derive: { policy: { mode: 'execute' }, attest: 'all' } })
      // What is called before a Worker listens runs in the session's: opening already did what the log held
      while (!reducerHost.workersReady) {
        if (reducerHost.degraded) throw new Error('NO_REDUCER_WORKERS')
        await new Promise(resolve => { setTimeout(resolve, 10) })
      }
      resetPerfCounters()
      calls = reducerHost.poolStats()
    },
    async close() { await device().close(); await reducerHost?.close(); app = undefined },
    run: (pid: string) => runReader(device(), log!.descriptorRef, pid),
    sync: () => device().sync().then(() => undefined),
    known: () => known(device()),
    /** Since it was opened, with the calls that ran in reducer Workers and in the session's. */
    stops: () => {
      const { workerCalls, inProcessCalls } = reducerHost!.poolStats()
      return { ...stops(), inWorkers: workerCalls - calls.workerCalls, inSession: inProcessCalls - calls.inProcessCalls }
    },
  }
  self.onmessage = (event: MessageEvent<{ readonly method: keyof typeof methods; readonly args: readonly unknown[] }>) => {
    const { method, args } = event.data
    void (async () => (methods[method] as (...args: readonly unknown[]) => unknown)(...args))()
      .then(value => { self.postMessage({ value }) }, (error: unknown) => { self.postMessage({ error: error instanceof Error ? error.stack ?? error.message : String(error) }) })
  }
  return methods
}
if (isReducerWorkerScope()) serveReducerWorkerScope(self as unknown as ReducerWorkerScope)
else serveDevice()
export type DeviceMethods = ReturnType<typeof serveDevice>
