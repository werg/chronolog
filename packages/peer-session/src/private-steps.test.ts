/** Steps of a private state as a person's own device makes them (docs/PRIVATE_STATE.md): with the real prover on a worker, and the real check on every device. */
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import { Worker } from 'node:worker_threads'
import { expect, it, type TestContext, vi } from 'vitest'
import { createWasiRunLane, putWasiProcV3Descriptor, STANDARD_MODULE_IMPORTS, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { casRef, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { seedStandardModules } from '../../materializer/src/std-modules.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { amount, h } from './private-state-fixture.js'
import { advanceInput, privateHead } from './private-state.js'
import { privateStep } from './private-steps.js'
import { nodeReducerEndpoint } from './reducer-endpoints.js'

/** A run-lane worker from source (a test runs TypeScript). */
function lane(context: TestContext) {
  const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx/esm/api')).href, entry = new URL('./reducer-worker-serve.ts', import.meta.url).href
  const code = `
    const { parentPort, workerData } = require('node:worker_threads');
    import(${JSON.stringify(tsx)}).then(m => m.register()).then(() => import(${JSON.stringify(entry)})).then(({ serveReducerWorkerPort }) => {
      serveReducerWorkerPort({
        postMessage: (message, transfer) => parentPort.postMessage(message, transfer ?? []),
        onMessage: listener => parentPort.on('message', listener),
      }, workerData.lane);
    });`
  const made = createWasiRunLane(() => nodeReducerEndpoint(new Worker(code, { eval: true, workerData: { lane: 'run' } })))
  context.onTestFinished(() => { made.close() })
  return made
}

it('go into the log at once, and count on every device when their proofs are there', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner' })
  const device = async (identity: ReturnType<typeof createLogIdentity>) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: { policy: { mode: 'execute' }, runLane: lane(context) } })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const app = await device(owner), put = async (url: string) => casRef((await putBlobDag(app.cas, new Uint8Array(readFileSync(new URL(url, import.meta.url))), 'public')).hash)
  const program = await put('../wasm/private-balance.wasm')
  const checker = await putWasiProcV3Descriptor(app.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: await put('../../materializer/assets/wasi-process-zk.wasm'), maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 500_000_000,
  }, 'public')
  await seedStandardModules(app.cas)
  const start = privateHead(h(1), amount(100n)), module = STANDARD_MODULE_IMPORTS['chronolog/private-state']!
  const bind = (topic: string, config: object) => app.session.bindTopic({ topic, module, initialState: { head: start }, config: { program, ...config } })
  expect((await bind('purse', { checker, derive: { descriptors: [checker] } })).ok).toBe(true)
  expect((await bind('open', { members: [owner.id], needs: 1 })).ok).toBe(true)
  await app.sync()
  const state = (of: LogApplicationSession) => of.session.query('purse', null) as Promise<Record<string, unknown>>
  const step = (from: number, has: bigint, takes: bigint) => ({ topic: 'purse', command: 'advance' as const, input: advanceInput({ key: h(from), state: amount(has), nextKey: h(from + 1), asks: amount(takes) }) })

  // What the program refuses never gets to the log, and nor does a step of a topic that goes by people's word
  await expect(app.privateStep(step(1, 100n, 101n))).rejects.toMatchObject({ code: 'PRIVATE_STEP_REFUSED' })
  await expect(app.privateStep({ ...step(1, 100n, 1n), topic: 'open' })).rejects.toMatchObject({ code: 'PRIVATE_STEP_TOPIC' })
  // One whose proof is stopped stays its author's word
  const stop = new AbortController(), stopped = await app.privateStep({ ...step(1, 100n, 1n), signal: stop.signal })
  stop.abort()
  await expect(stopped.proven).rejects.toMatchObject({ name: 'AbortError' })

  // One that is too large for the prover says so, and stays there too
  const large = await privateStep(app, { prove: () => Promise.reject(new Error('WASM_NATIVE_TOO_LARGE: too large')) }, step(1, 100n, 2n))
  await expect(large.proven).rejects.toMatchObject({ code: 'PRIVATE_STEP_TOO_LARGE' })

  const made = await app.privateStep({ ...step(1, 100n, 30n), says: { to: 'ben' } })
  expect(await made.shown.materialized()).toMatchObject({ outcome: 'accepted' })
  const unproven = await state(app)
  expect(unproven).toMatchObject({ head: start, unproven: { [owner.id]: [stopped, large, made].map(({ run }) => ({ run })) } })
  expect(unproven).not.toHaveProperty('steps')
  expect(await (await made.proven).materialized()).toMatchObject({ outcome: 'accepted' })
  const now = await state(app)
  expect(now).toMatchObject({ head: privateHead(h(2), amount(70n)), steps: 1, says: { taken: '30' }, unproven: { [owner.id]: [{ run: stopped.run }, { run: large.run }] } })
  await app.sync()

  const other = await device(createLogIdentity())
  // It checks the proof itself, so its state comes a moment after the log
  await vi.waitFor(async () => { expect(await state(other)).toEqual(now) }, { timeout: 60_000, interval: 200 })
}, 300_000)
