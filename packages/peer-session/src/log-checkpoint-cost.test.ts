import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, putWasiProcV3Descriptor } from '@chronolog/materializer'
import { casRef, MemoryBytesStore, putBlobDag, putPackageDag } from '@chronolog/records'
import { expect, it } from 'vitest'
import { section, sleb, str } from '../../materializer/src/wasi-process-test-fixture.js'
import { notaryPolicy } from './log-anchors.js'
import { CHECKPOINT_TAIL_FUEL, LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

const REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    if (tx.payload.run !== true) return { ok: true, state: (state ?? 0) + 1 };
    const result = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['count'], intentId: tx.opId, timeMs: tx.clockMs }, context: null });
    return result.rejected ? { ok: false, code: result.rejected } : { ok: true, state: (state ?? 0) + 1 };
  },
  query(state) { return state; },
};
`

/** Counts down from `turns`, five instructions each. */
const counts = (turns: number): Uint8Array => {
  const body = [1, 1, 0x7f, 0x41, ...sleb(turns), 0x21, 0, 0x03, 0x40, 0x20, 0, 0x41, 1, 0x6b, 0x22, 0, 0x0d, 0, 0x0b, 0x0b]
  return Uint8Array.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    ...section(1, [1, 0x60, 0, 0]), ...section(3, [1, 0]), ...section(5, [1, 0, 1]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 0]), ...section(10, [1, body.length, ...body])])
}

it('a checkpoint is owed for few entries whose runs took long, and not for as many that took nothing', async context => {
  let ms = Date.now()
  const now = () => ms, host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false }), owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, createdAtMs: ms, finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: 500, intervalMs: 0 }) })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now,
    derive: { policy: { mode: 'execute' } }, checkpoints: { publishEvery: 32, quietMs: 3_600_000 } })
  context.onTestFinished(() => app.close())
  await app.sync()
  const program = await putBlobDag(app.cas, counts(30_000_000), 'public')
  const descriptor = await putWasiProcV3Descriptor(app.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(program.hash), maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000_000 })
  const module = await putPackageDag(app.cas, { name: 'test/counts', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'] }, 'public')
  expect((await app.session.bindTopic({ topic: 'counts', module: module.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  const write = async (run: boolean) => {
    expect((await (await app.write('counts', 'go', { run })).materialized()).outcome).toBe('accepted')
    await app.sync()
    await host.vote()
    ms += 1_000
    await host.vote()
    await app.sync()
  }
  for (let i = 0; i < 4; i++) await write(false)
  expect([app.checkpointedCount('counts'), app.session.tailFuel('/', 4)]).toEqual([0, 0])
  await write(true)
  const one = app.session.tailFuel('/', 5)
  expect(one).toBeGreaterThan(CHECKPOINT_TAIL_FUEL / 2)
  expect(one).toBeLessThan(CHECKPOINT_TAIL_FUEL)
  expect(app.checkpointedCount('counts')).toBe(0)
  await write(true)
  expect(app.session.tailFuel('/', 6)).toBe(2 * one)
  expect(app.checkpointedCount('counts')).toBe(6)
  // What it covers counts no more, and the next one waits a minute
  await write(false)
  expect(app.session.tailFuel('/', 1)).toBe(0)
  await write(true)
  await write(true)
  expect(app.checkpointedCount('counts')).toBe(6)
  ms += 60_000
  await app.sync()
  expect(app.checkpointedCount('counts')).toBe(9)
}, 60_000)
