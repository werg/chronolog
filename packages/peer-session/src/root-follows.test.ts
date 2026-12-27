/** One signed root of a log follows from another, by the program that is proved and on roots that a log really has (docs/PRIVATE_STATE.md). A text stands in for each receipt. */
import { readFileSync } from 'node:fs'
import { bytesToBase64, bytesToHex, hexToBytes, principalOf, utf8 } from '@chronolog/canonical'
import type { ShownRows } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../materializer/src/wasi-proc-v3.js'
import { runWasiProcessForProof } from '../../materializer/src/wasi-process-proof.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'
import { type FoldedRules, PRIVATE_HISTORY_READS, privateHistoryArgs, privateHistoryInput } from './private-history.js'
import { advanceInput, privateHead, privateStateRun } from './private-state.js'
import { amount, h, openedOf } from './private-state-fixture.js'
import { ROOT_FOLLOWS_ARGS, type RootFollowsAsk, readRootFollows, rootFollowsInput, rootFollowsRows } from './root-follows.js'
import { readableRun, type RunToRead } from './run-axioms.js'
import { KEPT_CODE_REF, PRIVATE_BALANCE_REF, PRIVATE_HISTORY_REF, PRIVATE_NOTES_REF, ROOT_FOLLOWS_REF } from './sealed-programs.generated.js'
import { standInReceipt } from './sealed-stand-in.js'
import { asSlice, SLICE_OUTCOMES } from './slice-stand-in.js'

vi.mock('../../materializer/src/wasi-process-verifier.js', async real => (await import('./sealed-stand-in.js')).standInVerifier(await real()))

const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })
const left = [100n, 70n, 65n, 5n], head = (i: number) => privateHead(h(i + 1), amount(left[i]!)), ANN = createLogIdentity()
/** Takes any commitment. In a real topic `chronolog/private-state` stands here, and needs a proof. */
const REDUCER = utf8('export default { reduce(state, tx) { return { ok: true, state: { ...state, head: tx.payload.head } } } }')

async function setUp(topic: string, bind = topic, config: Readonly<Record<string, JsonValue>> = { program: PRIVATE_BALANCE_REF, checker: 'x' }) {
  const service = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore() })
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: 100, intervalMs: 0 }), creator: ANN, trustedIssuers: [service.publicKeyHex], domains: [{ domain: 'app', isDefaultDomain: true, topics: [bind] }],
  })
  const app = await LogApplicationSession.open({ genesis, identity: ANN, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  open.push(app)
  await app.sync()
  const put = async (bytes: Uint8Array) => casRef((await putBlobDag(app.cas, bytes, 'public')).hash), reducer = await put(REDUCER), wasm = async (name: string) => await put(new Uint8Array(readFileSync(new URL(`../wasm/${name}.wasm`, import.meta.url))))
  // The log takes a binding only when it can get the programs that it names
  for (const name of ['private-balance', 'private-notes', 'kept-code']) await wasm(name)
  expect(await app.session.bindTopic({ domain: 'app', topic: bind, module: reducer, initialState: { head: head(0) }, config: bind === topic ? config : { ...config, instanceCommands: ['set'] } })).toMatchObject({ ok: true })
  await app.sync()
  let count = 0
  /** The topic's commitment is `to` now: its rows under the root that was signed then. */
  const root = async (to: string): Promise<ShownRows> => {
    await app.write(topic, 'set', { head: to })
    count++
    await expect.poll(async () => { await app.sync(); return app.session.finality('app').finalCount }, { timeout: 30_000, interval: 100 }).toBe(count)
    let rows: ShownRows | undefined
    await expect.poll(async () => { await app.sync(); rows = (await app.show('app', rootFollowsRows(topic)))?.rows[0]; return rows !== undefined }, { timeout: 30_000, interval: 100 }).toBe(true)
    return rows!
  }
  const run = async (name: string, stdin: Uint8Array, args: readonly string[], place: Uint8Array, slice?: Uint8Array) => {
    const module = await wasm(name), salt = new Uint8Array(32).fill(5)
    const whole = await runWasiProcessForProof({
      cas: app.cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: module, maxFuel: 200_000_000, maxMemoryBytes: 256 * 65536 },
      inputs: { args: [...args], timeMs: 0, intentId: 'x', stdinBase64: bytesToBase64(stdin) }, context: {}, partition: 'public', salt, place,
    })
    const out = slice === undefined ? whole : asSlice(whole, salt, slice)
    const { exitCode, stderr } = whole.output as { exitCode: number; stderr: string }, read = readableRun(out, PRIVATE_HISTORY_READS, standInReceipt(out.journal))
    return { why: exitCode === 0 ? null : stderr.trim(), read, opened: openedOf(read.shown) }
  }
  /** The one proof of the steps from `from` to `to`. */
  const history = async (from: number, to: number, o: Partial<FoldedRules> = {}, slice?: Uint8Array) => {
    const { log, topic: at } = { log: genesis.logId, topic, ...o }, steps: RunToRead[] = []
    for (let i = from; i < to; i++) {
      const { args, place } = privateStateRun({ log, topic: at, author: principalOf(ANN.publicKeyHex) })
      const { read } = await run('private-balance', advanceInput({ key: h(i + 1), state: amount(left[i]!), nextKey: h(i + 2), asks: amount(left[i]! - left[i + 1]!) }), args, place)
      steps.push(o.image === undefined ? read : { ...read, receipt: standInReceipt(read.journal, hexToBytes(o.image)) })
    }
    const made = await run('private-history', privateHistoryInput({ steps }), privateHistoryArgs({ log, topic: at, from: head(from), program: PRIVATE_BALANCE_REF, ...o }), new Uint8Array(32).fill(8), slice)
    expect(made.why).toBe(null)
    return made.read
  }
  const ask = (of: RootFollowsAsk) => run('root-follows', rootFollowsInput(of), ROOT_FOLLOWS_ARGS, new Uint8Array(32).fill(9))
  const program = async () => { let bytes: Uint8Array | undefined; await expect.poll(async () => { await app.sync(); bytes = (await app.showBinding(topic === bind ? topic : bind))?.program; return bytes !== undefined }, { timeout: 30_000 }).toBe(true); return bytes! }
  return { log: genesis.logId, reducer, root, history, ask, program }
}

describe('a root that follows from another', () => {
  it('has what the topic\'s rules make of what the earlier one had, and nothing else is said', async () => {
    const t = await setUp('purse'), from = await t.root(head(0)), to = await t.root(head(2)), program = await t.program(), history = await t.history(0, 2)
    const asked: RootFollowsAsk = { log: t.log, topic: 'purse', named: false, program, from, to, history }, { why, opened } = await t.ask(asked)
    expect(why).toBe(null)
    const said = readRootFollows(opened, { reducer: t.reducer, image: null })
    expect(said).toMatchObject({ log: t.log, from: bytesToHex(from.root), to: bytesToHex(to.root), topic: null, rules: { program: PRIVATE_BALANCE_REF }, history: PRIVATE_HISTORY_REF, own: null, steps: 2 })
    expect(said.from).not.toBe(said.to)
    for (const secret of ['purse', head(0), head(2)]) expect(JSON.stringify(said)).not.toContain(secret)
    expect(readRootFollows((await t.ask({ ...asked, named: true })).opened, { reducer: t.reducer, image: null }).topic).toBe('purse')
    // Whoever reads it says which reducer and image they go by
    expect(() => readRootFollows(opened, { reducer: ROOT_FOLLOWS_REF, image: null })).toThrow('ROOT_FOLLOWS_REDUCER')
    expect(() => readRootFollows(opened, { reducer: t.reducer, image: null, own: h(1) })).toThrow('ROOT_FOLLOWS_IMAGE')
    expect(() => readRootFollows({ ...opened, program: hexToBytes(PRIVATE_NOTES_REF.slice(-64)) }, { reducer: t.reducer, image: null })).toThrow('ROOT_FOLLOWS_PROGRAM')

    const other = program.slice()
    other[other.length - 1]! ^= 1
    const no = async (o: Partial<RootFollowsAsk>) => { const out = await t.ask({ ...asked, ...o }); expect(() => readRootFollows(out.opened, { reducer: t.reducer, image: null })).toThrow('ROOT_FOLLOWS_REFUSED'); return out.why }
    // The other way round, a history that ends or begins elsewhere, or that was made for another topic
    expect(await no({ from: to, to: from })).toBe('root-follows:broken')
    expect(await no({ history: await t.history(0, 1) })).toBe('root-follows:broken')
    expect(await no({ history: await t.history(1, 2) })).toBe('root-follows:broken')
    expect(await no({ history: await t.history(0, 2, { topic: 'other' }) })).toBe('root-follows:history')
    // The same history, but by a slice of a job
    for (const slice of SLICE_OUTCOMES) expect(await no({ history: await t.history(0, 2, {}, slice) })).toBe('root-follows:history')
    // Another root than the rows are under, another topic, and another program than the one that is bound
    expect(await no({ to: { ...to, root: to.root.map(b => b ^ 1) } })).toBe('root-follows:root')
    expect(await no({ topic: 'other' })).toBe('root-follows:topic')
    expect(await no({ program: other })).toBe('root-follows:program')
    await expect(t.ask({ ...asked, history: { ...history, receipt: utf8('none') } })).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify')
  }, 120_000)

  it('was made by the rules that the log has bound, not by others that were kept', async () => {
    const t = await setUp('purse', 'purse', { program: PRIVATE_NOTES_REF, checker: 'x' }), from = await t.root(head(0)), to = await t.root(head(1))
    expect((await t.ask({ log: t.log, topic: 'purse', named: true, program: await t.program(), from, to, history: await t.history(0, 1) })).why).toBe('root-follows:rules')
  }, 120_000)

  it('names the image that the steps were proved by, and the laws that nobody looked at', async () => {
    // Whoever binds the topic picks the image, and one of their own could have proved any step
    const laws = [{ checker: PRIVATE_NOTES_REF, statement: '"Kept.program" : "Law" ({file})', shell: null }], keeper = { program: KEPT_CODE_REF, image: h(6) }, rules = { program: PRIVATE_BALANCE_REF, image: h(5), laws, keeper }
    const t = await setUp('purse', 'purse', { ...rules, checker: 'x' }), from = await t.root(head(0)), to = await t.root(head(1))
    const { why, opened } = await t.ask({ log: t.log, topic: 'purse', named: true, program: await t.program(), from, to, history: await t.history(0, 1, { image: h(5) }) })
    expect(why).toBe(null)
    for (const image of [null, h(4)]) expect(() => readRootFollows(opened, { reducer: t.reducer, image })).toThrow('ROOT_FOLLOWS_IMAGE')
    expect(readRootFollows(opened, { reducer: t.reducer, image: h(5) }).rules).toEqual(rules)
  }, 120_000)

  it('takes a topic that a template made', async () => {
    const t = await setUp('purse/ann', 'purse/*'), from = await t.root(head(0)), to = await t.root(head(1)), asked: RootFollowsAsk =
      { log: t.log, topic: 'purse/ann', named: true, program: await t.program(), from, to, history: await t.history(0, 1) }
    const { why, opened } = await t.ask(asked)
    expect(why).toBe(null)
    expect(readRootFollows(opened, { reducer: t.reducer, image: null })).toMatchObject({ topic: 'purse/ann', steps: 1 })
  }, 120_000)
})
