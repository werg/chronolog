/** A log names the interpreter that runs its reducers, and carries it: a device that wasn't built with that one fetches it. */
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag, readBlobDag } from '@chronolog/records'
import { describe, expect, it, vi, type TestContext } from 'vitest'
import { builtAgain, SAYS_OTHERWISE } from '../../materializer/src/quickjs-builds.fixture.js'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { ownBody } from './interpreter-in-log.js'
import { admitPrincipal, buildLogGenesis, createLog, createLogIdentity, genesisLogId, LogSession, type LogServiceApi } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { programRef } from './program-bodies.js'
import { QUICKJS_INTERPRETER_REF, REDUCER_SANDBOX_PROFILE, STANDARD_USES } from './program-registry.js'
import { createSourceReducerHost } from './test-reducer-host.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const SLACK = 1_000
const BOARD = `export default {
  reduce(state, tx) { let divided; try { divided = 1n / 0n } catch (e) { divided = e.message } return { ok: true, state: [...(state ?? []), { text: tx.payload.text, divided }] } },
  query(state) { return state },
}`
const ref = (body: Uint8Array) => programRef(body), hashOf = (body: Uint8Array) => ref(body).slice('cas:sha256-'.length)

/** The service as one device sees it: it doesn't get what is in `gone`, and `asked` has what it asked for. */
function lacking(host: LogServiceApi, gone: Set<string>, asked: string[] = []): LogServiceApi {
  return new Proxy(host, {
    get(target, name, receiver) {
      if (name === 'getContent') return async (...[logId, hashes, options]: Parameters<LogServiceApi['getContent']>) => {
        asked.push(...hashes)
        const { nodes, absent } = await target.getContent(logId, hashes, options)
        return { nodes: nodes.filter(n => !gone.has(n.hash)), absent: [...absent, ...hashes.filter(h => gone.has(h) && !absent.includes(h))] }
      }
      const value = Reflect.get(target, name, receiver) as unknown
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    },
  })
}

/** A log whose topic `board` is bound to the interpreter `body`, and `plain` to the standard one. */
async function page(context: TestContext, body: Uint8Array, inline = false) {
  const clock = { ms: 1_700_000_000_000 }, now = () => clock.ms
  const notary = createLogIdentity(), owner = createLogIdentity()
  const host = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, { creator: owner, finality: notaryPolicy(notary.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }) })
  const open = async (options: { readonly host?: LogServiceApi; readonly store?: MemoryBytesStore } = {}) => {
    const app = await LogApplicationSession.open({ genesis, identity: owner, host: options.host ?? host, store: options.store ?? new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false, checkpoints: { publishEvery: 0 }, now })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.caughtUp()
    await host.vote()
    clock.ms += SLACK + 5_000
    await host.vote()
    for (const app of apps) { await app.caughtUp(); await app.caughtUp() }
  }
  const author = await open(), cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
  context.onTestFinished(() => setup.close())
  await setup.bootFromHost()
  const entry = { relation: 'registry_entry', at: '/', registry: 'interpreter', name: 'other-js', ref: ref(body), profile: REDUCER_SANDBOX_PROFILE } as const
  const allows = { relation: 'settings', topic: '/', allows: [...STANDARD_USES, 'other-js'].sort() } as const
  const module = `cas:sha256-${await cas.put(utf8(BOARD), [], 'public')}`
  /** Name the interpreter, once its body is there, and bind the topics. */
  const name = async () => {
    if (!inline) await putBlobDag(cas, body, 'public')
    expect(await setup.submitAuthority([{ ...entry, ...(inline ? { body } : {}) }, allows])).toMatchObject({ ok: true })
    expect(await setup.bindTopic({ topic: 'plain', module, initialState: [] })).toMatchObject({ ok: true })
    expect(await setup.bindTopic({ topic: 'board', module, initialState: [], interpreter: 'other-js' })).toMatchObject({ ok: true })
    clock.ms += 100
    await author.sync()
  }
  const write = async (app: LogApplicationSession, topic: string, text: string) => { clock.ms += 100; return app.write(topic, 'add', { text }) }
  return { host, setup, cas, module, author, open, settle, name, write, entry, allows }
}
const root = (app: LogApplicationSession) => stateRootOf(app.session.getEngine())
/** What each entry came to and cost, whichever device ran it. */
const costs = (app: LogApplicationSession, topic: string) => app.session.getEngine().listOutcomes().filter(o => o.topic === topic).map(o => ({ status: o.status, usage: o.usage, fuel: o.totalFuel }))

describe('a topic bound to an interpreter that this version wasn\'t built with', () => {
  it.for([
    ['the same QuickJS, built on another day', builtAgain('carried by a log'), 'BigInt division by zero'],
    ['one that behaves otherwise', SAYS_OTHERWISE, 'BigInt division by null'],
  ] as const)('runs under it on every device, new, reopened or started from a checkpoint: %s', { timeout: 120_000 }, async ([, body, divided], context) => {
    const log = await page(context, body), { author, open, settle, write } = log
    await log.name()
    for (const topic of ['board', 'plain']) expect(await (await write(author, topic, 'one')).materialized()).toMatchObject({ outcome: 'accepted' })
    expect(author.topic('board')).toEqual([{ text: 'one', divided }])
    expect(author.topic('plain')).toEqual([{ text: 'one', divided: 'BigInt division by zero' }])
    // What it costs is counted by the same rules
    expect(costs(author, 'board')).toEqual(costs(author, 'plain'))

    // A new device folds everything itself
    const store = new MemoryBytesStore(), first = await open({ store })
    expect(await (await write(first, 'board', 'two')).materialized()).toMatchObject({ outcome: 'accepted' })
    await settle(author, first)
    expect(first.topic('board')).toEqual([{ text: 'one', divided }, { text: 'two', divided }])
    expect(root(first)).toBe(root(author))
    expect(costs(first, 'board')).toEqual(costs(author, 'board'))
    await first.close()

    // Opened again it has the interpreter, and asks nobody for it
    const asked: string[] = [], again = await open({ store, host: lacking(log.host, new Set([hashOf(body)]), asked) })
    expect(await (await write(again, 'board', 'three')).materialized()).toMatchObject({ outcome: 'accepted' })
    expect(asked).not.toContain(hashOf(body))

    // One that starts from a checkpoint takes the state on trust, and runs what comes after it
    await settle(author, again)
    expect((await author.publishCheckpoint()).map(cp => cp.domain)).toContain('/')
    const trusting = await open()
    expect(trusting.session.checkpointBaseOf('/')).toBeDefined()
    expect(await (await write(trusting, 'board', 'four')).materialized()).toMatchObject({ outcome: 'accepted' })
    await settle(author, again, trusting)
    expect(trusting.topic('board')).toEqual(['one', 'two', 'three', 'four'].map(text => ({ text, divided })))
    expect(new Set([author, again, trusting].map(root)).size).toBe(1)
    expect(costs(trusting, 'board').at(-1)).toEqual(costs(author, 'board').at(-1))
    expect(trusting.session.wrongRoots).toEqual([])
  })

  it('takes the place of another by an entry under its name: what is bound keeps its own until it is bound again, and what was written before keeps its results', async context => {
    const log = await page(context, builtAgain('beside it')), { author, setup, open, settle, write, module } = log, bound = { module, initialState: [] }
    await log.name()
    const under = (texts: readonly string[], divided: string) => texts.map(text => ({ text, divided: `BigInt division by ${divided}` }))
    const first = await write(author, 'plain', 'one')
    expect(await first.materialized()).toMatchObject({ outcome: 'accepted' })
    // The name that every program is bound under without another
    await putBlobDag(log.cas, SAYS_OTHERWISE, 'public')
    expect(await setup.submitAuthority([{ ...log.entry, name: 'quickjs', ref: ref(SAYS_OTHERWISE) }])).toMatchObject({ ok: true })
    expect(await setup.bindTopic({ topic: 'later', ...bound })).toMatchObject({ ok: true })
    await author.sync()
    for (const topic of ['plain', 'later']) expect(await (await write(author, topic, 'two')).materialized()).toMatchObject({ outcome: 'accepted' })
    expect(author.topic('plain')).toEqual(under(['one', 'two'], 'zero'))
    expect(author.topic('later')).toEqual(under(['two'], 'null'))
    expect(await setup.rebindTopic({ topic: 'plain', module })).toMatchObject({ ok: true, submitted: true })
    await author.sync()
    expect(await (await write(author, 'plain', 'three')).materialized()).toMatchObject({ outcome: 'accepted' })
    // A new device runs all of it, each write under the interpreter of its place
    const cold = await open()
    await settle(author, cold)
    for (const app of [author, cold]) expect(app.topic('plain')).toEqual([...under(['one', 'two'], 'zero'), ...under(['three'], 'null')])
    expect(root(cold)).toBe(root(author))
    // Seen from an earlier write, the past stays as it was
    const view = await cold.readViewAt({ factId: first.id })
    expect(view.topic('plain')).toEqual(under(['one'], 'zero'))
    view.release()
  }, 120_000)

  it('goes with a branch, also into the log of a shared one that another device joins', async context => {
    const log = await page(context, SAYS_OTHERWISE), { author, open, write } = log, texts = ['one', 'two'].map(text => ({ text, divided: 'BigInt division by null' }))
    await log.name()
    await (await write(author, 'board', 'one')).materialized()
    const local = await author.branch({ scratchpad: true }), shared = await author.branch({ shared: true })
    context.onTestFinished(() => Promise.all([local.close(), shared.close()]).then(() => undefined))
    for (const branch of [local, shared]) {
      expect(await branch.write('board', 'add', { text: 'two' })).toMatchObject({ accepted: true })
      expect(await branch.query('board', null)).toEqual(texts)
    }
    await shared.rebase()
    const joined = await (await open()).joinBranch(shared.genesis!)
    context.onTestFinished(() => joined.close())
    expect(await joined.query('board', null)).toEqual(texts)
    expect(await shared.query('plain', null)).toEqual([])
  }, 120_000)

  it('waits where the interpreter can\'t be had, refuses nothing, and goes on once a linked device has it', async context => {
    const body = builtAgain('out of reach'), log = await page(context, body), { author, open, write, settle } = log
    await log.name()
    expect(await (await write(author, 'board', 'one')).materialized()).toMatchObject({ outcome: 'accepted' })
    const app = await open({ host: lacking(log.host, new Set([hashOf(body)])) })
    await vi.waitFor(() => { expect(app.session.interruptedFolds.get('/')).toMatchObject({ reason: 'missing-content', missing: [hashOf(body)] }) })
    const waiting = await write(app, 'board', 'two')
    let outcome: string | undefined
    const done = waiting.materialized().then(o => { outcome = o.outcome })
    await app.sync()
    expect(outcome).toBeUndefined()
    expect(app.session.getEngine().listOutcomes()).toEqual([])
    // A peer that gives another body under this name isn't believed
    const given: Uint8Array[] = [SAYS_OTHERWISE], detach = app.session.attachBodyPeer({ fetchBody: async asked => asked === ref(body) ? given[0]! : null })
    await app.sync()
    expect(outcome).toBeUndefined()
    given[0] = body
    await app.sync()
    await done
    detach()
    expect(outcome).toBe('accepted')
    await settle(author, app)
    expect(root(app)).toBe(root(author))
  }, 120_000)

  it.for([{ given: 'with the entry', inline: true }, { given: 'as content', inline: false }])('refuses alike on every device what runs under a body that is no interpreter, given $given', { timeout: 120_000 }, async ({ inline }, context) => {
    const body = utf8(`no interpreter, ${String(inline)}`), log = await page(context, body, inline), { author, open, write, settle } = log
    await log.name()
    const refused = { outcome: 'rejected', rejectionCode: `vm:module_rejected: interpreter ${ref(body)}: interpreter_not_wasm` }
    expect(await (await write(author, 'board', 'one')).materialized()).toMatchObject(refused)
    const cold = await open()
    expect(await (await write(cold, 'board', 'two')).materialized()).toMatchObject(refused)
    // The rest of the log goes on
    expect(await (await write(cold, 'plain', 'three')).materialized()).toMatchObject({ outcome: 'accepted' })
    await settle(author, cold)
    expect(costs(cold, 'board')).toEqual(costs(author, 'board'))
    expect(root(cold)).toBe(root(author))
  })

  it('runs in a worker as in the thread of the session: waits for the body, then gives the same with the same fuel', async context => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), module = `cas:sha256-${await cas.put(utf8(BOARD), [], 'public')}`
    const host = createSourceReducerHost({ maxWorkers: 1 }), worker = host.sandbox({}), here = createInProcessSandbox()
    context.onTestFinished(() => host.close())
    await vi.waitFor(() => { expect(host.workersReady).toBe(true) }, { timeout: 60_000 })
    const call = { imports: {}, builtins: {}, moduleSpecifier: module, exportName: 'default', interpreter: ref(SAYS_OTHERWISE), logId: 'ab'.repeat(32), method: 'reduce', state: null, payload: { text: 'one' },
      tx: { opId: '0'.repeat(64), author: '1'.repeat(64), authorTimestampMs: 5, operationId: 'op' }, topics: {}, cas, casPartition: 'private', readOnly: false, reportUsage: true, maxMemoryBytes: 64 << 20, maxFuel: 10_000 } as const
    await expect(worker.invoke(call)).rejects.toMatchObject({ code: 'MISSING_DEPENDENCY', hash: hashOf(SAYS_OTHERWISE) })
    await putBlobDag(cas, SAYS_OTHERWISE, 'public')
    const result = await worker.invoke(call)
    expect(result).toMatchObject({ ok: true, value: { state: [{ text: 'one', divided: 'BigInt division by null' }] } })
    expect(await here.invoke(call)).toEqual(result)
    expect(host.poolStats()).toMatchObject({ inProcessCalls: 0, workerCalls: 2 })
  }, 90_000)

  it('can be named only once the log has it: until then the service refuses the entry', async context => {
    const log = await page(context, builtAgain('given to nobody'))
    await expect(log.setup.submitAuthority([log.entry, log.allows])).rejects.toThrow(/^CONTENT_UNAVAILABLE:/u)
    await log.name()
    expect(await (await log.write(log.author, 'board', 'one')).materialized()).toMatchObject({ outcome: 'accepted' })
  }, 60_000)
})

/** A new log, and devices that look after what it lacks as soon as they are idle (`soon`), or are closed before. */
async function created(context: TestContext, names?: Uint8Array) {
  const clock = { ms: 1_700_000_000_000 }, now = () => clock.ms, owner = createLogIdentity(), host = new LogService({ store: new MemoryBytesStore(), now })
  const made = buildLogGenesis({ creator: owner, createdAtMs: now() }).genesis, named = names === undefined ? made : { ...made, interpreter: ref(names) }
  const genesis = await host.openLog({ genesis: { ...named, logId: genesisLogId(named) } }), hash = genesis.interpreter.slice('cas:sha256-'.length)
  /** What a device says about content to the service, by the method's name. */
  const recorded = (calls: string[]): LogServiceApi => new Proxy(host, {
    get(target, name, receiver) {
      const value = Reflect.get(target, name, receiver) as unknown
      if (typeof value !== 'function') return value
      return (...args: unknown[]) => {
        if (name === 'putContent' || (name === 'holdsContent' && (args[1] as readonly string[]).includes(hash))) calls.push(name)
        return (value as (...a: unknown[]) => unknown).apply(target, args)
      }
    },
  })
  const open = async (options: { readonly identity?: typeof owner; readonly host?: LogServiceApi; readonly store?: MemoryBytesStore; readonly soon?: boolean } = {}) => {
    const app = await LogApplicationSession.open({ genesis, identity: options.identity ?? owner, host: options.host ?? host, store: options.store ?? new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false,
      checkpoints: { publishEvery: 0, checkAfterMs: options.soon === true ? 0 : 600_000 }, now })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const write = async (app: LogApplicationSession, text: string) => { clock.ms += 100; return app.write('board', 'add', { text }) }
  const holds = async () => (await host.holdsContent(genesis.logId, [hash])).held.includes(hash)
  /** The body as any device gets it from the log. */
  const body = async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (let next = [hash]; next.length > 0;) {
      const { nodes } = await host.getContent(genesis.logId, next)
      await cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: 'public' as const })))
      next = [...new Set((await Promise.all(next.map(h => cas.get(h, 'public')))).flatMap(node => node!.links))]
    }
    return readBlobDag(cas, hash, 'public', { maxBytes: 16 << 20 })
  }
  const bind = async (app: LogApplicationSession) => { await app.bindTopic({ topic: 'board', module: `cas:sha256-${await app.cas.put(utf8(BOARD), [], 'public')}`, initialState: [] }) }
  return { host, owner, genesis, now, recorded, open, write, holds, body, bind }
}

describe('the interpreter that a log\'s genesis names', () => {
  it('is put into the log once by the device that made it, and nobody asks for it again', async context => {
    const log = await created(context), { open, holds } = log, calls: string[] = [], store = new MemoryBytesStore()
    expect(log.genesis.interpreter).toBe(QUICKJS_INTERPRETER_REF)
    const app = await open({ soon: true, store, host: log.recorded(calls) })
    await vi.waitFor(async () => { expect(await holds()).toBe(true) }, { timeout: 20_000 })
    // What the log has now is all that another device needs: the engine and what goes with it
    expect(ref((await log.body())!)).toBe(QUICKJS_INTERPRETER_REF)
    expect(await log.body()).toEqual(await ownBody())
    await vi.waitFor(() => { expect(app.session.owesInterpreter).toBe(false) })
    await app.close()
    calls.length = 0
    const again = await open({ soon: true, store, host: log.recorded(calls) })
    expect(again.session.owesInterpreter).toBe(false)
    await again.session.carryInterpreter()
    expect(calls).toEqual([])
    // A device that is new to the log asks once whether it is there, and sends nothing
    const other = await open({ host: log.recorded(calls) })
    await other.session.carryInterpreter()
    await other.session.carryInterpreter()
    expect(calls).toEqual(['holdsContent'])
  }, 60_000)

  it('is put there by the next who may write, where the device that made the log was closed at once', async context => {
    const log = await created(context), { open, host, owner, genesis, holds } = log, reader = createLogIdentity(), writer = createLogIdentity()
    const maker = await open()
    await log.bind(maker)
    expect(await (await log.write(maker, 'one')).materialized()).toMatchObject({ outcome: 'accepted' })
    await maker.sync()
    await maker.close()
    expect(await holds()).toBe(false)
    for (const [who, role] of [[reader, 'reader'], [writer, 'writer']] as const) await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: who.publicKeyHex, role })
    // A reader runs the log as it is and leaves the log alone
    const reads = await open({ identity: reader })
    expect(await reads.query('board', null)).toEqual([{ text: 'one', divided: 'BigInt division by zero' }])
    expect(reads.session.owesInterpreter).toBe(false)
    const writes = await open({ identity: writer, soon: true })
    await vi.waitFor(async () => { expect(await holds()).toBe(true) }, { timeout: 20_000 })
    expect(writes.topic('board')).toEqual([{ text: 'one', divided: 'BigInt division by zero' }])
  }, 60_000)

  it('runs on a device that was built with another one, as soon as the log has it', async context => {
    const log = await created(context, SAYS_OTHERWISE), { open, host, genesis, owner, now } = log, calls: string[] = []
    const app = await open({ soon: true, host: log.recorded(calls) })
    await log.bind(app)
    const waiting = await log.write(app, 'one')
    let outcome: string | undefined
    const done = waiting.materialized().then(o => { outcome = o.outcome })
    await app.sync()
    expect(outcome).toBeUndefined()
    // This device has none to give
    expect(app.session.owesInterpreter).toBe(false)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), giver = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
    context.onTestFinished(() => giver.close())
    await giver.bootFromHost()
    await giver.publishContent([(await putBlobDag(cas, SAYS_OTHERWISE, 'public')).hash])
    await app.sync()
    await done
    expect(outcome).toBe('accepted')
    const cold = await open()
    for (const at of [app, cold]) expect(await at.query('board', null)).toEqual([{ text: 'one', divided: 'BigInt division by null' }])
    expect(stateRootOf(cold.session.getEngine())).toBe(stateRootOf(app.session.getEngine()))
  }, 60_000)

  it('is needed: a genesis that names none is no genesis', async () => {
    const host = new LogService({ store: new MemoryBytesStore() }), { genesis } = buildLogGenesis({ creator: createLogIdentity(), createdAtMs: Date.now() })
    for (const interpreter of ['', 'quickjs', 'cas:sha256-00']) {
      const named = { ...genesis, interpreter }
      expect(() => genesisLogId(named)).toThrow('GENESIS_INVALID')
      await expect(host.openLog({ genesis: named })).rejects.toThrow('GENESIS_INVALID')
    }
    const { interpreter: _, ...without } = genesis
    await expect(host.openLog({ genesis: without as typeof genesis })).rejects.toThrow('GENESIS_INVALID')
    await expect(host.openLog({ genesis })).resolves.toMatchObject({ interpreter: QUICKJS_INTERPRETER_REF })
  })
})
