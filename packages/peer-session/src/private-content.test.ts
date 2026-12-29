/** What programs write in a private domain, on its way to the others who read the domain: when it is sent, how often, and what the service learns of it. */
import { hexToBytes, perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { clearPureWasiProcV3Memo } from '@chronolog/materializer'
import { ContentAddressedStore, decodeCasNode, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { expect, it, onTestFinished, vi } from 'vitest'
import { createBuiltinRuntime } from './builtin-providers.js'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession } from './log-application.js'
import { LogSession } from './log-session.js'
import type { PutContentRequest } from './log-session-types.js'
import { caught, copies, fills, GROUP, KEYS, page, push, watched, writes } from './runs.fixture.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const EXECUTE = { policy: { mode: 'execute' } } as const, TRUST = { policy: { mode: 'trust', trustedSigners: '*', threshold: 1 } } as const
/** A device that runs nothing: it waits for claims, whatever their size. */
const RUNS_NOTHING = { runs: false, signers: 1, of: null } as const
const KB = 1024

/** The directory of the last commit. */
const lastTree = async (app: LogApplicationSession): Promise<string> => {
  const { head } = await app.query<{ head: string }>('source', { kind: 'summary' })
  return (await app.query<{ commits: { treeRef: string }[] }>('source', { kind: 'commits', shas: [head] })).commits[0]!.treeRef.slice('cas:sha256-'.length)
}

it('is not sealed or sent again because the key changed, and whoever comes later opens the old copies', async () => {
  const p = await page(EXECUTE, [fills('/src/f', 4, 60 * KB), writes('/src/new', 'a new file')])
  const put = vi.spyOn(p.host, 'putContent'), app = await p.open(p.member)
  await p.run(p.a)
  await p.settle(p.a, app)
  const parts = new Set<string>()
  const publish = async (from: LogApplicationSession) => {
    for (const { bundle } of await from.publishCheckpoint('/')) for (const root of bundle!.roots) for (const part of [root, ...decodeCasNode((await from.cas.getRaw(root, 'public'))!).links]) parts.add(part)
  }
  await publish(p.a)
  await p.rotate(2, p.a, app)
  // Each file is one node of its size, with a few bytes around it. The last part of a checkpoint can be as long
  const files = () => put.mock.calls.flatMap(([request]) => request.body.nodes).filter(({ hash, encoded }) => !parts.has(hash) && encoded.length >= 60 * KB && encoded.length < 61 * KB)
  expect(parts.size).toBeGreaterThan(1)
  expect(files()).toHaveLength(4)
  put.mockClear()
  await p.run(app, { program: 1 })
  await p.settle(p.a, app)
  await publish(app)
  expect(files().length).toBe(0)
  // It gets the keys of both epochs, and needs the first for what was sealed then
  const later = await p.open(p.member, 2)
  await caught(later)
  expect(await lastTree(later)).toBe(await lastTree(p.a))
  await later.session.fetchContent([await lastTree(later)])
  const file = (await putBlobDag(new ContentAddressedStore({ store: new MemoryBytesStore() }), utf8('a new file'), 'public')).hash
  expect(await later.cas.get(file, 'private')).not.toBeNull()
})

it('is never named to the service as what it is', async () => {
  const p = await page(TRUST, [writes('/src/new', 'a file that somebody else has too')]), { host, said } = watched(p.host)
  const app = await p.open(p.member, 1, TRUST, {}, host)
  await app.simulate({ updates: [{ topic: 'tool', command: 'run', input: {} }] })
  await p.run(app)
  await p.settle(p.a, app)
  await app.publishCheckpoint('/')
  const other = await p.open(p.member, 1, TRUST, {}, host)
  await caught(other)
  await other.session.fetchContent([await lastTree(other)])
  // The file and its text, and the lists it stands in
  const file = (await putBlobDag(new ContentAddressedStore({ store: new MemoryBytesStore() }), utf8('a file that somebody else has too'), 'public')).hash, tree = await lastTree(app)
  expect(await other.cas.get(file, 'private')).not.toBeNull()
  const names = [file, tree, ...decodeCasNode((await app.cas.getRaw(tree, 'private'))!).links]
  for (const name of names) for (const word of [name, Buffer.from(hexToBytes(name)).toString('latin1')]) expect(said.some(one => one.includes(word)), name).toBe(false)
  expect(said.some(one => one.includes('somebody else has too'))).toBe(false)
})

it('comes a level with each request, however many files there are', async () => {
  const p = await page(EXECUTE, [fills('/src/f', 200, 40)])
  await p.run(p.a)
  await p.settle(p.a)
  await p.a.publishCheckpoint('/')
  const other = await p.open(p.member)
  await caught(other)
  const tree = await lastTree(other), asked = vi.spyOn(p.host, 'getContent')
  await other.session.fetchContent([tree])
  // Where the directory lies, a few levels down in the map of the repository's content; then the list, its parts, and the files at once, as many as one request takes
  expect(asked.mock.calls.length).toBeLessThanOrEqual(3 + 2 + Math.ceil(200 / 64))
  const count = asked.mock.calls.length
  await other.session.fetchContent([tree])
  expect(asked.mock.calls).toHaveLength(count)
})

it('goes out after the entry that claims it, unless all of it is small', async () => {
  const p = await page(EXECUTE, [writes('/src/new', 'small'), fills('/src/f', 4, 60 * KB)]), requests: string[] = []
  const put = p.host.putContent.bind(p.host), submit = p.host.submitEntries.bind(p.host)
  const own = new Proxy(p.host, { get: (of, name) => {
    if (name === 'putContent') return (request: PutContentRequest) => { requests.push(request.body.results === undefined ? 'content' : 'results'); return put(request) }
    if (name === 'submitEntries') return (...args: Parameters<typeof submit>) => { requests.push(args[1].content?.body.results !== undefined ? 'write with results' : 'write'); return submit(...args) }
    const value = Reflect.get(of, name, of) as unknown
    return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(of) : value
  } })
  const app = await p.open(p.member, 1, TRUST, {}, own)
  app.session.claimsAsked(p.owner.id, RUNS_NOTHING)
  requests.length = 0
  await p.run(app)
  await p.settle(app)
  expect(requests).toEqual(['write', 'write with results'])
  requests.length = 0
  await p.run(app, { program: 1 })
  await p.settle(app)
  await vi.waitFor(() => { expect(requests).toEqual(['write', 'write', 'results']) })
  const other = await p.open(p.owner, 1, TRUST)
  await caught(other)
  expect(other.session.costs()).toMatchObject({ trustedSteps: 2, executedSteps: 0 })
})

it('is looked for once and then made here, when its author left before sending it', async () => {
  const p = await page(EXECUTE, [fills('/src/f', 4, 60 * KB)]), store = new MemoryBytesStore()
  let gone = true
  const own = new Proxy(p.host, { get: (of, name) => {
    const value = Reflect.get(of, name, of) as unknown
    if (name === 'putContent') return (request: PutContentRequest) => gone && request.body.results !== undefined ? Promise.reject(new Error('the tab is closed')) : p.host.putContent(request)
    return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(of) : value
  } })
  const open = async () => {
    const app = await LogApplicationSession.open({ genesis: p.genesis, identity: p.member, host: own, store, syncIntervalMs: 0, now: () => p.clock.t, derive: TRUST })
    onTestFinished(() => app.close())
    app.session.setGroupKey('c7'.repeat(32), KEYS[0]!)
    app.session.claimsAsked(p.owner.id, RUNS_NOTHING)
    await app.sync()
    return app
  }
  const author = await open()
  await p.run(author)
  const tree = await lastTree(author)
  await author.close()
  // Its author said that it claims it: nobody waits for that any more
  p.clock.t += 60_000
  const asked = vi.spyOn(p.host, 'getContent'), other = await p.open(p.owner, 1, TRUST)
  await caught(other)
  expect(other.session.costs()).toMatchObject({ trustedSteps: 0, executedSteps: 1 })
  expect(await lastTree(other)).toBe(tree)
  const lookedFor = asked.mock.calls.flatMap(([, hashes]) => hashes)
  expect(new Set(lookedFor).size).toBe(lookedFor.length)
  await other.sync()
  expect(asked.mock.calls.flatMap(([, hashes]) => hashes)).toEqual(lookedFor)
  // Its author opens the page again: nothing waits
  gone = false
  const again = await open()
  await caught(again)
  expect(again.session.pendingCount).toBe(0)
  expect(again.status.phase).toBe('ready')
  expect(await lastTree(again)).toBe(tree)
})

/** 200 kB that a program has ready: quicker made than brought. */
const ready = Array.from({ length: 200 * KB / 8 }, (_, i) => ((i * 2654435761) >>> 0).toString(16).padStart(8, '0')).join('')

it('is claimed only where bringing it costs less than running it', async () => {
  // A small result of long work is quicker brought, also with what the run before it left: both together are worth 280 kB
  const p = await page(TRUST, [writes('/src/big', ready), fills('/src/f', 1, 40, 3_000_000)])
  await p.run(p.a)
  await p.run(p.a, { program: 1 })
  await p.settle(p.a)
  // Past the time for which a device without the program waits for a claim
  p.clock.t += 60_000
  const other = await p.open(p.member)
  await caught(other)
  expect(other.session.costs()).toMatchObject({ trustedSteps: 1, executedSteps: 1 })
  expect(await lastTree(other)).toBe(await lastTree(p.a))
})

it.each([true, false])('counts what a run computed as work, not what it wrote (a public domain: %s)', async open => {
  // Each writes 120 kB. One takes about 2 million instructions, which is worth 75 kB; the other over 16 million, worth 170 kB
  const p = await page(TRUST, [fills('/src/f', 2, 60 * KB), fills('/src/g', 2, 60 * KB, 2_000_000)], false, { open })
  await p.run(p.a)
  await p.run(p.a, { program: 1 })
  await p.settle(p.a)
  // Past the time for which a device without the program waits for a claim
  p.clock.t += 60_000
  const other = await p.open(p.member)
  await caught(other)
  expect(other.session.costs()).toMatchObject({ trustedSteps: 1, executedSteps: 1 })
  expect(await lastTree(other)).toBe(await lastTree(p.a))
})

it.each([true, false])('is there for a device that runs nothing once that asked, whatever its size (asked: %s)', async asked => {
  const p = await page(TRUST, [writes('/src/big', ready)])
  if (asked) p.a.session.claimsAsked(p.member.id, RUNS_NOTHING)
  await p.run(p.a)
  await p.settle(p.a)
  const reader = await p.open(p.member, 1, { policy: { mode: 'claims-only', trustedSigners: '*', threshold: 1 } })
  if (asked) {
    await caught(reader)
    expect(await lastTree(reader)).toBe(await lastTree(p.a))
  } else expect([...reader.session.interruptedFolds.values()]).toMatchObject([{ reason: 'host-fault', message: expect.stringContaining('DERIVATION_AWAITING_ATTESTATION') as string }])
  expect(reader.session.costs()).toMatchObject({ executedSteps: 0 })
})

it('a run in a private domain that waits for a drive file never asks the service for it by its plain name', async () => {
  const p = await page(TRUST, [writes('/mnt/secret.txt', 'only members know this'), copies('/mnt/secret.txt', '/mnt/copy.txt')], true)
  const { host, said } = watched(p.host)
  await p.run(p.a)
  await p.settle(p.a)
  await p.a.publishCheckpoint('/')
  const vfs = p.a.session.getEngine().getTopicState('vfs') as { readonly treeRoot?: string } | undefined
  const driveNodes = vfs?.treeRoot ? [...await p.a.cas.reachable([vfs.treeRoot.slice('cas:sha256-'.length)])] : []
  expect(driveNodes.length).toBeGreaterThan(0)
  // Second run executes on a cold replica that starts from the checkpoint and lacks the private drive file
  await p.run(p.a, { program: 1 })
  await p.settle(p.a)
  const expected = stateRootOf(p.a.session.getEngine())
  clearPureWasiProcV3Memo()
  resetPerfCounters()
  const other = await p.open(p.member, 1, EXECUTE, {}, host)
  await caught(other)
  expect(stateRootOf(other.session.getEngine())).toBe(expected)
  expect(perfCounters()['wasi-proc-v3.fault-fetch']).toBeGreaterThanOrEqual(1)
  for (const name of driveNodes) {
    for (const word of [name, Buffer.from(hexToBytes(name)).toString('latin1')]) expect(said.some(one => one.includes(word)), name).toBe(false)
  }
  expect(said.some(one => one.includes('only members know this'))).toBe(false)
})

it('a bare LogSession without a private content bridge reports host-fault instead of waiting forever on sealed content', async () => {
  const p = await page(EXECUTE, [copies('/src/secret.txt', '/src/copy.txt')])
  expect((await push(p.a, 'secret.txt', 'sealed bytes', null)).outcome).toBe('accepted')
  await p.settle(p.a)
  clearPureWasiProcV3Memo()
  const store = new MemoryBytesStore(), sandbox = createInProcessSandbox({ builtins: createBuiltinRuntime() })
  const bare = await LogSession.open({
    logId: p.genesis.logId, genesis: p.genesis, identity: p.member, host: p.host, store,
    modules: { cas: new ContentAddressedStore({ store }), sandbox, derive: EXECUTE },
  })
  onTestFinished(async () => { await bare.close(); sandbox.dispose() })
  bare.setGroupKey(GROUP, KEYS[0]!)
  await bare.syncWithHost()
  const branch = await bare.openBranch('/', { isolateCas: true })
  try {
    await expect(branch.simulate([{ topic: 'tool', command: 'run', input: {} }])).rejects.toThrow('PRIVATE_CONTENT_UNAVAILABLE')
  } finally {
    branch.close()
  }
  await p.run(p.a)
  await p.settle(p.a)
  clearPureWasiProcV3Memo()
  await bare.syncWithHost()
  expect([...bare.interruptedFolds.values()]).toMatchObject([{ reason: 'host-fault', message: expect.stringContaining('PRIVATE_CONTENT_UNAVAILABLE') as string }])
})
