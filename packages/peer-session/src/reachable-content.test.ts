/**
 * A state is complete with what it leads to: a device that is given a domain's checkpoint, and only content that something it has already names, runs
 * every program with it. A further host copies a log by the same rule, and a service drops by it.
 */
import { utf8 } from '@chronolog/canonical'
import { seedStandardModules } from '@chronolog/materializer'
import { casRef, contentResourceHashes, decodeCasNode, putBlobDag } from '@chronolog/records'
import { expect, it } from 'vitest'
import type { LogService } from './log-session.js'
import { caught, copies, page, push, writes } from './runs.fixture.js'

/** An app's own program with tables. */
const ALBUM = `
import { defineSqlReducer } from 'chronolog/sqlite-helpers';
export default defineSqlReducer({
  content: { photos: ['image'] },
  setup(db) { db.exec('CREATE TABLE photos (name TEXT PRIMARY KEY, image TEXT)', [], { mode: 'admin' }); },
  commands: { add: { input: { type: 'object', properties: { name: { type: 'string' }, image: { type: 'string' } } }, run(db, input) { db.exec('INSERT OR REPLACE INTO photos VALUES (?, ?)', [input.name, input.image], { mode: 'admin' }); } } },
});`

/** `host` as one that gives only the content that `roots` lead to. `outside`: what else it was asked for. */
async function leading(host: LogService, logId: string, roots: readonly string[]) {
  const led = new Set<string>(), outside = new Set<string>()
  const follow = async (from: readonly string[]) => {
    for (let next = [...new Set(from)].filter(hash => !led.has(hash)); next.length > 0;) {
      const asked = next.splice(0, 64), { nodes, absent } = await host.getContent(logId, asked), came = new Set([...absent, ...nodes.map(n => n.hash)])
      // An answer holds so many bytes
      next.push(...asked.filter(hash => !came.has(hash)))
      for (const { hash, encoded } of nodes) if (!led.has(hash)) { led.add(hash); next.push(...decodeCasNode(encoded).links.filter(link => !led.has(link))) }
    }
  }
  await follow(roots)
  const own: Partial<LogService> = {
    boot: async (...args) => ({ ...await host.boot(...args), content: [] }),
    getContent: async (id, hashes) => {
      for (const hash of hashes) if (!led.has(hash)) outside.add(hash)
      return host.getContent(id, hashes.filter(hash => led.has(hash)))
    },
  }
  return { outside, host: new Proxy(host, { get: (of, name) => { const mine = own[name as keyof LogService] ?? Reflect.get(of, name, of) as unknown; return typeof mine === 'function' ? (mine as (...args: unknown[]) => unknown).bind(of) : mine } }) }
}

it.each([['public', true], ['private', false]] as const)('of every standard program is what its state leads to (%s)', async (_, isPublic) => {
  const programs = [writes('/src/a', 'one'), writes('/mnt/c', 'four'), copies('/src/a', '/mnt/a'), copies('/mnt/c', '/src/c'), copies('/src/hand', '/src/hand-again')]
  const p = await page({ policy: { mode: 'execute' } }, programs, true, { open: isPublic, more: ['packages', 'releases', 'album'] })
  const { a } = p, std = await seedStandardModules(a.cas)
  await p.bind('packages', 'registry', { exportName: 'packageRegistry', config: { takesFrom: ['releases'] } })
  await p.bind('releases', 'release-channel', { exportName: 'releaseChannel' })
  expect(await a.session.bindTopic({ domain: 'os', topic: 'album', module: casRef(await a.cas.put(utf8(ALBUM), [], 'public')), imports: std })).toMatchObject({ ok: true })
  await a.sync()
  let serial = 0
  /** Some content, as a person's device puts it there. */
  const file = async () => {
    const ref = casRef((await putBlobDag(a.cas, utf8(`file ${++serial}`), 'public')).hash)
    await a.session.publishContent([ref.slice('cas:sha256-'.length)])
    return ref
  }
  const write = async (topic: string, command: string, input: object) => {
    p.clock.t += 10
    const op = await a.submit({ updates: [{ topic, command, input: (topic === 'releases' ? { action: command, ...input } : { command, arguments: input }) }], content: isPublic ? [] : [...contentResourceHashes([input])] })
    const done = await op.materialized()
    expect([topic, done.outcome, done.rejectionCode]).toEqual([topic, 'accepted', null])
  }
  for (let i = 0; i < programs.length; i++) await p.run(a, { program: i })
  expect(await push(a, 'hand', 'by hand', (await a.query<{ head: string }>('source', { kind: 'summary' })).head, isPublic)).toMatchObject({ outcome: 'accepted' })
  // Before the clock goes on: a vote in between would put it after what comes next
  await a.sync()
  await p.run(a, { program: 4 })
  await write('proc', 'spawn', { pid: 'editor', step: true, capabilities: { topicWrites: ['source'] } })
  const [image, body, pkgRef, drvRef, staged, photo, old] = [await file(), await file(), await file(), await file(), await file(), await file(), await file()]
  await write('db', 'migrate', { content: { photos: ['image'] }, statements: ['CREATE TABLE photos (name TEXT PRIMARY KEY, image TEXT)', { sql: 'INSERT INTO photos VALUES (?, ?)', params: ['a', image] }] })
  await write('vfs', 'writeFile', { path: '/by-ref', casRef: body, size: 6 })
  await write('packages', 'publish', { name: 'p', version: '1', pkgRef, drvRef })
  await write('releases', 'stage', { entries: [{ key: 'pkg/x', version: '1', pkgRef: staged, commitSha: (await a.query<{ head: string }>('source', { kind: 'summary' })).head }] })
  await write('album', 'add', { name: 'x', image: old })
  await write('album', 'add', { name: 'x', image: photo })
  await p.settle(a)
  const [checkpoint] = await a.publishCheckpoint('os'), state = (await a.session.exportCheckpoint('os'))!.base.state!

  // What bindings name is part of the log
  const { outside, host } = await leading(p.host, p.genesis.logId, [state.hash, ...checkpoint!.bundle!.roots, ...contentResourceHashes([a.session.bindings()])])
  const b = await p.open(p.owner, 1, { policy: { mode: 'execute' } }, {}, host)
  await caught(b)
  const texts = async (refs: readonly unknown[]) => {
    const hashes = refs.map(ref => String(ref).slice('cas:sha256-'.length))
    await b.session.fetchContent(hashes)
    return Promise.all(hashes.map(async hash => (await b.cas.get(hash)) !== null))
  }
  const rows = async (topic: string, query: { query: string; sql: string }) => b.query<{ rows: string[][] }>(topic, { query: query.query, arguments: { sql: query.sql } })
  const { head } = await b.query<{ head: string }>('source', { kind: 'summary' })
  const { commits } = await b.query<{ commits: { treeRef: string }[] }>('source', { kind: 'log', limit: 50 })
  expect(commits).toHaveLength(4)
  const found = [...commits.map(c => c.treeRef), (await rows('db', { query: 'sql', sql: 'SELECT image FROM photos' })).rows[0]![0],
    (await rows('album', { query: 'sql', sql: 'SELECT image FROM photos' })).rows[0]![0], (await b.query<{ ref: string }>('vfs', { query: 'stat', arguments: { path: '/by-ref' } })).ref,
    pkgRef, drvRef, staged]
  expect(found.slice(-6)).toEqual([image, photo, body, pkgRef, drvRef, staged])
  expect(await texts(found)).toEqual(found.map(() => true))
  expect([...outside]).toEqual([])
  // And goes on with it: each program runs here, and comes to the same as where all content is
  for (let i = 0; i < programs.length; i++) await p.run(b, { program: i })
  p.clock.t += 10
  const op = await b.submit({ updates: [{ topic: 'proc', command: 'deliver', input: { command: 'deliver', arguments: { pid: 'editor', data: '1', step: true } } }] })
  expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  expect(await push(b, 'hand', 'again', (await b.query<{ head: string }>('source', { kind: 'summary' })).head, isPublic)).toMatchObject({ outcome: 'accepted' })
  expect(head).toBeDefined()
  expect([...outside]).toEqual([])
  await p.settle(a, b)
  const [one, other] = await Promise.all([a, b].map(async app => (await app.session.exportCheckpoint('os'))?.base.stateRoot))
  expect(one).toBeDefined()
  expect(other).toEqual(one)
}, 60_000)

it('is looked for in the newer checkpoint, when it is gone since a device began at an older one', async () => {
  const p = await page({ policy: { mode: 'execute' } }, [writes('/src/a', 'one'), copies('/src/a', '/src/b'), writes('/src/a', 'two')], false, { open: true }), { a } = p
  await p.run(a)
  await p.settle(a)
  await a.publishCheckpoint('os')
  // The service drops what no state names any more
  const gone = new Set<string>()
  const host = new Proxy(p.host, { get: (of, name) => {
    const call = Reflect.get(of, name, of) as unknown
    if (name !== 'getContent') return typeof call === 'function' ? (call as (...args: unknown[]) => unknown).bind(of) : call
    return async (id: string, hashes: readonly string[], ...more: []) => {
      const { nodes, absent, ...rest } = await of.getContent(id, hashes.filter(hash => !gone.has(hash)), ...more)
      return { ...rest, nodes: nodes.filter(({ hash }) => !gone.has(hash)), absent: [...absent, ...hashes.filter(hash => gone.has(hash))] }
    }
  } })
  const b = await p.open(p.member, 1, { policy: { mode: 'execute' } }, {}, host)
  const begun = b.session.startsAfter('os')
  expect(begun).toBeGreaterThan(0)
  gone.add((await putBlobDag(a.cas, utf8('one'), 'public')).hash)
  // Whoever runs this needs the file as it was
  await p.run(a, { program: 1 })
  await p.run(a, { program: 2 })
  await p.settle(a)
  await a.publishCheckpoint('os')
  for (let i = 0; i < 3; i++) await b.sync()
  await caught(b)
  expect(b.session.lacksContent('os')).toBe(false)
  expect(await b.query('source', { kind: 'summary' })).toEqual(await a.query('source', { kind: 'summary' }))
  expect(b.session.startsAfter('os')).toBeGreaterThan(begun)
})

it.each([['public', true], ['private', false]] as const)('that was withdrawn goes from the service with what leads to it, though a table of the state names it (%s)', async (_, isPublic) => {
  const p = await page({ policy: { mode: 'execute' } }, undefined, false, { open: isPublic }), { a } = p
  const pushed = []
  for (const text of ['one', 'two', 'three']) {
    pushed.push(await push(a, text, text, (await a.query<{ head: string | null }>('source', { kind: 'summary' })).head, isPublic))
    p.clock.t += 1_000
    await a.sync()
  }
  await p.settle(a)
  await a.publishCheckpoint('os')
  const roots = pushed.map(({ root }) => root), logId = p.genesis.logId
  expect((await p.host.getContent(logId, roots)).absent).toEqual([])
  expect(await a.session.submitAuthority([{ relation: 'withdraw', domain: 'os', factIds: [pushed[1]!.id] }])).toMatchObject({ ok: true })
  await a.sync()
  // The rest of it is there, for whoever reads the state as it was
  expect((await p.host.getContent(logId, roots)).absent).toEqual([roots[1]])
})
