// docs/BATCH_PROGRAMS.md, "Programs below a program", in a log: a second device has nothing but what the entries declare.
import { readFileSync } from 'node:fs'
import { hexToBytes, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { batchConfig, buildLogGenesis, createLogIdentity, LogSession, putGenesis, reconcilePeerSessions } from '@chronolog/peer-session'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterAll, expect, it } from 'vitest'
import { aboveOf, all, cbor, config, genesis as rows, get, set, type Says } from '../../materializer/src/batch-program.test-support.js'
import { give } from '../../peer-session/src/entries.fixture.js'

const WASM = new Uint8Array(readFileSync(new URL('../../materializer/src/fixtures/batch-program/program.wasm', import.meta.url)))
const START = 1_766_400_000_000, HOUR = 3_600_000, sandbox = new QuickJsSandbox()
afterAll(() => { sandbox.dispose() })

it('a program below another is begun, asked, exchanged as announced, and asked by an app, on a device that fetched all of it', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), owner = createLogIdentity()
  let t = START
  const { genesis, entries } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: t, finality: 'none', settings: { '/': { limits: { fuel: 10_000_000 } } }, initialAuthority: [] })
  const open = () => LogSession.open({ logId: genesis.logId, genesis, identity: owner, modules: { cas, sandbox }, now: () => t, store: new MemoryBytesStore() })
  const s = await open()
  await give(s, 'authority', entries)
  t += 1
  const [above, plain] = await Promise.all([aboveOf(WASM), WASM].map(async bytes => cas.put(bytes, [], 'public')))
  expect(await s.bindTopic({ topic: ['top', 'book', 'book/*', 'book/*/*', 'book/*/*/*', 'deal/*', 'deal/*/*'], module: `cas:sha256-${above!}`, interpreter: 'batch', config: batchConfig(config()), initialState: await putGenesis(cas, rows([])) })).toMatchObject({ ok: true })

  const ask = async (topic: string, input: Uint8Array, begins?: { notice: number }) => {
    const says = (await s.boundBelow('top', { topic, module: `cas:sha256-${plain!}`, config: config(), input }))!
    return cbor({ topic, program: hexToBytes(plain!), fuel: says.fuel + 5_000, input, uses: says.uses.map(u => [u.name, u.how]), begins: begins && { config: config(), ...begins } })
  }
  const send = async (says: Says, ...asks: Awaited<ReturnType<typeof ask>>[]): Promise<string> => {
    t += 1
    return (await s.authorCommand({ topic: 'top', command: 'entry', input: all('top', says, ...asks), content: [plain!] })).factId
  }
  const hello = utf8('hello')
  const begun = await send({}, await ask('deal/1', set(hello, utf8('you')), { notice: HOUR }))
  expect(s.factStatus('/', begun)).not.toBe('rejected')
  const twice = await send({}, await ask('deal/1', set(hello, utf8('two')), { notice: HOUR })), at = { topic: 'deal/1', atMs: t }
  const reads = (of: LogSession) => of.query('top', { name: 'fixture/read/1', ask: hello, at })
  expect(await reads(s)).toEqual(utf8('you'))

  const changed = async (of: LogSession, at?: { topic: string; atMs: number }): Promise<string[]> => {
    const found: string[] = []
    await of.changes('top', 'fixture/rows/1', null, of.captureSnapshot(), (topic, part) => { found.push(...part.rows.map(r => `${topic} ${new TextDecoder().decode(r.key)}`)) }, at)
    return found.sort()
  }
  // Each program is told of what is its own
  expect(await changed(s, at)).toEqual(['deal/1/t0 hello'])
  expect((await changed(s)).every(row => row.startsWith('top '))).toBe(true)

  // Announced now, and gone by the time of an entry, whatever the clock of whoever folds it
  await send({ changes: [{ topic: 'deal/1', from: t + 1 + HOUR, end: true }] })
  const before = await send({}, await ask('deal/1', get(hello)))
  t += 2 * HOUR
  const after = await send({}, await ask('deal/1', get(hello)))
  const other = await open()
  await give(other, 'authority', entries)
  await reconcilePeerSessions(s, other)
  for (const of of [s, other]) {
    const parts = new Map(of.provisionalCommands('/').map(c => [c.factId, c.parts]))
    expect([begun, twice, before, after].map(id => parts.get(id)!.map(p => [p.outcome, p.reason, p.at]))).toEqual([[['accepted', undefined, undefined]], [['rejected', 'program:begun', 'deal/1']], [['accepted', undefined, undefined]], [['rejected', 'program:other', 'deal/1']]])
  }
  await expect(s.query('top', { name: 'fixture/read/1', ask: hello, at: { topic: 'deal/2', atMs: t } })).rejects.toThrow('BATCH_NO_PROGRAM_BELOW:deal/2')
}, 60_000)
