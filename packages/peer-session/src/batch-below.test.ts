// Programs below a batch program as a log has them: how they begin with it, what is asked and shown of each by its topic alone, and what evidence of them costs.
import { readFileSync } from 'node:fs'
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, utf8 } from '@chronolog/canonical'
import { check } from '@chronolog/state-tree'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterAll, describe, expect, it, onTestFinished } from 'vitest'
import {
  aboveOf, all, cbor, fact, get, key, load, MODULE, NOW, PUBLIC, set, settle, Store, topicOf,
} from '../../materializer/src/batch-program.test-support.js'
import { batchConfig, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService, LogSession, putGenesis } from './index.js'
import { createInProcessSandbox } from '@chronolog/materializer'
import { admitAs } from './authority-page.fixture.js'

const WASM = new Uint8Array(readFileSync(new URL('../../materializer/src/fixtures/batch-program/program.wasm', import.meta.url)))
const ABOVE_WASM = aboveOf(WASM)
const ABOVE = 'b1'.repeat(32), PLAIN = MODULE
const sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })

describe('programs below a batch program, in a log', () => {
  it('start recursively begins programs below programs (3 layers) and refuses on child refusal or depth > 4', async () => {
    const [above, plain] = await Promise.all([load(ABOVE_WASM, {}, ABOVE), load(WASM, {}, PLAIN)])
    const store = new Store()
    store.programs.set(ABOVE, above)
    store.programs.set(PLAIN, plain)

    // Layer 1 (above) -> begins `book` (layer 2, above) -> begins `deal/7` (layer 3, plain) with genesis state
    const leafGenesis = encodeCanonicalCbor([[key('hello'), key('genesis-world')]])
    const bookGenesis = encodeCanonicalCbor(cbor({
      own: [[key('bookKey'), key('bookVal')]],
      begins: [{ topic: 'deal/7', program: hexToBytes(PLAIN), config: PUBLIC.config, notice: 3_600_000n, genesis: leafGenesis }],
    }))
    const topGenesis = encodeCanonicalCbor(cbor({
      begins: [{ topic: 'book', program: hexToBytes(ABOVE), config: PUBLIC.config, notice: 7_200_000n, genesis: bookGenesis }],
    }))

    const started = above.start(PUBLIC, topGenesis, store)
    expect('refused' in started).toBe(false)
    if ('refused' in started) return
    store.keep(started.nodes, started.topics.map(t => t.state.top.hash))
    const world = new Map(started.topics.map(t => [t.name, t.state]))
    expect([...world.keys()].sort()).toEqual(['book', 'book/deal/7', 'book/deal/7/t0'])
    expect(above.held(topicOf(PUBLIC, world, 'book'), NOW, store)).toMatchObject({ program: ABOVE, notice: 7_200_000, ended: false })
    expect(above.held(topicOf(PUBLIC, world, 'book/deal/7'), NOW, store)).toMatchObject({ program: PLAIN, notice: 3_600_000, ended: false })

    // A fact can immediately read the genesis state begun at layer 3
    const askLeaf = cbor({
      topic: 'deal/7', program: hexToBytes(PLAIN), fuel: BigInt(plain.needs(PUBLIC, get(key('hello')))!.fuel), input: get(key('hello')), uses: [['t0', 'read']],
    })
    const bookPayload = all('', {}, askLeaf)
    const askBook = cbor({
      topic: 'book', program: hexToBytes(ABOVE), fuel: BigInt(above.needs(PUBLIC, bookPayload)!.fuel), input: bookPayload,
      uses: [['', 'write'], ['deal/7', 'read'], ['deal/7/t0', 'read']],
    })
    const topPayload = all('top', {}, askBook)
    const ran = settle(above, world, [{ ...fact(1, topPayload, NOW), content: [ABOVE, PLAIN] }], store, PUBLIC)
    expect(ran.outcomes[0]!.code).toBe('accepted')
    const decoded = decodeCanonicalCbor(ran.outcomes[0]!.answer, DEFAULT_DECODE_LIMITS) as Map<string, unknown>
    const belowBook = (decoded.get('below') as Map<string, unknown>[])[0]!
    const bookAnswer = decodeCanonicalCbor(belowBook.get('answer') as Uint8Array, DEFAULT_DECODE_LIMITS) as Map<string, unknown>
    const belowDeal = (bookAnswer.get('below') as Map<string, unknown>[])[0]!
    expect(new TextDecoder().decode(belowDeal.get('answer') as Uint8Array)).toBe('genesis-world')

    // Refusal in child aborts the whole start
    const badGenesis = encodeCanonicalCbor(cbor({
      begins: [{ topic: 'book', program: hexToBytes(ABOVE), config: PUBLIC.config, notice: 0n, genesis: encodeCanonicalCbor(123n) }],
    }))
    expect(above.start(PUBLIC, badGenesis, store)).toEqual({ refused: 'genesis' })

    // Depth > 4 is rejected
    const layer = (depth: number): Uint8Array => depth === 0 ? encodeCanonicalCbor([]) : encodeCanonicalCbor(cbor({
      begins: [{ topic: 'book', program: hexToBytes(ABOVE), config: PUBLIC.config, notice: 0n, genesis: layer(depth - 1) }],
    }))
    expect(() => above.start(PUBLIC, layer(4), store)).toThrow('too many programs one below another')
  })

  it('bounds witness bytes <= 9300*topics + 80*fuel without double-charging', async () => {
    const plain = await load(WASM, {}, PLAIN)
    const store = new Store()
    store.programs.set(PLAIN, plain)
    const big = new Uint8Array(16_384).fill(0x5a)
    const started = plain.start(PUBLIC, encodeCanonicalCbor([[key('big'), big], [key('small'), key('ok')]]), store)
    if ('refused' in started) throw new Error(started.refused)
    store.keep(started.nodes, started.topics.map(t => t.state.top.hash))
    const world = new Map(started.topics.map(t => [t.name, t.state]))

    const smallRun = settle(plain, world, [fact(1, get(key('small')))], store, { ...PUBLIC, trace: 'evidence' })
    const bigRun = settle(plain, world, [fact(2, get(key('big')))], store, { ...PUBLIC, trace: 'evidence' })
    expect(smallRun.outcomes[0]!.code).toBe('accepted')
    expect(bigRun.outcomes[0]!.code).toBe('accepted')
    // Reading 16,384 bytes costs ~205 fuel (125 inst/byte), NOT 410+ (no double charge!)
    const delta = bigRun.outcomes[0]!.fuel - smallRun.outcomes[0]!.fuel
    expect(delta).toBeGreaterThanOrEqual(200)
    expect(delta).toBeLessThan(350)
    for (const r of [smallRun, bigRun]) {
      const evBytes = r.traces![0]!.witness!.length
      const topics = r.bounds[0]!.uses.length
      expect(evBytes).toBeLessThanOrEqual(9_300 * topics + 80 * r.outcomes[0]!.fuel)
    }
  })

  it('answers, tells its changes and is shown by the topic alone, whatever stands above', async () => {
    const clock = { t: 1_800_000_000_000 }, now = () => clock.t
    const owner = createLogIdentity()
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
    const genesis = await createLog(service, { creator: owner, finality: { signers: { holders: ['govern'] }, quietMs: 100, intervalMs: 0 } })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const session = new LogSession({ logId: genesis.logId, genesis, identity: owner, host: service, modules: { cas, sandbox }, now })
    onTestFinished(() => session.close())
    await session.bootFromHost()

    const plainHash = await cas.put(WASM, [], 'public')
    const aboveHash = await cas.put(ABOVE_WASM, [], 'public')

    // long nested topic name > 160 bytes inside `book/deal/<id>`
    const longId = 'a'.repeat(64)
    const leafGenesis = encodeCanonicalCbor([[key('bal'), key('init-ok')]])
    // Note: book has shorter notice (half an hour) than deal (an hour) to test C7 min-notice ancestor walk!
    const bookGenesis = encodeCanonicalCbor(cbor({
      own: [[key('bookRow'), key('book-val')]],
      begins: [{ topic: `deal/${longId}`, program: hexToBytes(plainHash), config: PUBLIC.config, notice: 3_600_000n, genesis: leafGenesis }],
    }))
    const topGenesis = encodeCanonicalCbor(cbor({
      begins: [{ topic: 'book', program: hexToBytes(aboveHash), config: PUBLIC.config, notice: 1_800_000n, genesis: bookGenesis }],
    }))
    const began = await putGenesis(cas, topGenesis)
    const bound = await session.bindTopic({
      topic: ['top', 'book', 'book/*', 'book/*/*', 'book/*/*/*', 't0'],
      module: `cas:sha256-${aboveHash}`,
      interpreter: 'batch',
      config: batchConfig(PUBLIC.config),
      initialState: began,
    })
    expect(bound).toMatchObject({ ok: true })
    for (let i = 0; i < 4; i++) { clock.t += 200; await session.syncWithHost() }

    // LogSession.held inspects nested sub-programs AND walks ancestors for effective min notice
    expect(await session.held('book', clock.t)).toMatchObject({ program: aboveHash, notice: 1_800_000, ended: false })
    expect(await session.held(`book/deal/${longId}`, clock.t)).toMatchObject({ program: plainHash, notice: 1_800_000, ended: false })

    // query, queryFinal, queryAtSnapshot of a sub-program DIRECTLY BY ITS TOPIC (no `at`, no `'top'`!)
    expect(await session.query(`book/deal/${longId}`, { name: 'fixture/read/1', ask: key('bal') })).toEqual(utf8('init-ok'))
    expect(await session.queryAtSnapshot(session.captureSnapshot(), `book/deal/${longId}`, { name: 'fixture/read/1', ask: key('bal') })).toEqual(utf8('init-ok'))
    const qFinal = await session.queryFinal(`book/deal/${longId}`, { name: 'fixture/read/1', ask: key('bal') })
    expect(qFinal).toMatchObject({ kind: 'final', value: utf8('init-ok') })

    // changes (named rows) of a sub-program DIRECTLY BY ITS TOPIC (layer 3 and layer 2 isolated!)
    const snap1 = session.captureSnapshot()
    const dealRows: string[] = []
    await session.changes(`book/deal/${longId}`, 'fixture/rows/1', null, snap1, (topic, part) => {
      dealRows.push(...part.rows.map(r => `${topic}:${new TextDecoder().decode(r.key)}=${new TextDecoder().decode(r.value)}`))
    })
    expect(dealRows).toEqual([`book/deal/${longId}/t0:bal=init-ok`])

    const bookRows: string[] = []
    await session.changes('book', 'fixture/rows/1', null, snap1, (topic, part) => {
      bookRows.push(...part.rows.map(r => `${topic}:${new TextDecoder().decode(r.key)}=${new TextDecoder().decode(r.value)}`))
    })
    expect(bookRows).toEqual(['book:bookRow=book-val'])

    // With `below` each program says what it has, and which one it is
    const withBelow = async (from: typeof snap1 | null, to: typeof snap1) => {
      const told: string[] = []
      await session.changes('book', 'fixture/rows/1', from, to, (topic, part, by) => { told.push(...part.rows.map(r => `${topic}:${new TextDecoder().decode(r.key)}=${new TextDecoder().decode(r.value)} of ${by === undefined ? 'book' : `${by.topic} ${by.program}`}`)) }, { below: true })
      return told
    }
    expect((await withBelow(null, snap1)).sort()).toEqual([`book/deal/${longId}/t0:bal=init-ok of book/deal/${longId} ${plainHash}`, 'book:bookRow=book-val of book'])

    // Update layer-3 state and verify incremental `changes` delta on the sub-program by its topic
    const updateLeaf = set(key('bal'), key('updated-v2'))
    const leafNeeds = (await session.boundBelow('top', { module: `cas:sha256-${plainHash}`, config: PUBLIC.config, input: updateLeaf }))!
    const askLeaf = cbor({ topic: `deal/${longId}`, program: hexToBytes(plainHash), fuel: BigInt(leafNeeds.fuel), input: updateLeaf, uses: leafNeeds.uses.map(u => [u.name, u.how]) })
    const bookPayload = all('', {}, askLeaf)
    const bookNeeds = (await session.boundBelow('top', { module: `cas:sha256-${aboveHash}`, config: PUBLIC.config, input: bookPayload }))!
    const askBook = cbor({ topic: 'book', program: hexToBytes(aboveHash), fuel: BigInt(bookNeeds.fuel), input: bookPayload, uses: bookNeeds.uses.map(u => [u.name, u.how]) })
    const upd = await session.authorCommand({ topic: 'top', command: 'entry', input: all('top', {}, askBook), content: [aboveHash, plainHash] })
    expect(upd.provisionalOutcome?.status).toBe('accepted')
    expect(await session.query(`book/deal/${longId}`, { name: 'fixture/read/1', ask: key('bal') })).toEqual(utf8('updated-v2'))

    const snap2 = session.captureSnapshot()
    const deltaRows: string[] = []
    await session.changes(`book/deal/${longId}`, 'fixture/rows/1', snap1, snap2, (topic, part) => {
      deltaRows.push(...part.rows.map(r => `${topic}:${new TextDecoder().decode(r.key)}=${new TextDecoder().decode(r.value)}`))
    })
    expect(deltaRows).toEqual([`book/deal/${longId}/t0:bal=updated-v2`])
    expect((await withBelow(snap1, snap2)).filter(told => told.startsWith('book/deal/'))).toContain(`book/deal/${longId}/t0:bal=updated-v2 of book/deal/${longId} ${plainHash}`)

    // ending `book` (layer 2) causes `held('book/deal/<longId>')` (layer 3) to report `ended: true`!
    const endAt = clock.t + 1_900_000
    const endRes = await session.authorCommand({ topic: 'top', command: 'entry', input: all('top', { changes: [{ topic: 'book', from: endAt, end: true }] }) })
    expect(endRes.provisionalOutcome?.status).toBe('accepted')
    expect(await session.held(`book/deal/${longId}`, endAt - 1)).toMatchObject({ ended: false })
    expect(await session.held(`book/deal/${longId}`, endAt)).toMatchObject({ ended: true })

    // proveBranch proves `book` branch root inside domain root and proves a row inside `book/deal/<longId>/t0` against `book`'s branch root
    for (let i = 0; i < 4; i++) { clock.t += 200; await session.syncWithHost() }
    const fin = await session.finalState('/')
    const branch = await session.proveBranch('book', null, fin.state)
    expect(branch.branchRoot).not.toBeNull()
    expect(check(branch.domainRoot, branch.path, branch.witness)).toMatchObject({ found: 'map' })
    const rowProof = await session.proveBranch('book', [`deal/${longId}/t0`, key('bal')], fin.state)
    expect(bytesToHex(rowProof.branchRoot!)).toBe(bytesToHex(branch.branchRoot!))
    expect(check(rowProof.branchRoot!, rowProof.path, rowProof.witness)).toMatchObject({ found: 'value' })
  }, 60_000)

  it.each([['public', 'public'], ['private', undefined]] as const)('gets a program that begins below another in a %s domain of a log that is private otherwise', async (_, readers) => {
    const clock = { t: 1_800_000_000_000 }, now = () => clock.t, owner = createLogIdentity(), other = createLogIdentity(), team = 'a1'.repeat(32), teamKey = generateEpochKey()
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
    const finality = { signers: { holders: ['govern'] }, quietMs: 100, intervalMs: 0 } as const
    const genesis = await createLog(service, { creator: owner, finality, settings: { '/': { readers: { group: team } }, open: { order: finality, ...(readers === undefined ? {} : { readers }) } },
      initialAuthority: admitAs(other.id, 'writer'), initialGroups: [groupEpoch(team, teamKey)] })
    const device = async (identity: typeof owner) => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), session = new LogSession({ logId: genesis.logId, genesis, identity, host: service, modules: { cas, sandbox }, now })
      onTestFinished(() => session.close())
      session.setGroupKey(team, teamKey)
      await session.bootFromHost()
      return { cas, session }
    }
    const { cas, session } = await device(owner), plain = await cas.put(WASM, [], 'public'), above = await cas.put(ABOVE_WASM, [], 'public')
    const began = await putGenesis(cas, encodeCanonicalCbor(cbor({ begins: [{ topic: 'book', program: hexToBytes(plain), config: PUBLIC.config, notice: 0n, genesis: encodeCanonicalCbor([]) }] })))
    await session.publishContent([plain, above, began.slice('cas:sha256-'.length)])
    expect(await session.bindTopic({ topic: ['open/top', 'open/book'], module: `cas:sha256-${above}`, interpreter: 'batch', config: batchConfig(PUBLIC.config, undefined, 'open', readers === undefined ? [`cas:sha256-${plain}`] : []), initialState: began })).toMatchObject({ ok: true })
    clock.t += 200
    await session.syncWithHost()
    const { factId, provisionalOutcome } = await session.authorCommand({ topic: 'open/top', command: 'entry', input: all('top', {}) })
    expect(provisionalOutcome?.status).toBe('accepted')
    await session.syncWithHost()
    const { session: second } = await device(other)
    await second.syncWithHost()
    expect([second.factStatus('open', factId), await second.held('open/book', clock.t)]).toMatchObject(['provisional', { program: plain, ended: false }])
  })
})
