// Comprehensive tests for Step 1 of docs/specs/28-WHAT-IS-LEFT-TO-BUILD.md:
// C1 (start with programs below programs), C2 (branch roots), C3 (upstream evidence fuel at 125 inst/byte),
// C4 (self-sealed entries hardened on service + peers against redating, re-seeding, extra parts, junk seals),
// C7 (held with ancestor walk, plus query/queryFinal/queryAtSnapshot/changes of sub-programs directly by topic),
// C8 (512-byte topic names).
import { readFileSync } from 'node:fs'
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, principalIdSync, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync } from '@chronolog/crypto'
import { decodeAnyEntry, encodeEntry, type Entry } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import { check } from '@chronolog/state-tree'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterAll, describe, expect, it, onTestFinished } from 'vitest'
import {
  aboveOf, all, cbor, fact, get, key, load, MODULE, NOW, PUBLIC, seal, set, settle, Store, topicOf,
} from '../../materializer/src/batch-program.test-support.js'
import { batchConfig, createLog, createLogIdentity, LogService, LogSession, putGenesis } from './index.js'

const WASM = new Uint8Array(readFileSync(new URL('../../materializer/src/fixtures/batch-program/program.wasm', import.meta.url)))
const ABOVE_WASM = aboveOf(WASM)
const ABOVE = 'b1'.repeat(32), PLAIN = MODULE
const sandbox = new QuickJsSandbox()
afterAll(() => { sandbox.dispose() })

describe('Step 1: Chronolog foundations (C1, C2, C3, C4, C7, C8)', () => {
  it('C1: start recursively begins programs below programs (3 layers) and refuses on child refusal or depth > 4', async () => {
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

  it('C3: upstream evidence billing (a5fefd76a) bounds witness bytes <= 9300*topics + 80*fuel without double-charging', async () => {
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

  it('C1 + C2 + C4 + C7 + C8 end-to-end: sub-program queries/changes by topic, ancestor-aware held, and hardened C4 rejecting all review PoC attacks', async () => {
    const clock = { t: 1_800_000_000_000 }, now = () => clock.t
    const owner = createLogIdentity(), payer = createLogIdentity()
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
    const genesis = await createLog(service, { creator: owner, finality: { signers: { roles: ['owner'] }, quietMs: 100, intervalMs: 0 } })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const session = new LogSession({ logId: genesis.logId, genesis, identity: owner, host: service, modules: { cas, sandbox }, now })
    onTestFinished(() => session.close())
    await session.bootFromHost()

    const plainHash = await cas.put(WASM, [], 'public')
    const aboveHash = await cas.put(ABOVE_WASM, [], 'public')

    // C8: long nested topic name > 160 bytes inside `book/deal/<id>`
    const longId = 'a'.repeat(64)
    const leafGenesis = encodeCanonicalCbor([[key('bal'), key('init-ok')]])
    // Note: book has shorter notice (30_000) than deal (60_000) to test C7 min-notice ancestor walk!
    const bookGenesis = encodeCanonicalCbor(cbor({
      own: [[key('bookRow'), key('book-val')]],
      begins: [{ topic: `deal/${longId}`, program: hexToBytes(plainHash), config: PUBLIC.config, notice: 60_000n, genesis: leafGenesis }],
    }))
    const topGenesis = encodeCanonicalCbor(cbor({
      begins: [{ topic: 'book', program: hexToBytes(aboveHash), config: PUBLIC.config, notice: 30_000n, genesis: bookGenesis }],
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

    // C7: LogSession.held inspects nested sub-programs AND walks ancestors for effective min notice
    expect(await session.held('book', clock.t)).toMatchObject({ program: aboveHash, notice: 30_000, ended: false })
    expect(await session.held(`book/deal/${longId}`, clock.t)).toMatchObject({ program: plainHash, notice: 30_000, ended: false })

    // C7: query, queryFinal, queryAtSnapshot of a sub-program DIRECTLY BY ITS TOPIC (no `at`, no `'top'`!)
    expect(await session.query(`book/deal/${longId}`, { name: 'fixture/read/1', ask: key('bal') })).toEqual(utf8('init-ok'))
    expect(await session.queryAtSnapshot(session.captureSnapshot(), `book/deal/${longId}`, { name: 'fixture/read/1', ask: key('bal') })).toEqual(utf8('init-ok'))
    const qFinal = await session.queryFinal(`book/deal/${longId}`, { name: 'fixture/read/1', ask: key('bal') })
    expect(qFinal).toMatchObject({ kind: 'final', value: utf8('init-ok') })

    // C7: changes (named rows) of a sub-program DIRECTLY BY ITS TOPIC (layer 3 and layer 2 isolated!)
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

    // C7: ending `book` (layer 2) causes `held('book/deal/<longId>')` (layer 3) to report `ended: true`!
    const endAt = clock.t + 35_000
    const endRes = await session.authorCommand({ topic: 'top', command: 'entry', input: all('top', { changes: [{ topic: 'book', from: endAt, end: true }] }) })
    expect(endRes.provisionalOutcome?.status).toBe('accepted')
    expect(await session.held(`book/deal/${longId}`, endAt - 1)).toMatchObject({ ended: false })
    expect(await session.held(`book/deal/${longId}`, endAt)).toMatchObject({ ended: true })

    // C2: proveBranch proves `book` branch root inside domain root and proves a row inside `book/deal/<longId>/t0` against `book`'s branch root
    for (let i = 0; i < 4; i++) { clock.t += 200; await session.syncWithHost() }
    const fin = await session.finalState('/')
    const branch = await session.proveBranch('book', null, fin.state)
    expect(branch.branchRoot).not.toBeNull()
    expect(check(branch.domainRoot, branch.path, branch.witness)).toMatchObject({ found: 'map' })
    const rowProof = await session.proveBranch('book', [`deal/${longId}/t0`, key('bal')], fin.state)
    expect(bytesToHex(rowProof.branchRoot!)).toBe(bytesToHex(branch.branchRoot!))
    expect(check(rowProof.branchRoot!, rowProof.path, rowProof.witness)).toMatchObject({ found: 'value' })

    // C4: self-sealed batch entry (1 signature total, outer entry seal === null!)
    const payBegin = await putGenesis(cas, encodeCanonicalCbor([]))
    const payBind = await session.bindTopic({
      topic: ['pay/t0'],
      module: `cas:sha256-${plainHash}`,
      interpreter: 'batch',
      config: batchConfig(PUBLIC.config, undefined, 'pay'),
      initialState: payBegin,
    })
    expect(payBind).toMatchObject({ ok: true })
    for (let i = 0; i < 4; i++) { clock.t += 200; await session.syncWithHost() }

    const ownerKey = hexToBytes(owner.publicKeyHex)
    const ownerId = principalIdSync(ownerKey)
    const payload = encodeCanonicalCbor(['own', ownerId, BigInt(clock.t), new Uint8Array(0), key('owner-row')])
    const sig = signMLDSA65Sync(owner.signingSeed, payload)
    const ownSeal = seal(ownerId, sig)

    const authored = await session.authorCommand({ topic: 'pay/t0', command: 'entry', input: payload, ownSeal, authorTimeMs: clock.t })
    expect(authored.provisionalOutcome?.status).toBe('accepted')
    const rawRow = session.heldEntries('/')!.find(r => r.said.id === authored.factId)!
    const decodedOuter = decodeAnyEntry(rawRow.entry) as Entry
    expect(decodedOuter.seal).toBeNull()
    expect(authored.entry.ownSeal).toEqual(ownSeal)

    // Mismatched authorTimeMs vs signed datedMs is rejected immediately on authoring
    await expect(session.authorCommand({
      topic: 'pay/t0',
      command: 'entry',
      input: encodeCanonicalCbor(['own', ownerId, BigInt(clock.t + 5), new Uint8Array(0), key('date-mismatch')]),
      ownSeal: seal(ownerId, signMLDSA65Sync(owner.signingSeed, encodeCanonicalCbor(['own', ownerId, BigInt(clock.t + 5), new Uint8Array(0), key('date-mismatch')]))),
      authorTimeMs: clock.t,
    })).rejects.toThrow('OWN_SEAL_DATE_MISMATCH')

    // Tampered ownSeal must be rejected on authoring
    const badSig = sig.slice()
    badSig[0] = (badSig[0]! ^ 0xff)
    await expect(session.authorCommand({
      topic: 'pay/t0',
      command: 'entry',
      input: encodeCanonicalCbor(['own', ownerId, BigInt(clock.t + 1), new Uint8Array(0), key('owner-row')]),
      ownSeal: seal(ownerId, badSig),
      authorTimeMs: clock.t + 1,
    })).rejects.toThrow('INVALID_OWN_SEAL')

    // Another peer verifies the self-sealed entry
    const peerCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await peerCas.put(WASM, [], 'public')
    await peerCas.put(ABOVE_WASM, [], 'public')
    const peer = new LogSession({ logId: genesis.logId, genesis, identity: payer, host: service, modules: { cas: peerCas, sandbox }, now })
    onTestFinished(() => peer.close())
    for (let i = 0; i < 4; i++) { clock.t += 200; await session.syncWithHost() }
    await peer.bootFromHost()
    await peer.syncWithHost()
    expect(peer.factStatus('/', authored.factId)).toMatch(/accepted|final/)

    // ---- Adversarial PoC suite (every attack from review-poc.test.ts MUST be rejected!) ----
    const freshAt = clock.t
    const fresh = encodeCanonicalCbor(['own', ownerId, BigInt(freshAt), new Uint8Array(0), key('poc-row')])
    const freshSeal = seal(ownerId, signMLDSA65Sync(owner.signingSeed, fresh))
    const first = await session.authorCommand({ topic: 'pay/t0', command: 'entry', input: fresh, ownSeal: freshSeal, authorTimeMs: freshAt })
    const heldFirst = session.heldEntries('/')!.find(r => r.said.id === first.factId)!
    const wire = decodeAnyEntry(heldFirst.entry) as Entry
    const keys = heldFirst.keys

    const submitMutated = async (mutated: Entry) => {
      const [res] = await service.submitEntries(genesis.logId, { domain: '/', items: [{ entry: encodeEntry(mutated), keys }] })
      return res!
    }

    // Attack 1: redating `head.at` by 150ms -> REJECTED by service
    expect(await submitMutated({ ...wire, head: { ...wire.head, at: wire.head.at! - 150 } })).toMatchObject({ ok: false, code: 'INVALID_SIGNATURE' })
    // Attack 2: altering `seed` to mint a second entry id -> REJECTED by service
    expect(await submitMutated({ ...wire, seed: new Uint8Array(32).fill(7) })).toMatchObject({ ok: false, code: 'INVALID_SIGNATURE' })
    // Attack 3: appending unauthenticated `note/0` part -> REJECTED by service
    expect(await submitMutated({ ...wire, parts: [...wire.parts, ['note/0', ['forged', 'the author never wrote this']] as never] })).toMatchObject({ ok: false, code: 'INVALID_SIGNATURE' })
    // Attack 4: replacing `seal` with 3 garbage bytes -> REJECTED by service, log stays healthy!
    const junk: Entry = { ...wire, seed: new Uint8Array(32).fill(9), parts: wire.parts.map(p => p[0] === 'seal' ? ['seal', new Uint8Array([1, 2, 3])] as never : p) }
    expect(await submitMutated(junk)).toMatchObject({ ok: false, code: 'INVALID_SIGNATURE' })

    // Syncing MUST succeed cleanly for author, peer, AND a brand-new late device (zero LOG_ENTRY_INVALID!)
    for (let i = 0; i < 4; i++) {
      clock.t += 200
      await session.syncWithHost()
      await peer.syncWithHost()
    }
    const late = new LogSession({ logId: genesis.logId, genesis, identity: createLogIdentity(), host: service, modules: { cas: peerCas, sandbox }, now })
    onTestFinished(() => late.close())
    await late.bootFromHost()
    await late.syncWithHost()

    // Peer and late device hold ONLY the 2 genuine self-sealed entries (0 mutated, 0 junk!)
    for (const dev of [peer, late]) {
      const ownEntries = dev.heldEntries('/')!.filter(r => r.said.ownSeal !== null)
      expect(ownEntries.map(r => r.said.id).sort()).toEqual([authored.factId, first.factId].sort())
      expect(dev.factStatus('/', first.factId)).toMatch(/accepted|final/)
    }
  }, 60_000)
})
