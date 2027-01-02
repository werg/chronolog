// The program of the `he` domain (docs/HOMOMORPHIC.md §12) as it is built, in a log of four seats: what each posts by itself, a device that fetched all of it folds alike.
// The rules one by one are tested in rust/he/program/tests. `node tools/build-he-program.ts` builds the module.
import { readFileSync } from 'node:fs'
import { compareBytes, encodeCanonicalCbor, hexToBytes, utf8 } from '@chronolog/canonical'
import { createInProcessSandbox } from '@chronolog/materializer'
import { batchConfig, buildLogGenesis, createLogIdentity, LogSession, putGenesis, reconcilePeerSessions } from '@chronolog/peer-session'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterAll, expect, it } from 'vitest'
import { type Codec, decode, encode, nullable } from '../../he/src/codec.js'
import { DAY_MS, domainId, epochId, jobRef, keyId, le, openedDigest, rosterDigest, seedCommit, seenDigest, u64be, windowLabelId } from '../../he/src/names.js'
import { type Entry, type EntryName, HeConfig, type HeEpoch, KeyRequest, ROWS, type Rows, writeEntry } from '../../he/src/records.js'
import { CeremonyState } from '../../he/src/state.js'
import { give } from '../../peer-session/src/entries.fixture.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

const WASM = new Uint8Array(readFileSync(new URL('../../../rust/he/program/program.wasm', import.meta.url)))
const DAY = 20_000, WINDOW = 3_600_000, sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })

it('four seats make an epoch, open a window and make a key, and a device that fetched their entries says the same', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), owner = createLogIdentity()
  const seats = Array.from({ length: 4 }, () => createLogIdentity()).sort((a, b) => compareBytes(hexToBytes(a.id), hexToBytes(b.id)))
  let t = (DAY - 1) * DAY_MS
  const { genesis, entries } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: t, finality: 'none', settings: { '/': { limits: { fuel: 10_000_000 } } },
    initialAuthority: seats.flatMap((seat, i) => admitAs(seat.publicKeyHex, 'writer', `seat-${i}`)),
  })
  const open = (identity: typeof owner) => LogSession.open({ logId: genesis.logId, genesis, identity, modules: { cas, sandbox }, now: () => t, store: new MemoryBytesStore() })
  const [writer, other, ...devices] = await Promise.all([owner, owner, ...seats].map(open)) as [LogSession, LogSession, ...LogSession[]]
  for (const s of [writer, other, ...devices]) await give(s, 'authority', entries)
  t += 1

  // All zeros are a key of ML-KEM, and here nobody opens a box
  const roster = seats.map(({ id }) => ({ id: hexToBytes(id), ek: new Uint8Array(1184) })), log = hexToBytes(genesis.logId), asking = domainId(log, 'vote')
  const eid = epochId(domainId(log, '/'), 1n, rosterDigest(1, roster))
  const epoch: HeEpoch = { number: 1n, eid, f: 1, seats: roster, startDay: BigInt(DAY), days: 30, tailDays: 7, beginsMs: BigInt((DAY - 1) * DAY_MS), turnMs: 600_000 }
  const config = encode(HeConfig, { epochs: [epoch], windows: [{ domain: 'vote', windowMs: WINDOW }] })
  const module = `cas:sha256-${await cas.put(WASM, [], 'public')}`
  expect(await writer.bindTopic({ topic: 'he', module, interpreter: 'batch', config: batchConfig(config), initialState: await putGenesis(cas, encodeCanonicalCbor(new Map())) })).toMatchObject({ ok: true })
  for (const s of devices) await reconcilePeerSessions(writer, s)

  /** What came of a seat's post, on the seat's own device. */
  const post = async <K extends EntryName>(seat: number, name: K, record: Extract<Entry, { name: K }>['record'], content: readonly string[] = []): Promise<string> => {
    t += 1
    const s = devices[seat]!, { factId } = await s.authorCommand({ topic: 'he', command: 'entry', input: writeEntry({ name, record } as Entry), content })
    await reconcilePeerSessions(s, writer)
    for (const to of devices) if (to !== s) await reconcilePeerSessions(writer, to)
    const { outcome, reason } = s.provisionalCommands('/').find(c => c.factId === factId)!.parts[0]!
    return reason ?? outcome ?? 'undecided'
  }
  const row = async <K extends keyof Rows>(s: LogSession, table: K, key: Uint8Array): Promise<Rows[K] | null> => {
    const bytes = await s.query('he', { name: 'he/read/1', ask: encodeCanonicalCbor([table, key]) }) as Uint8Array
    return bytes.length === 0 ? null : decode(ROWS[table] as unknown as Codec<Rows[K]>, bytes)
  }

  // Subset r is all seats but r. Seats 1, 2, 3 and 0 have the first turn of the subsets 0 to 3
  const seeds = [0, 1, 2, 3].map(rank => new Uint8Array(32).fill(rank + 1)), commits = seeds.map((seed, rank) => seedCommit(eid, rank, seed))
  const ranksOf = (seat: number): number[] => [0, 1, 2, 3].filter(rank => rank !== seat)
  for (const [rank, seat] of [1, 2, 3, 0].entries()) {
    const boxes = ranksOf(rank).filter(to => to !== seat).map(to => [to, new Uint8Array(1152)] as const)
    expect(await post(seat, 'HeDeal', { epoch: 1n, seat, deal: 0, commits: [[rank, commits[rank]!]], boxes })).toBe('accepted')
  }
  const check = (seat: number) => post(seat, 'HeCheck', { epoch: 1n, seat, seen: seenDigest(eid, ranksOf(seat).map(rank => commits[rank]!)) })
  expect([await check(0), await check(0), await check(1)]).toEqual(['accepted', 'again', 'accepted'])
  expect(await row(writer, 'epoch', u64be(1n))).toBeNull()
  // Another seat's post is not for seat 2 to sign
  expect(await post(2, 'HeCheck', { epoch: 1n, seat: 3, seen: new Uint8Array(32) })).toBe('author')
  expect(await check(2)).toBe('accepted')
  expect(await row(writer, 'epoch', u64be(1n))).toEqual({ eid, f: 1, n: 4, startDay: BigInt(DAY), days: 30, tailDays: 7 })

  // A window opens with two seats of each subset, whatever one of them says
  t = DAY * DAY_MS
  const day = BigInt(DAY), lid = windowLabelId(eid, asking, WINDOW, day, 3)
  const want = { domain: asking, windowMs: WINDOW, day, window: 3 }, root = (seat: number) => post(seat, 'HeDayRoot', { epoch: 1n, seat, domain: asking, windowMs: WINDOW, day, root: commits[seat]! })
  // Nobody can have sealed to a window before two seats posted their roots
  expect([await root(0), await post(3, 'HeWant', want), await root(1), await post(3, 'HeWant', want)]).toEqual(['accepted', 'early', 'accepted', 'accepted'])
  const shown = seeds.map((_, rank) => new Uint8Array(32).fill(rank + 101)), no = new Uint8Array(32)
  const reveal = (seat: number, seed: (rank: number) => Uint8Array) => post(seat, 'HeReveal', { seat, labels: [[lid, ranksOf(seat).map(rank => [rank, seed(rank)] as const)]] })
  expect([await reveal(3, () => no), await reveal(0, rank => shown[rank]!), await reveal(1, rank => shown[rank]!)]).toEqual(['accepted', 'accepted', 'accepted'])
  expect(await row(writer, 'label', lid)).not.toHaveProperty('open')
  expect(await reveal(2, rank => shown[rank]!)).toBe('accepted')
  expect(await row(writer, 'label', lid)).toMatchObject({ kind: 'window', window: 3, open: openedDigest(shown) })
  expect(await row(writer, 'dissent', Uint8Array.of(...lid, 3))).toEqual(no)

  // A key's parts count only with their content
  const request: KeyRequest = { eid, set: 'B12', scope: { domain: asking, topic: 't', program: no }, nonce: no, dmax: 256, jobs: 1, life: BigInt(DAY_MS), minContributions: 1 }, kid = keyId(request)
  for (const seat of [0, 1]) expect(await post(seat, 'HeSeen', { seat, kind: 'key', domain: 'vote', topic: 't', path: Uint8Array.of(0x80), row: encode(KeyRequest, request) })).toBe('accepted')
  const hash = await cas.put(utf8('the parts'), [], 'public'), content = `cas:sha256-${hash}`
  const part = (seat: number, declared: readonly string[]) => post(seat, 'HeSubsetMsg', { kind: 'bgv-part', ref: kid, seat, items: ranksOf(seat).map(rank => [rank, commits[rank]!] as const), content }, declared)
  expect(await part(0, [])).toBe('content')
  for (const seat of [0, 1, 2]) expect(await part(seat, [hash])).toBe('accepted')
  const confirm = (seat: number) => post(seat, 'HeConfirm', { kind: 'bgv', ref: kid, seat, digest: no, content }, [hash])
  expect([await confirm(0), await confirm(3)]).toEqual(['accepted', 'accepted'])
  const key = await row(writer, 'key', kid)
  expect(key).toEqual({ pkid: no, cas: content, endsMs: BigInt(t + DAY_MS) })

  // A job for a key that is not there
  const job = encodeCanonicalCbor('no job'), name = jobRef('t', le(0, 1), job)
  expect(await post(0, 'HeSeen', { seat: 0, kind: 'job', domain: 'vote', topic: 't', path: le(0, 1), row: job })).toBe('malformed')
  expect(await row(writer, 'refused', name)).toBeNull()

  await reconcilePeerSessions(writer, other)
  expect(await row(other, 'key', kid)).toEqual(key)
  const ceremony = decode(nullable(CeremonyState), await other.query('he', { name: 'he/ceremony/1', ask: encodeCanonicalCbor(1n) }) as Uint8Array)
  expect(ceremony).toMatchObject({ phase: 'ready', convicted: [], checked: [0, 1, 2], next: [1, 1, 1, 1], complaints: [], lacks: [] })
  expect(ceremony!.slots).toEqual(commits.map((commit, rank) => ({ dealer: (rank + 1) % 4, deal: 0, commit })))
}, 120_000)
