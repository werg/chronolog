// Four seats that do their duties (packages/he/src/duties.ts) on a real log: each asks its own session at its final cut (`finalState`), with the program of the `he` domain as it is built.
import { readFileSync } from 'node:fs'
import { compareBytes, encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import { generateMlKemKeyPair } from '@chronolog/crypto'
import { createInProcessSandbox } from '@chronolog/materializer'
import { batchConfig, buildLogGenesis, createLogIdentity, LogSession, putGenesis, reconcilePeerSessions } from '@chronolog/peer-session'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest'
import { decode, encode, hex } from '../../he/src/codec.js'
import { beacon, beaconFromLabelRow, beaconRequest, beaconWindow, HeBeaconError, settleBeaconReveals, windowEndMs } from '../../he/src/beacon.js'
import { type Ask, type Due, Duties, type Situation } from '../../he/src/duties.js'
import { type He, loadHe, type PartWithProofs, type WindowAt } from '../../he/src/he.js'
import { MemoryStore } from '../../he/src/he.test-support.js'
import { type Keyholder, nameOf } from '../../he/src/keyholder.js'
import { boxId, contributionContext, DAY_MS, domainId, epochId, jobRef, keyId, labelId, pathBytes, rosterDigest } from '../../he/src/names.js'
import { Contribution, type Entry, HeConfig, type HeEpoch, Job, KeyRequest, LabelRequest, LkemCt, readEntry, SealedPayload, writeEntry } from '../../he/src/records.js'
import { finalState, HeState, StateMovedError } from '../../he/src/state.js'
import { give } from '../../peer-session/src/entries.fixture.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

const START = 20_000n, NOON = Number(START) * DAY_MS + DAY_MS / 2, WINDOW = DAY_MS / 4
const SOME = new Uint8Array(32).fill(7), program = new Uint8Array(32).fill(9)
const WASM = new Uint8Array(readFileSync(new URL('../../../rust/he/program/program.wasm', import.meta.url))), sandbox = createInProcessSandbox()
let he: He
const opened: LogSession[] = []
beforeAll(async () => { he = await loadHe() })
afterEach(async () => { for (const s of opened.splice(0)) await s.close() })
afterAll(() => { sandbox.dispose() })

/** The seat of a person in one epoch. */
interface Member {
  readonly epoch: HeEpoch; readonly seat: number; readonly session: LogSession; readonly holder: Keyholder; readonly duties: Duties; readonly store: MemoryStore
  here: boolean
  /** The last entry that it was given. */
  told?: Place
}
interface Place { readonly authorTimeMs: number; readonly factId: string }
interface Posted { readonly entry: Entry; readonly author: Uint8Array; readonly atMs: number; readonly code: string; readonly place: Place }
/** Changes what a seat posts. */
type Tamper = (due: Due, seat: number) => Due | null

/** The entries of the `he` domain that are final on a device, after that one. */
function final(session: LogSession, after?: Place): readonly Posted[] {
  return session.finalCommands('/', { ...after === undefined ? {} : { after }, limit: 10_000 }).map(({ factId, authorHex, authorTimeMs, parts: [part] }) => {
    if (authorTimeMs === null || part?.outcome === undefined) throw new Error('not folded')
    return { entry: readEntry(part.input as Uint8Array), author: hexToBytes(authorHex), atMs: authorTimeMs, code: part.reason ?? part.outcome, place: { authorTimeMs, factId } }
  })
}

class Log {
  readonly contents = new Map<string, Uint8Array>()
  readonly taken: Posted[] = []
  readonly refused: Posted[] = []
  asks: Ask[] = []
  rows: (readonly [Uint8Array, Uint8Array])[] = []
  sealed: Situation['sealed'] = []
  closed = 0n
  tamper: Tamper = due => due
  windowMs = WINDOW
  private last: Place | undefined
  private constructor(
    private readonly clock: { now: number }, private readonly cas: ContentAddressedStore, private readonly module: string, private readonly initialState: string,
    readonly owner: LogSession, private readonly devices: readonly LogSession[], readonly team: Uint8Array, readonly epochs: readonly HeEpoch[],
    /** Of the first epoch, then those of the others. */
    readonly members: readonly Member[],
  ) {}
  get now(): number { return this.clock.now }
  set now(ms: number) { this.clock.now = ms }
  get epoch(): HeEpoch { return this.epochs[0]! }

  /** So many epochs, one after the other, with the same people. The owner's device says what is final. */
  static async make(epochs = 1): Promise<Log> {
    const begins = Number(START - 2n) * DAY_MS, clock = { now: begins - 60_000 }, cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), owner = createLogIdentity()
    const people = Array.from({ length: 4 }, () => createLogIdentity()).sort((a, b) => compareBytes(hexToBytes(a.id), hexToBytes(b.id)))
    const { genesis, entries } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.now, finality: { signers: { holders: ['govern'] }, quietMs: 100, intervalMs: 0 }, settings: { '/': { limits: { fuel: 10_000_000 } } },
      initialAuthority: people.flatMap((person, i) => admitAs(person.publicKeyHex, 'writer', `seat-${i}`)),
    })
    const sessions = await Promise.all([owner, ...people].map(identity => LogSession.open({ logId: genesis.logId, genesis, identity, modules: { cas, sandbox }, now: () => clock.now, store: new MemoryBytesStore() })))
    opened.push(...sessions)
    for (const s of sessions) await give(s, 'authority', entries)
    const [host, ...devices] = sessions as [LogSession, ...LogSession[]], log = hexToBytes(genesis.logId)
    const keys = people.map((_, seat) => generateMlKemKeyPair(new Uint8Array(64).fill(seat + 20))), seats = people.map(({ id }, i) => ({ id: hexToBytes(id), ek: keys[i]!.publicKey }))
    const all = Array.from({ length: epochs }, (_, i): HeEpoch => ({
      number: BigInt(i + 1), eid: epochId(domainId(log, '/'), BigInt(i + 1), rosterDigest(1, seats)), f: 1, seats, startDay: START + BigInt(30 * i), days: 30, tailDays: 7,
      beginsMs: BigInt(begins + 30 * i * DAY_MS), turnMs: 600_000,
    }))
    const members = all.flatMap(epoch => devices.map((session, seat): Member => {
      const store = new MemoryStore(), holder = he.keyholder(epoch, { id: seats[seat]!.id, dk: keys[seat]!.secretKey, store })
      return { epoch, seat, session, holder, duties: new Duties(holder), store, here: true }
    }))
    const module = `cas:sha256-${await cas.put(WASM, [], 'public')}`, out = new Log(clock, cas, module, await putGenesis(cas, encodeCanonicalCbor(new Map())), host, devices, domainId(log, 'team'), all, members)
    clock.now += 1
    await out.bind()
    clock.now = begins
    return out
  }
  /** Binds the program with the windows of now. */
  async bind(): Promise<void> {
    const config = batchConfig(encode(HeConfig, { epochs: [...this.epochs], windows: [{ domain: 'team', windowMs: this.windowMs }] }))
    expect(await this.owner.bindTopic({ topic: 'he', module: this.module, interpreter: 'batch', config, initialState: this.initialState })).toMatchObject({ ok: true })
    await this.close()
  }
  /** All that was posted gets final on every device. */
  private async close(): Promise<void> {
    for (const s of this.devices) await reconcilePeerSessions(s, this.owner)
    this.now += 1000
    await this.owner.publishVotes()
    for (const s of this.devices) await reconcilePeerSessions(this.owner, s)
    const more = final(this.owner, this.last)
    this.last = more.at(-1)?.place ?? this.last
    for (const posted of more) (posted.code === 'accepted' ? this.taken : this.refused).push(posted)
  }
  /** The state as the owner's device has it, for what a test expects. */
  readonly state = new HeState(async (name, ask) => {
    const answer = await this.owner.queryFinal('he', { name, ask })
    if (answer.kind === 'pending') throw new Error(answer.reason)
    return answer.value as Uint8Array
  })
  situation(state = this.state, coming: Situation['coming'] = [], { number }: HeEpoch = this.epoch): Situation {
    return {
      nowMs: this.now, coming, he: state, content: async name => this.contents.get(name) ?? null, asks: this.asks, rows: async () => this.rows, proved: async proof => proof.length === 128 ? proof : null,
      closedThrough: domain => hex(domain) === hex(this.team) ? this.closed : null, row: async () => null, windows: [{ domain: this.team, windowMs: this.windowMs }], sealed: this.sealed,
      previous: this.epochs[Number(number) - 2] ?? null, next: this.epochs[Number(number)] ?? null,
    }
  }
  private async write(session: LogSession, entry: Entry, content?: Uint8Array): Promise<void> {
    const declared = content === undefined ? [] : [nameOf(content).slice('cas:sha256-'.length)]
    if (content !== undefined) {
      await putBlobDag(this.cas, content, 'public')
      this.contents.set(nameOf(content), content)
    }
    this.now += 1
    await session.authorCommand({ topic: 'he', command: 'entry', input: writeEntry(entry), content: declared })
  }
  /** What came of it, posted by the owner. */
  async post(entry: Entry): Promise<string> {
    const before = this.refused.length
    await this.write(this.owner, entry)
    await this.close()
    return this.refused[before]?.code ?? 'accepted'
  }
  /** What came of it, posted by a specific seat. */
  async postAs(seat: number, entry: Entry): Promise<string> {
    const before = this.refused.length
    await this.write(this.devices[seat]!, entry)
    await this.close()
    return this.refused[before]?.code ?? 'accepted'
  }
  /** What a seat says now, having seen all that is final on its device. */
  async ask(member: Member, coming: Situation['coming'] = []): Promise<readonly Due[]> {
    const state = await finalState(member.session, 'he')
    if (state === null) throw new Error('nothing is final')
    for (const posted of final(member.session, member.told)) {
      member.told = posted.place
      if (posted.code === 'accepted') member.duties.take(posted)
    }
    return member.duties.due(this.situation(state.he, coming, member.epoch))
  }
  /** Every seat posts once, and then all of it is final. Gives how many entries that made. */
  async round(): Promise<number> {
    const posts: (Due & { readonly session: LogSession })[] = []
    for (const member of this.members) if (member.here) for (const due of await this.ask(member)) {
      const posted = this.tamper(due, member.seat)
      if (posted !== null) posts.push({ ...posted, session: member.session })
    }
    for (const { session, entry, content } of posts) await this.write(session, entry, content)
    if (posts.length > 0) await this.close()
    return posts.length
  }
  /** Rounds until nobody has anything to say. */
  async settle(most = 20): Promise<void> {
    for (let i = 0; await this.round() > 0; i++) if (i >= most) throw new Error(`still talking: ${[...this.taken.slice(-8), ...this.refused.slice(-8)].map(({ entry, code }) => `${entry.name} ${code}`).join()}`)
  }
  async phase(): Promise<string> { return (await this.state.ceremony(1n))?.phase ?? 'none' }
  async convicted(): Promise<readonly number[]> { return (await this.state.ceremony(1n))!.convicted }
  /** Whether every subset's members that are here and not convicted hold one and the same seed for it. */
  async agrees(): Promise<boolean> {
    const { slots, convicted } = (await this.state.ceremony(1n))!
    return slots.every((slot, rank) => this.members.every(({ epoch, seat, holder, here }) =>
      epoch !== this.epoch || !here || convicted.includes(seat) || !holder.committee.has(rank, seat) || (slot !== null && 'commit' in slot && holder.holds(rank, slot.commit))))
  }
}
const key = (log: Log, more: Partial<KeyRequest> = {}): KeyRequest => ({
  eid: log.epoch.eid, set: 'B12', scope: { domain: log.team, topic: 'team/votes', program }, nonce: new Uint8Array(32).fill(3), dmax: 8, jobs: 1, life: BigInt(DAY_MS), minContributions: 1, ...more,
})
const asked = (log: Log, kind: Ask['kind'], path: string, row: Uint8Array): Ask => ({ kind, domain: 'team', domainId: log.team, topic: 'team/votes', path: pathBytes([path]), row, program })
async function ready(change: (log: Log) => void = () => undefined): Promise<Log> {
  const log = await Log.make()
  change(log)
  await log.settle()
  log.tamper = due => due
  expect([await log.phase(), await log.agrees()]).toEqual(['ready', true])
  log.now = NOON
  return log
}

describe('the ceremony', () => {
  it('gets ready in two rounds with everybody there, and keeps no coins', async () => {
    const log = await ready()
    expect(log.taken.slice(0, 8).map(({ entry }) => entry.name)).toEqual([...Array<string>(4).fill('HeDeal'), ...Array<string>(4).fill('HeCheck')])
    expect(log.refused).toEqual([])
    expect(log.members.flatMap(({ store }) => [...store.names()]).filter(name => name.includes('deal/'))).toEqual([])
  })
  it('posts nothing before it begins, and nothing twice while it waits', async () => {
    const log = await Log.make(), one = log.members[0]!
    log.now -= 1
    expect(await log.ask(one)).toEqual([])
    log.now += 1
    const [due] = await log.ask(one)
    expect(due?.entry.name).toBe('HeDeal')
    expect(await log.ask(one, [{ entry: due!.entry, author: one.epoch.seats[one.seat]!.id }])).toEqual([])
    // The same again, if it was lost
    expect(await log.ask(one)).toEqual([due])
  })
  it('passes over a dealer that is away, by its own clock and not before, and convicts nobody', async () => {
    const log = await Log.make()
    log.members[3]!.here = false
    await log.settle()
    expect(await log.phase()).toBe('dealing')
    log.now = Number(log.epoch.beginsMs) + log.epoch.turnMs - 1
    expect(await log.round()).toBe(0)
    log.now = Number(log.epoch.beginsMs) + log.epoch.turnMs
    await log.settle()
    expect([await log.phase(), await log.agrees(), await log.convicted()]).toEqual(['ready', true, []])
    // Two are enough, and the third came too late for it
    expect([log.taken, log.refused].map(of => of.filter(({ entry }) => entry.name === 'HePass').length)).toEqual([2, 1])
    // Whoever was away finds its boxes in the log
    log.members[3]!.here = true
    await log.settle()
    expect(await log.agrees()).toBe(true)
  })
  it('asks at one final cut: if more gets final meanwhile, it begins again', async () => {
    const log = await Log.make(), [one] = log.members, before = (await finalState(one!.session, 'he'))!
    await log.round()
    await expect(one!.duties.due(log.situation(before.he))).rejects.toThrow(StateMovedError)
    expect(before.throughMs).toBeLessThan((await finalState(one!.session, 'he'))!.throughMs)
    await log.settle()
    expect([await log.phase(), await log.agrees()]).toEqual(['ready', true])
  })
  it('does not pass over a dealer whose deal is on its way', async () => {
    const log = await Log.make(), [zero, one] = log.members, deal = await log.ask(one!)
    await log.ask(zero!)
    log.now += log.epoch.turnMs
    const passes = async (coming: Situation['coming']): Promise<readonly number[]> => (await log.ask(zero!, coming)).flatMap(({ entry: e }) => e.name === 'HePass' ? [e.record.dealer] : [])
    expect(await passes([])).toEqual([1, 2, 3])
    expect(await passes([{ entry: deal[0]!.entry, author: one!.epoch.seats[1]!.id }])).toEqual([2, 3])
    // Signed by somebody else it is no deal
    expect(await passes([{ entry: deal[0]!.entry, author: zero!.epoch.seats[0]!.id }])).toEqual([1, 2, 3])
  })
  it('convicts a dealer of a seed that is not the committed one, and another deals', async () => {
    const log = await ready(log => {
      log.tamper = (due, seat) => {
        const { entry } = due
        if (entry.name !== 'HeDeal' || seat !== 1) return due
        const { commits } = entry.record
        return { entry: { name: 'HeDeal', record: { ...entry.record, commits: commits.map(([rank, commit]) => [rank, commit.map(b => b ^ 1)]) } } }
      }
    })
    expect(await log.convicted()).toEqual([1])
    expect(log.taken.filter(({ entry }) => entry.name === 'HeComplain').length).toBeGreaterThan(0)
    expect(await log.ask(log.members[1]!)).toEqual([])
  })
  it('convicts who complains of a good box', async () => {
    const log = await ready(log => { log.tamper = (due, seat) => due.entry.name === 'HeCheck' && seat === 2 ? { entry: { name: 'HeComplain', record: { epoch: 1n, seat: 2, dealer: 0, deal: 0 } } } : due })
    expect(await log.convicted()).toEqual([2])
  })
  it('hands a seed to a seat whose box was wrong and that found out after ready', async () => {
    const log = await Log.make(), late = log.members[3]!
    late.here = false
    log.tamper = (due, seat) => {
      const { entry } = due
      if (entry.name !== 'HeDeal' || seat !== 0) return due
      return { entry: { name: 'HeDeal', record: { ...entry.record, boxes: entry.record.boxes.map(([to, box]) => [to, to === 3 ? box.map(b => b ^ 1) : box]) } } }
    }
    await log.settle()
    log.now += log.epoch.turnMs
    await log.settle()
    expect(await log.phase()).toBe('ready')
    late.here = true
    // The first that answers gives a wrong box too
    log.tamper = (due, seat) => due.entry.name === 'HeHand' && seat === 0 ? { entry: { name: 'HeHand', record: { ...due.entry.record, box: due.entry.record.box.map(b => b ^ 1) } } } : due
    for (let i = 0; i < 6; i++) { await log.settle(); log.now += 60_000 }
    expect([await log.agrees(), (await log.state.ceremony(1n))!.lacks]).toEqual([true, []])
  })
})

describe('keys, labels and jobs', () => {
  it('opens a window once its domain is closed through its end, and not before', async () => {
    const log = await ready()
    await log.settle()
    const at = he.windowOf(log.epoch, log.team, WINDOW, BigInt(NOON)), label = windowKey(log, at), aad = Uint8Array.of(1, 2)
    const payload = Uint8Array.of(5, 6, 7), sealed = await he.sealEntry(label, at, payload, aad)
    log.sealed = [at, { ...at, window: 4 }, { ...at, windowMs: WINDOW / 2 }]
    log.closed = at.day * BigInt(DAY_MS) + BigInt((at.window + 1) * WINDOW) - 1n
    await log.settle()
    expect(await log.state.row('label', at.lid)).toMatchObject({ kind: 'window', window: 2 })
    expect(log.taken.some(({ entry }) => entry.name === 'HeReveal')).toBe(false)
    log.closed += 1n
    log.members[1]!.here = false
    await log.settle()
    const seeds = revealed(log, at.lid)
    expect((await log.state.row('label', at.lid))?.open).toBeDefined()
    // Anybody may have the program open it, for programs that read its state
    const { kem } = decode(SealedPayload, sealed), lkem = encode(LkemCt, kem)
    expect(await log.post({ name: 'HeUnseal', record: { kems: [kem] } })).toBe('accepted')
    expect(await log.state.row('open', boxId(lkem))).toEqual({ lid: at.lid, key: he.openKems(at.lid, seeds, [lkem])[0] })
    // Nobody wanted a window that the day does not have, or one of a length that nobody has roots for
    expect(log.taken.filter(({ entry }) => entry.name === 'HeWant')).toHaveLength(1)
    const other = { ...at, window: 1 }, wrong = sealed.slice()
    wrong[wrong.length - 1]! ^= 1
    expect(await he.openWindow(at, seeds, [{ payload: sealed, aad }, { payload: sealed, aad: payload }, { payload: wrong, aad }, { payload, aad }])).toEqual([payload, null, null, null])
    expect(await he.openWindow(other, seeds, [{ payload: sealed, aad }])).toEqual([null])
  })
  it('opens what was sealed before its domain got windows of another length', async () => {
    const log = await ready()
    await log.settle()
    const at = he.windowOf(log.epoch, log.team, WINDOW, BigInt(NOON)), sealed = await he.sealEntry(windowKey(log, at), at, SOME, SOME)
    log.windowMs = WINDOW / 2
    await log.bind()
    await log.settle()
    // The same number of a window on the same day
    const now = he.windowOf(log.epoch, log.team, log.windowMs, BigInt(NOON - WINDOW)), fresh = await he.sealEntry(windowKey(log, now), now, program, SOME)
    expect(now.window).toBe(at.window)
    log.sealed = [at, now]
    log.closed = BigInt(NOON + WINDOW)
    await log.settle()
    expect(await he.openWindow(at, revealed(log, at.lid), [{ payload: sealed, aad: SOME }])).toEqual([SOME])
    expect(await he.openWindow(now, revealed(log, now.lid), [{ payload: fresh, aad: SOME }])).toEqual([program])
  })
  it('makes a key, decrypts a tally, and no more than its budget', async () => {
    const log = await ready(), request = key(log), kid = keyId(request)
    log.asks = [asked(log, 'key', 'key', encode(KeyRequest, request))]
    await log.settle()
    const publicKey = log.contents.get((await log.state.row('key', kid))!.cas)!
    for (const [voter, choice] of [0, 1, 1].entries()) vote(log, publicKey, voter, choice)
    // One whose proof says nothing is left out
    vote(log, publicKey, 3, 2, () => new Uint8Array(5))
    const tally = (nonce: string): Ask => asked(log, 'job', nonce, encode(Job, { kid, inputs: { prefix: pathBytes(['vote']) }, circuit: [['sum', 0], ...Array.from({ length: nonce.length }, () => ['scale', 0, 0, 1] as const)], outputs: [[0, [0, 1, 2]]] }))
    const first = tally('a'), ref = jobRef(first.topic, first.path, first.row)
    log.asks.push(first)
    await log.settle()
    expect(await log.state.row('result', ref)).toMatchObject({ inputs: 4, included: 3, bits: Uint8Array.of(7), count: 3 })
    expect(await log.state.row('values', Uint8Array.of(...ref, 0, 0))).toEqual([1, 2, 0])
    // The key was for one job
    const second = tally('bb'), before = log.taken.length
    log.asks.push(second)
    await log.settle()
    expect(await log.state.row('refused', jobRef(second.topic, second.path, second.row))).toEqual({ why: 'budget' })
    expect(log.taken.slice(before).some(({ entry }) => entry.name === 'HeShare')).toBe(false)
  })
  it('makes a relinearisation key for B13', async () => {
    const log = await ready(), request = key(log, { set: 'B13' })
    log.asks = [asked(log, 'key', 'key', encode(KeyRequest, request))]
    await log.settle()
    expect((await log.state.row('key', keyId(request)))?.rlk).toBeDefined()
  }, 60_000)
  it('sees no request of another program or domain, and no job before its key', async () => {
    const log = await ready(), good = asked(log, 'key', 'key', encode(KeyRequest, key(log)))
    log.asks = [{ ...good, program: SOME }, { ...good, topic: 'team/other' }, { ...good, domainId: SOME }, asked(log, 'job', 'a', encode(Job, { kid: SOME, inputs: { list: [] }, circuit: [], outputs: [[0, [0]]] }))]
    await log.settle()
    expect(log.taken.some(({ entry }) => entry.name === 'HeSeen')).toBe(false)
  })
  it('settles nothing on what one corrupt seat posts, and waits for content that is not here', async () => {
    const log = await ready(), request = key(log), kid = keyId(request)
    log.tamper = (due, seat) => seat === 0 && due.entry.name === 'HeSubsetMsg' ? { entry: { name: 'HeSubsetMsg', record: { ...due.entry.record, items: due.entry.record.items.map(([rank, digest]) => [rank, digest.map(b => b ^ 1)]) } } } : due
    log.asks = [asked(log, 'key', 'key', encode(KeyRequest, request))]
    const kept = log.contents
    await log.settle()
    const pkid = (await log.state.row('key', kid))?.pkid
    expect(pkid).toBeDefined()
    expect((await log.state.settled(kid, 'part'))?.includes(null)).toBe(false)
    const publicKey = kept.get((await log.state.row('key', kid))!.cas)!
    vote(log, publicKey, 0, 1)
    const [name, proof] = [...kept].find(([, content]) => content.length === 128)!
    kept.delete(name)
    const job = asked(log, 'job', 'a', encode(Job, { kid, inputs: { prefix: pathBytes(['vote']) }, circuit: [['sum', 0]], outputs: [[0, [1]]] })), ref = jobRef(job.topic, job.path, job.row)
    log.asks.push(job)
    await log.settle()
    expect(log.taken.some(({ entry: { name } }) => name === 'HeHeader' || name === 'HeRefuse')).toBe(false)
    kept.set(name, proof)
    await log.settle()
    expect(await log.state.row('values', Uint8Array.of(...ref, 0, 0))).toEqual([1])
  })
  it('gives no shares for a header that is not its own, and sees no job outside its key\'s scope', async () => {
    const log = await ready(), request = key(log), kid = keyId(request)
    log.asks = [asked(log, 'key', 'key', encode(KeyRequest, request))]
    await log.settle()
    vote(log, log.contents.get((await log.state.row('key', kid))!.cas)!, 0, 1)
    const job = asked(log, 'job', 'a', encode(Job, { kid, inputs: { prefix: pathBytes(['vote']) }, circuit: [['sum', 0]], outputs: [[0, [1]]] }))
    log.asks.push({ ...job, topic: 'team/other' })
    await log.settle()
    expect(await log.state.settled(jobRef('team/other', job.path, job.row), 'header')).toBeNull()
    // Beyond what the design bears: two of four are corrupt, and settle a header
    log.asks.push(job)
    log.tamper = (due, seat) => due.entry.name === 'HeHeader' ? seat < 2 ? { ...due, entry: { name: 'HeHeader', record: { ...due.entry.record, header: SOME } } } : null : due
    await log.settle()
    expect(await log.state.settled(jobRef(job.topic, job.path, job.row), 'header')).not.toEqual([null])
    expect(log.taken.some(({ entry }) => entry.name === 'HeShare')).toBe(false)
  })
  it('opens a label when its condition has come about', async () => {
    const log = await ready(), request: LabelRequest = { eid: log.epoch.eid, scope: key(log).scope, label: Uint8Array.of(1), cond: { kind: 'final', domain: log.team, at: 1000n } }
    const lid = labelId(request)
    log.asks = [asked(log, 'label', 'label', encode(LabelRequest, request))]
    await log.settle()
    const row = await log.state.row('label', lid)
    if (row?.kind !== 'named') throw new Error('no label')
    const content = Uint8Array.of(1, 2, 3), sealed = await he.sealToLabel({ lid, b: log.contents.get(row.cas)!, pkid: row.pkid }, content, lid)
    expect(row.open).toBeUndefined()
    log.closed = 1000n
    await log.settle()
    expect(await he.openLabel(lid, revealed(log, lid), [{ payload: sealed, aad: lid }])).toEqual([content])
  })
  it('seals a label that still waits to the next epoch, and that to the one after it', async () => {
    const log = await Log.make(3), days = (n: number): number => (Number(START) + n) * DAY_MS + DAY_MS / 2, of = (number: bigint): readonly Member[] => log.members.filter(({ epoch }) => epoch.number === number)
    await log.settle()
    log.now = NOON
    const request: LabelRequest = { eid: log.epoch.eid, scope: key(log).scope, label: Uint8Array.of(1), cond: { kind: 'final', domain: log.team, at: BigInt(days(70)) } }
    const lids = log.epochs.map(({ eid }) => labelId({ ...request, eid })), resealed = async (lid: Uint8Array): Promise<number> => (await log.state.settled(lid, 'reseal'))!.filter(digest => digest !== null).length
    log.asks = [asked(log, 'label', 'label', encode(LabelRequest, request))]
    await log.settle()
    const row = await log.state.row('label', lids[0]!)
    if (row?.kind !== 'named') throw new Error('no label')
    const content = Uint8Array.of(1, 2, 3), sealed = await he.sealToLabel({ lid: lids[0]!, b: log.contents.get(row.cas)!, pkid: row.pkid }, content, SOME)
    for (const i of [0, 1]) {
      // The next epoch is ready, and its days have not begun
      log.now = days(30 * i + 29)
      await log.settle()
      expect([(await log.state.ceremony(BigInt(i + 2)))?.phase, await log.state.row('label', lids[i + 1]!), await resealed(lids[i]!)]).toEqual(['ready', null, 0])
      log.now = days(30 * i + 30)
      // One of four is not needed
      of(BigInt(i + 1))[i]!.here = false
      await log.settle()
      expect([(await log.state.row('label', lids[i + 1]!))?.kind, await resealed(lids[i]!)]).toEqual(['named', 4])
    }
    // The first two epochs are over, and their seeds erased
    log.now = days(70)
    for (const { duties, holder, store, epoch } of [...of(1n), ...of(2n)]) {
      expect(await duties.erasable(log.situation(log.state, [], epoch))).toBe(true)
      holder.erase()
      expect([...store.names()]).toEqual([])
    }
    expect(log.taken.some(({ entry }) => entry.name === 'HeReveal')).toBe(false)
    log.closed = BigInt(days(70))
    await log.settle()
    const last = revealed(log, lids[2]!), middle = he.openResealed(lids[2]!, last, resealedTo(log, lids[1]!)), first = he.openResealed(lids[1]!, middle as Uint8Array[], resealedTo(log, lids[0]!))
    expect(await he.openLabel(lids[0]!, first as Uint8Array[], [{ payload: sealed, aad: SOME }])).toEqual([content])
    expect((await log.state.row('label', lids[0]!))?.open).toBeUndefined()
  }, 60_000)
  it('ends a day after the tail, and then may be erased', async () => {
    const log = await ready(), [one] = log.members
    log.now = (Number(START) + 30 + 7 + 1) * DAY_MS - 1
    expect(await one!.duties.erasable(log.situation())).toBe(false)
    log.now += 1
    expect([await one!.duties.erasable(log.situation()), await log.ask(one!)]).toEqual([true, []])
  })
})

describe('epoch beacons on a real log', () => {
  it('refuses early or f-corrupt reveals on a Roll-bound named beacon, then settles uniquely after close', async () => {
    const log = await ready()
    const rollRoot = new Uint8Array(32).fill(0xaa), alteredRollRoot = new Uint8Array(32).fill(0xbb)
    const closesAt = BigInt(NOON + WINDOW)
    const request = beaconRequest({
      epoch: log.epoch,
      scope: { domain: log.team, topic: 'team/votes', program },
      context: rollRoot,
      cond: { kind: 'final', domain: log.team, at: closesAt },
    })
    const lid = labelId(request)
    log.asks = [asked(log, 'label', 'beacon-1', encode(LabelRequest, request))]
    log.closed = closesAt - 1n
    await log.settle()

    // Before close, honest seats post zero reveals
    expect(log.taken.some(({ entry }) => entry.name === 'HeReveal')).toBe(false)
    await expect(beacon(log.team, log.epoch, { state: log.state, target: { kind: 'named', request }, expectedContext: rollRoot, closedThroughMs: log.closed }))
      .rejects.toThrow(HeBeaconError)
    await expect(beacon(log.team, log.epoch, { state: log.state, target: { kind: 'named', request }, expectedContext: rollRoot, closedThroughMs: log.closed }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'early' })
    await expect(beacon(log.team, log.epoch, { state: log.state, target: { kind: 'named', request }, expectedContext: rollRoot }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'not-open' })

    // Even if f = 1 corrupt seat posts an early forged HeReveal, the beacon stays shut
    const forged = { seat: 0, labels: [[lid, log.members[0]!.holder.ranks.map(rank => [rank, new Uint8Array(32).fill(0xee ^ rank)] as const)]] as const }
    expect(await log.postAs(0, { name: 'HeReveal', record: forged })).toBe('accepted')
    await expect(beacon(log.team, log.epoch, { state: log.state, target: { kind: 'named', request }, expectedContext: rollRoot }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'not-open' })

    // Once closed through closesAt, the 3 honest seats (2f + 1) settle the unique beacon and corrupt seat 0 is recorded in dissent
    log.closed = closesAt
    await log.settle()
    const cut = (await finalState(log.members[1]!.session, 'he'))!
    const got = await cut.he.beacon(log.team, log.epoch, { target: { kind: 'named', request }, expectedContext: rollRoot, closedThroughMs: log.closed })
    const viaHe = await he.beacon(log.team, log.epoch, { state: cut.he, target: { kind: 'named', request }, expectedContext: rollRoot, closedThroughMs: log.closed })
    const labelRow = (await cut.he.row('label', lid))!
    const viaRow = beaconFromLabelRow(log.team, log.epoch, lid, labelRow, { closesAtMs: closesAt, closedThroughMs: log.closed, expectedKind: 'named' })
    const reveals = log.taken.flatMap(({ entry }) => entry.name === 'HeReveal' ? [entry.record] : [])
    const viaReveals = settleBeaconReveals({ domain: log.team, epoch: log.epoch, lid, reveals, expectedOpened: got.opened, closesAtMs: closesAt, closedThroughMs: log.closed })

    expect(got.value).toHaveLength(32)
    expect(hex(viaHe.value)).toBe(hex(got.value))
    expect(hex(viaRow.value)).toBe(hex(got.value))
    expect(hex(viaReveals.value)).toBe(hex(got.value))
    expect(await cut.he.row('dissent', Uint8Array.of(...lid, 0))).not.toBeNull()

    // Changing the prior Roll root after reveal fails verification
    await expect(cut.he.beacon(log.team, log.epoch, { target: { kind: 'named', request }, expectedContext: alteredRollRoot, closedThroughMs: log.closed }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'scope-mismatch' })
  })

  it('refuses early window beacons, propagates StateMovedError on cut advance, and waits when > f seats are offline', async () => {
    const log = await ready()
    await log.settle()
    const at = beaconWindow(log.epoch, log.team, WINDOW, BigInt(NOON))
    const closesAt = windowEndMs(at)
    expect(await log.post({ name: 'HeWant', record: { domain: at.domain, windowMs: at.windowMs, day: at.day, window: at.window } })).toBe('accepted')

    // Before window close: honest seats do not reveal
    log.closed = closesAt - 1n
    await log.settle()
    const stale = (await finalState(log.members[0]!.session, 'he'))!
    await expect(stale.he.beacon(log.team, log.epoch, { target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window }, closedThroughMs: log.closed }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'early' })
    await expect(stale.he.beacon(log.team, log.epoch, { target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window } }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'not-open' })

    // With > f (2 of 4) seats offline after close, the beacon waits (refuses) rather than falling back
    log.closed = closesAt
    log.members[1]!.here = false
    log.members[2]!.here = false
    await log.settle()
    const whileDown = (await finalState(log.members[0]!.session, 'he'))!
    await expect(whileDown.he.beacon(log.team, log.epoch, { target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window }, closedThroughMs: log.closed }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'not-open' })

    // Stale finalState cut from before the reveals moved: must throw StateMovedError
    await expect(stale.he.beacon(log.team, log.epoch, { target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window } }))
      .rejects.toThrow(StateMovedError)

    // Bringing one seat back (n - f = 3 online) settles the window beacon cleanly
    log.members[1]!.here = true
    await log.settle()
    const fresh = (await finalState(log.members[0]!.session, 'he'))!
    const got = await fresh.he.beacon(log.team, log.epoch, { target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window }, closedThroughMs: log.closed })
    const row = (await fresh.he.row('label', at.lid))!
    expect(got.value).toHaveLength(32)
    expect(got.closesAtMs).toBe(closesAt)
    expect(hex(beaconFromLabelRow(log.team, log.epoch, at.lid, row, { closedThroughMs: log.closed }).value)).toBe(hex(got.value))
  })
})

function vote(log: Log, publicKey: Uint8Array, voter: number, choice: number, prove = (stdout: Uint8Array): Uint8Array => stdout): void {
  const coefficients = new Int32Array(3), predicate = { kind: 'choose', k: 3, w: 1, least: 1, most: 1 } as const, ctx = contributionContext(SOME, SOME, new Uint8Array(32).fill(voter))
  coefficients[choice] = 1
  const { ciphertext, ctid, run } = he.contribution({ publicKey, coefficients, predicate, ctx }), proof = prove(run.stdout)
  for (const content of [ciphertext, proof]) log.contents.set(nameOf(content), content)
  log.rows.push([pathBytes(['vote', voter]), encode(Contribution, { ctx, ctid, pred: predicate, cas: nameOf(ciphertext), proof: nameOf(proof) })])
}
/** As an author makes it: each part from one seat, and the roots from the rows. */
function windowKey(log: Log, at: WindowAt): ReturnType<He['windowKey']> {
  const days = log.members.map(({ holder }) => holder.dayRoot(at.domain, at.windowMs, at.day))
  const roots = log.taken.flatMap(({ entry: { name, record } }) => name === 'HeDayRoot' && record.day === at.day && record.windowMs === at.windowMs ? [[record.seat, record.root] as const] : [])
  expect(roots).toHaveLength(4)
  const parts = log.members[0]!.holder.committee.subsets.map((members, rank): PartWithProofs => ({
    part: days[members[0]!]!.part(rank, at.window),
    proofs: members.slice(0, 2).map(seat => ({ seat, root: roots.find(([of]) => of === seat)![1], path: days[seat]!.proof(rank, at.window) })),
  }))
  return he.windowKey(log.epoch, at, parts)
}
function revealed(log: Log, lid: Uint8Array): readonly Uint8Array[] {
  const seeds: Uint8Array[] = []
  for (const { entry: { name, record } } of log.taken) if (name === 'HeReveal') for (const [of, shown] of record.labels) if (hex(of) === hex(lid)) for (const [rank, seed] of shown) seeds[rank] = seed
  return seeds
}
/** By rank, what the members of each subset sealed of a label's seeds to the next one's. */
function resealedTo(log: Log, lid: Uint8Array): readonly Uint8Array[] {
  const out: Uint8Array[] = []
  for (const { entry: { name, record } } of log.taken) {
    if (name !== 'HeSubsetMsg' || record.kind !== 'reseal' || hex(record.ref) !== hex(lid)) continue
    const content = log.contents.get(record.content)!, size = content.length / record.items.length
    record.items.forEach(([rank], i) => { out[rank] = content.subarray(i * size, (i + 1) * size) })
  }
  return out
}
