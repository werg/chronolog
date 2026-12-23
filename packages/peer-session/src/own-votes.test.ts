import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes, NO_STEP, type StepName } from '@chronolog/canonical'
import { decodeEntry, decodeSentEntry, entryCopy, entryId, entryRoot, HISTORY_START, readContents, readVote, sealHolds, type EntryPart, type Vote } from '@chronolog/kernel'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { MemoryBytesStore, type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions } from '@chronolog/records'
import { createLogIdentity } from './log-session-identity.js'
import { votesDomain } from './entry-log.js'
import { OwnVotes, type OwnVote, type OwnVotesHost } from './own-votes.js'

/** One key's chain of votes (docs/ENTRY_FORMAT.md §6, §11): whatever happens to the device, never two after the same one. */

const LOG = 'ab'.repeat(32), key = createLogIdentity()
const id = (n: number) => new Uint8Array(32).fill(n)
const lists = (...copies: number[]): Partial<Vote> => ({ list: copies.map(n => ({ copy: id(n), at: n })) })
const place = (topic: string, entry = 1, under = NO_STEP): Partial<Vote> => ({ places: [{ under, topic, after: HISTORY_START, from: 1, entry: id(entry) }] })

/** What the members hold together: every vote given, checked like anybody else's. */
class Log {
  readonly votes = new Map<string, { atMs: number; after: string | null; parts: readonly EntryPart[] }>()
  readonly given: Uint8Array[] = []
  take(entry: Uint8Array): void {
    this.given.push(entry)
    const { head, seed, parts, seal } = decodeEntry(entry), own = entryId(head, entryRoot(seed, parts))
    expect([head.domain, bytesToHex(head.log), sealHolds(seal, { id: own, copy: entryCopy(own, null) }, key.publicKey)]).toEqual([votesDomain('notes'), LOG, true])
    const after = parts.find(([name]) => name === 'after')![1] as Uint8Array | null
    this.votes.set(bytesToHex(own), { atMs: head.at!, after: after === null ? null : bytesToHex(after), parts })
  }
  heldFrom(atMs: number): OwnVote[] { return [...this.votes].map(([id, v]) => ({ id, atMs: v.atMs })).filter(v => v.atMs >= atMs) }
  tip(): OwnVote | null {
    for (let at: string | null = null, last: OwnVote | null = null; ;) {
      const next = [...this.votes].find(([, v]) => v.after === at)
      if (next === undefined) return last
      last = { id: at = next[0], atMs: next[1].atMs }
    }
  }
  forked(): boolean { return new Set([...this.votes.values()].map(v => v.after)).size < this.votes.size }
  /** The chain from its start, each vote dated later than the one before. */
  chain(): Vote[] {
    const out: Vote[] = []
    for (let at: string | null = null, date = -1; ;) {
      const next = [...this.votes].filter(([, v]) => v.after === at)
      expect(next.length).toBeLessThan(2)
      if (next.length === 0) { expect(out).toHaveLength(this.votes.size); return out }
      expect(next[0]![1].atMs).toBeGreaterThan(date)
      ;[at, date] = [next[0]![0], next[0]![1].atMs]
      out.push(readVote({ domain: votesDomain('notes'), at: date }, next[0]![1].parts)!)
    }
  }
}

async function journal(store: MemoryBytesStore, start: { create?: true; fromLog?: true } = {}): Promise<ProtocolStepJournal> {
  const who = { store, logId: LOG, signer: key.publicKeyHex }
  return ProtocolStepJournal.open({ ...who, owner: 'test', expectedFence: await ProtocolStepJournal.fenceOf(who) ?? 0, ...start })
}
async function copied(from: MemoryBytesStore): Promise<MemoryBytesStore> {
  const to = new MemoryBytesStore()
  for (const k of await from.keys('')) await to.put(k, (await from.get(k))!)
  return to
}
const hostOf = (log: Log, more: Partial<OwnVotesHost> = {}): OwnVotesHost =>
  ({ heldFrom: at => log.heldFrom(at), tip: () => log.tip(), forked: () => log.forked(), under: () => NO_STEP, give: ({ entry }) => { log.take(entry); return Promise.resolve() }, ...more })
async function start(log: Log, store: MemoryBytesStore, { host = {}, ...more }: { create?: true; fromLog?: true; host?: Partial<OwnVotesHost>; clock?: Parameters<typeof OwnVotes.open>[0]['clock'] } = {}): Promise<OwnVotes> {
  const { clock, ...first } = more
  return OwnVotes.open({ logId: LOG, domain: 'notes', key, journal: await journal(store, first), host: hostOf(log, host), clock: clock ?? { now: Date.now, after: (ms, run) => { const timer = setTimeout(run, ms); return () => clearTimeout(timer) } } })
}

describe('the votes of one key', () => {
  it('makes one vote of what is said at the same moment, and a chain of those that follow', async () => {
    const log = new Log(), votes = await start(log, new MemoryBytesStore(), { create: true })
    const same = await Promise.all([votes.vote(() => lists(1, 2)), votes.vote(() => null), votes.vote(() => ({ ...lists(2, 3), closed: 5 })), votes.vote(() => place('b')), votes.vote(() => place('a'))])
    expect(new Set(same.map(v => v!.id)).size).toBe(1)
    expect(log.chain()).toMatchObject([{ list: [{ at: 1 }, { at: 2 }, { at: 3 }], closed: 5, places: [{ topic: 'a' }, { topic: 'b' }] }])
    // A value that stands in a vote once, and a question asked twice, go into the next
    const more = await Promise.all([votes.vote(() => ({ closed: 6 })), votes.vote(() => ({ closed: 7 })), votes.vote(() => place('c')), votes.vote(() => place('c'))])
    expect(new Set(more.map(v => v!.id)).size).toBe(3)
    expect(log.chain().map(v => [v.closed, v.places.length])).toEqual([[5, 2], [6, 0], [7, 1], [null, 1]])
    expect(votes.status()).toEqual({ last: log.heldFrom(0).at(-1), error: null, trouble: null })
  })

  it('gives what belongs to one step in one vote, under that step', async () => {
    const [third, fourth]: StepName[] = [{ number: 3, hash: '3a'.repeat(32) }, { number: 4, hash: '4a'.repeat(32) }] as const, log = new Log(), root = { through: 5, authority: 5, root: id(9) }
    const votes = await start(log, new MemoryBytesStore(), { create: true, host: { under: () => fourth } })
    await Promise.all([votes.vote(() => place('a', 1, third)), votes.vote(() => lists(1)), votes.vote(() => ({ root })), votes.vote(() => place('b', 1, fourth)), votes.vote(() => ({ closed: 5 }))])
    // A question under the step before takes what goes under any along, but not a root
    expect(log.chain().map(v => [v.under, v.list.length, v.places.map(p => p.topic), v.root?.through, v.closed])).toEqual([[third, 1, ['a'], undefined, null], [fourth, 0, ['b'], 5, 5]])
    await votes.vote(() => ({ closed: 6 }))
    expect(log.chain().at(-1)!.under).toEqual(fourth)
  })

  it('leaves no trace when there is nothing to say, and lets nobody spoil the vote of others', async () => {
    const log = new Log(), store = new MemoryBytesStore(), votes = await start(log, store, { create: true })
    expect(await Promise.all([votes.vote(() => null), votes.vote(() => ({}))])).toEqual([null, null])
    expect(log.given).toEqual([])
    const [good, thrown, late] = await Promise.allSettled([
      votes.vote(() => lists(1)), votes.vote(() => { throw new Error('mine') }), votes.vote(at => ({ closed: at + 1 })),
    ])
    expect(good.status).toBe('fulfilled')
    expect([thrown, late].map(r => String((r as PromiseRejectedResult).reason))).toEqual(['Error: mine', expect.stringContaining('OWN_VOTE_INVALID')])
    expect(log.chain()).toMatchObject([{ list: [{ at: 1 }] }])
  })

  it('never signs two votes after the same one, wherever it is killed', async () => {
    class Dying extends MemoryBytesStore {
      constructor(private left: { ops: number; before: boolean }) { super() }
      override async conditionalBatch(c: BytesStoreCondition, m: readonly BytesStoreMutation[], o?: BytesStoreWriteOptions): Promise<boolean> {
        const dies = --this.left.ops < 0
        if (dies && this.left.before) throw new Error('killed')
        const done = await super.conditionalBatch(c, m, o)
        if (dies) throw new Error('killed')
        return done
      }
    }
    let kills = 0
    for (const before of [true, false]) for (const giving of ['kept', 'lost']) for (let at = 0; ; at++) {
      const left = { ops: Number.POSITIVE_INFINITY, before }, store = new Dying(left), log = new Log()
      let votes = await start(log, store, { create: true })
      await votes.vote(() => lists(1))
      left.ops = at
      let killed = false
      // The third thing that can end it: between the journal and the others
      const host = { give: ({ entry }: { entry: Uint8Array }) => { if (--left.ops < 0) { if (giving === 'kept') log.take(entry); return Promise.reject(new Error('killed')) } log.take(entry); return Promise.resolve() } }
      try {
        votes = await start(log, store, { host })
        const running = votes
        const said = Promise.all([running.vote(() => lists(2)).then(() => running.vote(() => lists(3)))])
        // A give that fails is tried again in the same process: the kill ends that too
        await Promise.race([said, (async () => { while (left.ops >= 0) await new Promise(r => setTimeout(r, 1)); throw new Error('killed') })()])
      } catch (err) { expect(String(err)).toMatch(/killed|RECOVERY_REQUIRED/u); killed = true; void votes.close() }
      left.ops = Number.POSITIVE_INFINITY
      if (!killed) break
      kills++
      const again = await start(log, store)
      await again.vote(() => lists(4))
      const listed = log.chain().flatMap(v => v.list.map(l => l.at))
      expect(listed[0]).toBe(1)
      expect(listed.at(-1)).toBe(4)
    }
    expect(kills).toBeGreaterThan(12)
  }, 60_000)

  it('gives the same bytes until they are stored, and nothing else before', async () => {
    const log = new Log(), clock = { t: 1_000, waits: [] as number[] }, tried: Uint8Array[] = []
    const votes = await start(log, new MemoryBytesStore(), {
      create: true, clock: { now: () => clock.t, after: (ms, run) => { clock.t += ms; clock.waits.push(ms); queueMicrotask(run); return () => {} } },
      host: { give: ({ entry }) => { tried.push(entry); if (tried.length < 4) return Promise.reject(new Error('disk full')); log.take(entry); return Promise.resolve() } },
    })
    const [first, second] = await Promise.all([votes.vote(() => ({ closed: 1 })), votes.vote(() => ({ closed: 2 }))])
    expect(clock.waits).toEqual([1_000, 2_000, 4_000])
    expect(new Set(tried.slice(0, 4).map(bytesToHex)).size).toBe(1)
    expect([first!.atMs, second!.atMs]).toEqual([1_000, 8_000])
    expect(log.chain()).toHaveLength(2)
  })

  it('signs nothing any more as an old copy, with a lost journal, or beside a twin', async () => {
    const log = new Log(), store = new MemoryBytesStore(), votes = await start(log, store, { create: true })
    await votes.vote(() => lists(1))
    const old = await copied(store)
    await votes.vote(() => lists(2))
    await expect(start(log, await copied(old))).rejects.toThrow('CONSENSUS_JOURNAL_BEHIND')
    await expect(start(log, new MemoryBytesStore(), { create: true })).rejects.toThrow('CONSENSUS_JOURNAL_BEHIND')
    // A copy that hears of nobody can't know. It stops as soon as it hears
    const alone = new Log(), twin = await start(alone, old, {})
    await twin.vote(() => lists(3))
    for (const entry of log.given) alone.take(entry)
    await expect(twin.vote(() => lists(4))).rejects.toThrow('CONSENSUS_SIGNED_ELSEWHERE')
    await expect(twin.vote(() => null)).rejects.toThrow('CONSENSUS_SIGNED_ELSEWHERE')
    expect(twin.status().error).toContain('CONSENSUS_SIGNED_ELSEWHERE')
    // And so does the first, which learns that its chain has a second end
    log.take(alone.given.find(entry => !log.given.some(e => bytesToHex(e) === bytesToHex(entry)))!)
    await expect(votes.vote(() => lists(5))).rejects.toThrow('CONSENSUS_SIGNED_ELSEWHERE')
  })

  it('goes on from the log when it is told that nothing else was signed, and only until it has signed itself', async () => {
    const log = new Log(), votes = await start(log, new MemoryBytesStore(), { create: true })
    await votes.vote(() => lists(1))
    await votes.close()
    const taken = await start(log, new MemoryBytesStore(), { create: true, fromLog: true })
    await taken.vote(() => lists(2))
    expect(log.chain()).toHaveLength(2)
    // The first one runs after all, and hears nothing. Its next vote ends both
    const other = new Log()
    for (const entry of log.given.slice(0, 1)) other.take(entry)
    const beside = await start(other, new MemoryBytesStore(), { create: true, fromLog: true })
    await new Promise(r => setTimeout(r, 2))
    await beside.vote(() => lists(3))
    log.take(other.given.at(-1)!)
    await expect(taken.vote(() => lists(4))).rejects.toThrow(/SIGNED_ELSEWHERE|JOURNAL_BEHIND/u)
  })

  it('takes over only a chain that is whole', async () => {
    const log = new Log(), votes = await start(log, new MemoryBytesStore(), { create: true })
    for (const n of [1, 2, 3]) await votes.vote(() => lists(n))
    const gap = new Log(), store = new MemoryBytesStore()
    for (const n of [0, 2]) gap.take(log.given[n]!)
    await expect(start(gap, store, { create: true, fromLog: true })).rejects.toThrow('OWN_VOTES_INCOMPLETE')
    // The missing one arrives: nothing was signed in between, so it can go on
    gap.take(log.given[1]!)
    const taken = await start(gap, store, { fromLog: true })
    await taken.vote(() => lists(4))
    expect(gap.chain()).toHaveLength(4)
  })

  it('waits for the others after a sleep, and for a clock that was set back', async () => {
    const log = new Log(), clock = { t: 5_000 }, waiting: { ms: number; run: () => void }[] = []
    let heard: Promise<void> = Promise.resolve(), wake: () => void = () => {}
    const votes = await start(log, new MemoryBytesStore(), {
      create: true, clock: { now: () => clock.t, after: (ms, run) => { waiting.push({ ms, run }); return () => {} } }, host: { ready: () => heard },
    })
    await votes.vote(() => lists(1))
    heard = new Promise(done => { wake = done })
    clock.t = 4_000
    let said = 0
    const next = votes.vote(at => { said = at; return lists(2) })
    await new Promise(r => setTimeout(r, 20))
    expect([said, waiting.length]).toEqual([0, 0])
    wake()
    await new Promise(r => setTimeout(r, 20))
    expect([said, waiting.map(w => w.ms)]).toEqual([0, [1_001]])
    clock.t = 5_001
    waiting[0]!.run()
    expect((await next)!.atMs).toBe(5_001)
    expect(log.chain()).toHaveLength(2)
    // Closing ends a wait
    clock.t = 0
    const never = votes.vote(() => lists(3))
    await new Promise(r => setTimeout(r, 20))
    await Promise.all([expect(never).rejects.toThrow('OWN_VOTES_CLOSED'), votes.close()])
  })

  it('looks again after waiting for its clock: a copy may have signed meanwhile', async () => {
    const log = new Log(), store = new MemoryBytesStore(), clock = { t: 5_000 }, waiting: (() => void)[] = []
    const votes = await start(log, store, { create: true, clock: { now: () => clock.t, after: (_, run) => { waiting.push(run); return () => {} } } })
    await votes.vote(() => lists(1))
    const other = await start(log, await copied(store))
    clock.t = 4_000
    const next = votes.vote(() => lists(2)), refused = expect(next).rejects.toThrow('CONSENSUS_JOURNAL_BEHIND')
    await new Promise(r => setTimeout(r, 20))
    expect(waiting).toHaveLength(1)
    await other.vote(() => lists(3))
    clock.t = 5_001
    waiting[0]!()
    await refused
    expect(log.chain()).toHaveLength(2)
    expect(votes.status().error).toContain('CONSENSUS_JOURNAL_BEHIND')
  })

  it('seals a vote for the readers of a private domain before it signs', async () => {
    const given: Uint8Array[] = [], sealing = { group: id(7), epoch: 3, nonce: new Uint8Array(24) }
    const votes = await start(new Log(), new MemoryBytesStore(), { create: true, host: { heldFrom: () => [], give: ({ entry }) => { given.push(entry); return Promise.resolve() }, seal: contents => Promise.resolve({ ...sealing, ciphertext: contents.map(b => b ^ 1) }) } })
    const { id: vote } = (await votes.vote(() => place('secret topic')))!
    const sent = decodeSentEntry(given[0]!), own = entryId(sent.head, sent.root)
    expect(bytesToHex(own)).toBe(vote)
    expect(sealHolds(sent.seal, { id: own, copy: entryCopy(own, sent.sealing) }, key.publicKey)).toBe(true)
    expect(sent.content).toBeNull()
    expect(readVote(sent.head, readContents(sent, sent.sealing.ciphertext.map(b => b ^ 1))!.parts)).toMatchObject({ places: [{ topic: 'secret topic' }] })
    expect(hexToBytes(vote)).toEqual(own)
  })
})
