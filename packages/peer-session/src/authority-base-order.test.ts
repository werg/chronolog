import { handIn, give, said, held } from './entries.fixture.js'
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import {
  AUTHORITY_DOMAIN, LogApplicationSession, LogService, createAuthorityEntry, createLog, createLogIdentity, deviceSubjectOf, encodeCheckpointBundle, generateEpochKey, groupEpoch, notaryPolicy,
} from './index.js'
import { PeerFactLink, memoryFrameLanePair } from './log-peer-facts.js'
import { bytesToHex } from '@chronolog/canonical'
import type { StoredLogEntry } from './log-session-types.js'
import { keyNo } from './log-testing.js'
import { endGiven } from './authority-page.fixture.js'

/**
 * A device starting from checkpoints against one replaying the log, where the authority's
 * checkpoint and a domain's stand at different cuts: they agree on every state, every fact's
 * status and every count, and the starting device never shows anything the replay does not.
 */

const SLACK = 1_000
/** Each write as the program saw it: what it carried, whether its author might bind then, the program's version. */
const program = (version: number) => `export default {
  reduce(state, tx, ctx) { return { ok: true, state: [...(state ?? []), tx.payload + ':' + (ctx.can('bind') ? 'admin' : 'member') + ':v${version}'] } },
  query(state) { return state ?? [] },
}`
/** `p` is private: its entries reach a device sealed. */
const DOMAINS = ['/', 'b', 'p'] as const
/** The topic these tests write to in a domain. */
const topicOf = (domain: string): string => domain === '/' ? 'a' : domain
type Domain = (typeof DOMAINS)[number]
type Identity = ReturnType<typeof createLogIdentity>

/** Finality rules of one notary, told apart by their windows. */
const RULES = [SLACK, 2 * SLACK] as const

/** `byRoles`: the owner's and the administrators' devices sign, not a notary. */
async function log(byRoles = false) {
  const notary = createLogIdentity(), owner = createLogIdentity(), second = createLogIdentity(), reader = createLogIdentity()
  const clock = { ms: 1_700_000_000_000 }
  const now = () => clock.ms
  const host = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoVote: false })
  const group = 'ab'.repeat(32), key = generateEpochKey()
  const rule = (quietMs: number) => byRoles ? { signers: { holders: ['anchor'] }, quietMs, intervalMs: 0 } as const : notaryPolicy(notary.publicKeyHex, { quietMs, intervalMs: 0 })
  const genesis = await createLog(host, {
    creator: owner,
    signers: { roots: { keys: [owner.id, second.id], quorum: 'any' } },
    finality: rule(SLACK),
    settings: { b: { readers: 'public' }, p: { readers: { group } } },
    initialGroups: [groupEpoch(group, key)],
  })
  const apps: LogApplicationSession[] = []
  const own = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
  apps.push(own)
  own.session.setGroupKey(group, key)
  await own.caughtUp()
  /** Bind `domain`'s topic to a version of the program. */
  const bind = async (domain: Domain, version: number) => {
    const { hash } = await own.content.put(new TextEncoder().encode(program(version)), { visibility: 'public' }) as { hash: string }
    await own.session.publishContent([hash])
    await own.caughtUp()
    expect(await own.session.bindTopic({ topic: topicOf(domain), module: `cas:sha256-${hash}`, initialState: [] })).toMatchObject({ ok: true })
  }
  for (const d of DOMAINS) await bind(d, 1)
  const open = async (identity: Identity, options: Partial<Parameters<typeof LogApplicationSession.open>[0]> = {}) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, ...options })
    await app.caughtUp()
    apps.push(app)
    return app
  }
  /** Admit `who` and open its first device, which holds the private domain's key from then on. */
  const admit = async (who: Identity, name: string, options: Parameters<typeof open>[1] = {}) => {
    await own.admit({ key: who.id, gives: [{ may: [`role:${name}`] }] })
    const app = await open(who, options)
    await own.caughtUp()
    await app.caughtUp()
    return app
  }
  await admit(reader, 'reader')
  // Another device that signs states: one key can't do it from two stores
  await own.admit({ key: second.id, gives: [{ may: ['role:writer'] }], wrapKeyHex: bytesToHex(second.wrapPublicKey) })
  /** Say what a helper may do, dated `agoMs` back: refused as late where the authority is final past that. */
  const helpers = async (mayWrite: boolean, agoMs = 0) => {
    const fact = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: Math.max(genesis.createdAtMs, clock.ms - agoMs), assertions: [{ relation: 'words', at: '/', name: 'helper', may: [...mayWrite ? ['read', 'write'] : ['read']].sort() }] })
    expect(await handIn(host, genesis.logId, { domain: 'authority', ...fact })).toMatchObject({ ok: true })
    for (const app of apps) await app.caughtUp()
  }
  await helpers(true)
  /** Publish everything final of the authority, wherever its domains' checkpoints stand: `publishCheckpoint` may hold back. */
  const publishAuthority = async (app: LogApplicationSession) => {
    const bundle = await app.session.exportCheckpoint(AUTHORITY_DOMAIN)
    if (bundle === null) return false
    const ref = await app.content.put(encodeCheckpointBundle(bundle), { visibility: 'public' }) as { hash: string }
    await app.session.publishContent([ref.hash])
    return await app.session.publishCheckpoint(bundle, { roots: [ref.hash], refs: [ref] }) !== null
  }
  const finality = async (domain: Domain, quietMs: number) =>
    expect(await own.session.submitAuthority([{ relation: 'settings', topic: domain, order: { verifier: 'anchor-quorum', policy: rule(quietMs) } }])).toMatchObject({ ok: true })
  const step = (ms = 500) => { clock.ms += ms }
  const anchor = async () => {
    if (!byRoles) return void await host.vote()
    const { signers } = own.session.finality(AUTHORITY_DOMAIN)
    for (const app of apps) if (signers.includes(app.id)) { await app.session.publishVotes(); await app.caughtUp() }
  }
  const settle = async () => {
    await anchor()
    step(2 * SLACK + 5_000)
    for (let i = 0; i < 2; i++) { await anchor(); for (const app of apps) await app.caughtUp() }
    // No key votes twice at one date
    step(1)
  }
  const role = (who: Identity, name: string, on: boolean) => on ? own.give({ who: deviceSubjectOf(who.publicKeyHex), may: [`role:${name}`], at: '/' })
    : endGiven(own, { who: deviceSubjectOf(who.publicKeyHex), may: [`role:${name}`], at: '/' })
  const written: { readonly domain: Domain; readonly factId: string }[] = []
  const write = async (app: LogApplicationSession, domain: Domain, what: string) => {
    const op = await app.write(topicOf(domain), 'add', what)
    written.push({ domain, factId: op.id })
    // The service holds it before its window closes
    await app.caughtUp()
  }
  const close = async () => { await Promise.all(apps.map(a => a.close())) }
  const opened = (app: LogApplicationSession) => { apps.push(app) }
  return { second, group, opened, helpers, publishAuthority, host, genesis, owner, reader, own, open, admit, step, settle, role, bind, finality, write, written, clock, now, close }
}
type Log = Awaited<ReturnType<typeof log>>

const shown = (app: LogApplicationSession, domain: Domain) => app.topic<readonly string[]>(topicOf(domain)) ?? []
const statusOf = (app: LogApplicationSession, domain: string, id: string) => app.session.factStatus(domain, id)

/** Open a new device beside one that holds the whole log (one that replays it now); both must say the same, the new one all along. */
async function agree(l: Log, whole?: LogApplicationSession): Promise<LogApplicationSession> {
  const full = whole ?? await l.open(l.reader, { checkpoints: { trust: 'none' } })
  const seen: [Domain, readonly string[]][] = []
  const fresh = await LogApplicationSession.open({ genesis: l.genesis, identity: l.reader, host: l.host, store: new MemoryBytesStore(), syncIntervalMs: 0, now: l.now })
  const look = () => { for (const d of DOMAINS) if (fresh.session.getEngine(d).topics.size > 0) seen.push([d, shown(fresh, d)]) }
  const off = fresh.session.onChange(look)
  look()
  await fresh.caughtUp()
  await fresh.caughtUp()
  look()
  off()
  l.opened(fresh)
  compare(l, fresh, full)
  // Every state it showed on the way is one the replay passed through
  for (const [d, state] of seen) expect({ [d]: state }).toEqual({ [d]: shown(full, d).slice(0, state.length) })
  return fresh
}

function compare(l: Log, fresh: LogApplicationSession, full: LogApplicationSession): void {
  for (const d of DOMAINS) {
    expect({ [d]: shown(fresh, d) }).toEqual({ [d]: shown(full, d) })
    const of = (app: LogApplicationSession) => { const { finalThroughMs, finalCount } = app.session.finality(d); return { d, finalThroughMs, finalCount } }
    expect(of(fresh)).toEqual(of(full))
  }
  for (const { domain, factId } of l.written) {
    const mine = statusOf(fresh, domain, factId)
    // What lies behind its checkpoint the device does not hold
    if (mine !== 'unknown') expect(mine).toBe(statusOf(full, domain, factId))
  }
  const members = (app: LogApplicationSession) => app.members().map(m => [m.principalHex, m.role]).sort()
  expect(members(fresh)).toEqual(members(full))
}

/** `host` with `pullAfter` answered by `pull` where it wants to, and `boot` by `boot`. */
function through(host: LogService, pull: (args: Parameters<LogService['pullAfter']>, answer: () => ReturnType<LogService['pullAfter']>) => ReturnType<LogService['pullAfter']>,
  boot?: (answer: () => ReturnType<LogService['boot']>) => ReturnType<LogService['boot']>): LogService {
  return new Proxy(host, { get(target, key) {
    if (key === 'boot' && boot !== undefined) return (...args: Parameters<LogService['boot']>) => boot(() => target.boot(...args))
    if (key === 'pullAfter') return (...args: Parameters<LogService['pullAfter']>) => pull(args, () => target.pullAfter(...args))
    const value = Reflect.get(target, key) as unknown
    return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
  } })
}

/** A write of `member` under a checkpoint of `domain`, three past it, the member's removal, and the authority's checkpoint past all of it. */
async function removedBetween(domain: Domain, covered = true) {
  const l = await log(), member = createLogIdentity(), admin = createLogIdentity()
  await l.own.admit({ key: admin.id, gives: [{ may: ['role:admin'] }] })
  const m = await l.admit(member, 'writer')
  await l.write(m, domain, 'first')
  await l.settle()
  if (covered) expect(await l.own.publishCheckpoint(domain)).toHaveLength(1)
  for (const what of ['x', 'y', 'z']) { l.step(); await l.write(m, domain, what) }
  await l.settle()
  await l.own.removeDevice(member.publicKeyHex)
  await l.settle()
  expect(await l.publishAuthority(l.own)).toBe(true)
  return { ...l, member, admin }
}

describe('an authority checkpoint newer than a domain\'s', () => {
  it.each(['/', 'p'] as const)('a member removed between the two cuts: its writes before stay (domain %s), also on the device that starts from what the new one publishes', async domain => {
    const l = await removedBetween(domain)
    const fresh = await agree(l)
    expect(shown(fresh, domain)).toHaveLength(4)
    expect(fresh.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
    expect(fresh.session.finality(domain).finalCount).toBe(4)
    const second = await l.open(l.second)
    await l.own.caughtUp()
    await second.caughtUp()
    l.clock.ms++
    expect(await second.publishCheckpoint(domain)).toHaveLength(1)
    expect((await agree(l)).session.checkpointBaseOf(domain)?.entryCount).toBe(4)
    await l.close()
  }, 60_000)

  it('no change of the authority between them: every write counts', async () => {
    const l = await log()
    await l.write(l.own, '/', 'first')
    await l.settle()
    await l.own.publishCheckpoint('/')
    for (const what of ['x', 'y', 'z']) { l.step(); await l.write(l.own, '/', what) }
    await l.settle()
    await l.publishAuthority(l.own)
    expect(shown(await agree(l), '/')).toHaveLength(4)
    await l.close()
  }, 60_000)

  it('a member added, one made administrator and a finality rule changed between them', async () => {
    const l = await log(), first = createLogIdentity(), second = createLogIdentity()
    const m = await l.admit(first, 'writer')
    for (const d of DOMAINS) await l.write(m, d, 'as a member')
    await l.settle()
    for (const d of DOMAINS) await l.own.publishCheckpoint(d)
    await l.write(m, '/', 'still a member')
    l.step()
    await l.role(first, 'admin', true)
    await m.caughtUp()
    l.step()
    await l.write(m, '/', 'as an administrator')
    const s = await l.admit(second, 'writer')
    for (const d of DOMAINS) await l.write(s, d, 'added')
    await l.finality('b', RULES[1])
    l.step()
    await l.write(s, 'b', 'under the new rule')
    await l.settle()
    await l.publishAuthority(l.own)
    await l.write(s, 'b', 'past both')
    const fresh = await agree(l)
    expect(shown(fresh, '/')).toEqual(['as a member:member:v1', 'still a member:member:v1', 'as an administrator:admin:v1', 'added:member:v1'])
    await l.settle()
    compare(l, fresh, await l.open(l.reader, { checkpoints: { trust: 'none' } }))
    await l.close()
  }, 60_000)

  it('a domain opened later in a running session waits for the authority\'s history too', async () => {
    const l = await removedBetween('p')
    for (const d of ['/', 'b'] as const) await l.own.publishCheckpoint(d)
    // Not a member yet: it reads the public domains, which start no earlier than the authority does
    const later = createLogIdentity(), app = await l.open(later)
    expect(app.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
    expect(shown(app, 'p')).toEqual([])
    const seen: (readonly string[])[] = []
    app.session.onChange(() => { seen.push(shown(app, 'p')) })
    await l.own.admit({ key: later.id, gives: [{ may: ['role:reader'] }] })
    for (let i = 0; i < 3; i++) { await app.caughtUp(); await l.own.caughtUp() }
    await app.caughtUp()
    const all = shown(l.own, 'p')
    expect(all).toHaveLength(4)
    expect(shown(app, 'p')).toEqual(all)
    for (const state of seen) expect(state).toEqual(all.slice(0, state.length))
    await l.close()
  }, 60_000)

  it('a service that gives no history: nothing past the domain\'s checkpoint is final or refused until it does, and none of it is read again after a reopen', async () => {
    const l = await removedBetween('/')
    let refuse = true, asked = 0
    const partial = through(l.host, async (args, answer) => {
      if (args[1] === AUTHORITY_DOMAIN && args[2] === '') { asked++; if (refuse) throw new Error('UNAVAILABLE') }
      return answer()
    })
    const store = new MemoryBytesStore()
    const app = await l.open(l.reader, { host: partial, store })
    expect(app.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
    const past = l.written.filter(w => w.domain === '/').slice(1)
    expect(past.map(w => ['final', 'refused'].includes(statusOf(app, '/', w.factId)))).toEqual([false, false, false])
    expect(app.session.finality('/').finalCount).toBeLessThanOrEqual(1)
    expect(await app.session.exportCheckpoint('/')).toBeNull()
    refuse = false
    await app.caughtUp()
    await app.caughtUp()
    expect(shown(app, '/')).toHaveLength(4)
    expect(past.map(w => statusOf(app, '/', w.factId))).toEqual(['final', 'final', 'final'])
    await app.close()
    refuse = true
    asked = 0
    const again = await l.open(l.reader, { host: partial, store })
    expect(shown(again, '/')).toHaveLength(4)
    expect(asked).toBe(0)
    await l.close()
  }, 60_000)

  it('no host gives the history, a linked device does: what waited is final as anywhere else, and the link gives it once', async () => {
    const l = await removedBetween('/')
    const app = await l.open(l.reader, { host: through(l.host, async (args, answer) => {
      if (args[1] === AUTHORITY_DOMAIN && args[2] === '') throw new Error('UNAVAILABLE')
      return answer()
    }) }), past = l.written.filter(w => w.domain === '/').slice(1)
    const statuses = () => past.map(w => statusOf(app, '/', w.factId))
    expect(statuses().some(s => s === 'final')).toBe(false)
    /** How many entries and votes the one that has all of them sends. */
    const linked = async (): Promise<number> => {
      const stop = new AbortController(), [left, right] = memoryFrameLanePair()
      onTestFinished(() => { stop.abort() })
      const [theirs, ours] = [[l.own.session, left] as const, [app.session, right] as const].map(([session, lane], i) =>
        new PeerFactLink({ session, lane, peerMayRead: () => true, selfReads: () => true, initiator: i === 0, signal: stop.signal })) as [PeerFactLink, PeerFactLink]
      theirs.start(); ours.start()
      await vi.waitFor(() => { expect(statuses()).toEqual(['final', 'final', 'final']) }, { timeout: 10_000 })
      await Promise.all([theirs.settled(), ours.settled()])
      stop.abort()
      return theirs.stats.factsSent
    }
    expect(await linked()).toBeGreaterThan(5)
    expect(shown(app, '/')).toHaveLength(4)
    expect(await linked()).toBe(0)
    await l.close()
  }, 60_000)

  it('a service that leaves a fact out of the history: nothing that depends on it turns final', async () => {
    const l = await removedBetween('/')
    const hidden = (await l.host.pullAfter(l.genesis.logId, AUTHORITY_DOMAIN, '', { limit: 1_000 })).entries
      .find(e => said(e.entry!).says.some(s => s.relation === 'admit' && bytesToHex((s.value as { key: Uint8Array }).key) === l.member.id))!
    const lying = through(l.host, async (args, answer) => {
      const page = await answer()
      return args[1] !== AUTHORITY_DOMAIN ? page : { ...page, entries: page.entries.filter(e => e.id !== hidden.id) }
    })
    const app = await l.open(l.reader, { host: lying })
    await app.caughtUp()
    expect(app.session.finality('/').lacking).toBe('authority-history')
    for (const { factId } of l.written.filter(w => w.domain === '/')) expect(statusOf(app, '/', factId)).not.toMatch(/final|refused/u)
    await l.close()
  }, 60_000)

  it('a service that never comes to the end of the history: an error of its own, not a forged checkpoint', async () => {
    const l = await removedBetween('/')
    let pages = 0
    const endless = through(l.host, async (args, answer) => {
      if (args[1] !== AUTHORITY_DOMAIN || (args[2] !== '' && !args[2].startsWith('more'))) return answer()
      return { entries: [], votes: [], nextVotes: args[3]?.votesAfter ?? '', keys: [], more: true, next: `more${++pages}`, nowMs: l.clock.ms }
    })
    const app = await l.open(l.reader, { host: endless })
    expect(app.session.interruptedFolds.get('/')?.message).toContain('AUTHORITY_HISTORY_INCOMPLETE')
    expect(pages % 4_096).toBe(0)
    expect(app.session.wrongRoots).toEqual([])
    await l.close()
  }, 60_000)

  it('signers by role, one of them gone at the authority\'s cut: who signed for a time is decided by the authority then', async () => {
    const l = await log(true), who = createLogIdentity()
    // Three sign, two decide: also without the one that is gone
    await l.admit(createLogIdentity(), 'admin')
    const m = await l.admit(who, 'admin')
    await l.write(m, '/', 'first')
    await l.settle()
    expect(l.own.session.finality('/')).toMatchObject({ finalCount: 1 })
    await l.own.publishCheckpoint('/')
    for (const what of ['x', 'y']) { l.step(); await l.write(m, '/', what); await l.write(l.own, 'b', what) }
    await l.settle()
    await l.own.removeDevice(who.publicKeyHex)
    await l.settle()
    l.step()
    await l.write(l.own, '/', 'z')
    await l.settle()
    await l.settle()
    expect(l.own.session.finality('/')).toMatchObject({ finalCount: 4 })
    await l.publishAuthority(l.own)
    const fresh = await agree(l)
    expect(fresh.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
    expect(shown(fresh, '/')).toHaveLength(4)
    await l.close()
  }, 60_000)

  it('a read of the past before the authority\'s checkpoint', async () => {
    const l = await removedBetween('/')
    const fresh = await agree(l), full = await l.open(l.reader, { checkpoints: { trust: 'none' } })
    const at = l.written[1]!.factId
    const then = async (app: LogApplicationSession) => (await app.session.snapshotAt({ factId: at })).snapshot.domains.get('/')!.states.get(topicOf('/'))
    expect(await then(fresh)).toEqual(['first:member:v1', 'x:member:v1'])
    expect(await then(full)).toEqual(await then(fresh))
    await l.close()
  }, 60_000)
})

/** A device that had a domain goes on with it, whatever becomes of the authority's history. */
describe('a device that shows a domain keeps showing it and takes writes', () => {
  const mine = (app: LogApplicationSession, domain: Domain, what: string) => app.write(topicOf(domain), 'add', what)
  /** What it wrote is there, and not said to be final. */
  const goesOn = async (app: LogApplicationSession, domain: Domain, had: readonly string[], what: string) => {
    expect(shown(app, domain)).toEqual(had)
    const op = await mine(app, domain, what)
    expect(shown(app, domain).slice(0, -1)).toEqual(had)
    expect(shown(app, domain).at(-1)).toMatch(new RegExp(`^${what}:`, 'u'))
    expect(statusOf(app, domain, op.id)).toBe('provisional')
    return shown(app, domain)
  }
  /** A service that lost the first change of the authority. */
  const withoutHistory = (host: LogService) => {
    const state = { lost: true }
    return { state, host: through(host, async (args, answer) => {
      const page = await answer()
      return state.lost && args[1] === AUTHORITY_DOMAIN && args[2] === '' ? { ...page, entries: page.entries.slice(1) } : page
    }) }
  }

  it('offline after a reopen, and while another domain cannot be judged', async () => {
    const l = await removedBetween('/')
    await l.own.publishCheckpoint('b')
    const store = new MemoryBytesStore()
    const app = await l.open(l.admin, { store }), had = shown(app, '/')
    expect(had).toHaveLength(4)
    app.setOnline(false)
    await goesOn(app, '/', had, 'offline')
    await app.close()
    const gone = through(l.host, async () => { throw new Error('OFFLINE') })
    const again = await l.open(l.admin, { store, host: gone })
    again.setOnline(false)
    const more = await goesOn(again, '/', [...had, 'offline:admin:v1'], 'reopened')
    again.setOnline(true)
    await again.close()

    // A new device that is never given the history: `a` needs it, `b` does not
    const partial = withoutHistory(l.host), fresh = await l.open(l.admin, { host: partial.host })
    expect([fresh.session.finality('/').lacking, fresh.session.finality('b').lacking]).toEqual(['authority-history', undefined])
    expect(shown(fresh, '/')).toEqual([])
    await expect(mine(fresh, '/', 'unseen')).rejects.toThrow('AUTHORITY_HISTORY_UNAVAILABLE')
    await goesOn(fresh, 'b', [], 'elsewhere')
    expect(more).toHaveLength(6)
    await l.close()
  }, 60_000)

  it.each(['given later', 'offline and reopened in between'])('a write from before the authority\'s checkpoint comes late, and the service does not give the history: %s', async mode => {
    const l = await removedBetween('/')
    const old = await l.own.write('b', 'add', 'old', { authorTimeMs: l.clock.ms })
    await l.own.caughtUp()
    const fact = held(l.own.session, 'b', old.id)!
    await l.settle()
    await l.own.admit({ key: createLogIdentity().publicKeyHex, gives: [{ may: ['role:reader'] }] })
    await l.settle()
    await l.publishAuthority(l.own)
    // The service has lost it too: only another device brings it
    const partial = withoutHistory(l.host), store = new MemoryBytesStore()
    const kept = (entries: readonly StoredLogEntry[]) => entries.filter(e => e.id !== old.id)
    const forgetful = through(partial.host, async (args, answer) => { const page = await answer(); return { ...page, entries: kept(page.entries) } }, async answer => {
      const boot = await answer()
      return { ...boot, deltaEntries: { ...boot.deltaEntries, b: kept(boot.deltaEntries['b'] ?? []) } }
    })
    let app = await l.open(l.admin, { host: forgetful, store })
    let had = await goesOn(app, 'b', [], 'mine')
    expect(await give(app.session, 'b', [fact])).toMatchObject({ added: [old.id] })
    expect(app.session.finality('b')).toMatchObject({ lacking: 'authority-history', finalCount: 0 })
    had = await goesOn(app, 'b', had, 'after')
    expect(statusOf(app, 'b', old.id)).toBe('provisional')
    if (mode !== 'given later') {
      app.setOnline(false)
      had = await goesOn(app, 'b', had, 'offline')
      await app.close()
      app = await l.open(l.admin, { host: through(l.host, async () => { throw new Error('OFFLINE') }), store })
      had = await goesOn(app, 'b', had, 'reopened')
      await app.close()
      app = await l.open(l.admin, { host: forgetful, store })
    }
    partial.state.lost = false
    // Not read again at once
    const real = Date.now
    vi.spyOn(Date, 'now').mockImplementation(() => real() + 60_000)
    onTestFinished(() => { vi.restoreAllMocks() })
    await app.caughtUp()
    await app.caughtUp()
    expect(app.session.finality('b').lacking).toBeUndefined()
    expect(shown(app, 'b')).toEqual(['old:admin:v1', ...had])
    await l.settle()
    await l.settle()
    compare(l, app, await l.open(l.reader, { checkpoints: { trust: 'none' } }))
    await l.close()
  }, 60_000)

  it.each([true, false])('its store stopped taking writes (full) at any point: what is left of a domain is shown and can be written to, offline (one starts from a checkpoint: %s)', async covered => {
    const l = await removedBetween('/', covered)
    // `b` has no checkpoint: all of it is read from the start
    for (const what of ['x', 'y']) { l.step(); await l.write(l.own, 'b', what) }
    await l.settle()
    await l.publishAuthority(l.own)
    const ops: [string, Uint8Array | null][] = []
    const inner = new MemoryBytesStore()
    const store = new Proxy(inner, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (key === 'put') return async (k: string, bytes: Uint8Array) => { ops.push([k, bytes]); return target.put(k, bytes) }
      if (key === 'delete') return async (k: string) => { ops.push([k, null]); return target.delete(k) }
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    } })
    // The history comes last
    const slow = through(l.host, async (args, answer) => {
      if (args[1] === AUTHORITY_DOMAIN && args[2] === '') await new Promise(resolve => setTimeout(resolve, 200))
      return answer()
    })
    const app = await l.open(l.admin, { store, host: slow })
    expect([shown(app, '/').length, shown(app, 'b').length]).toEqual([4, 2])
    await app.close()
    // What a session reads when it opens, and the log itself (`LogSessionStore`)
    const of = `ls/${l.genesis.logId}/`, log = `le/${l.genesis.logId}/`, ofLog = (key: string) => key.startsWith(of) || key.startsWith(log)
    const own = ops.flatMap(([key], i) => ofLog(key) ? [i] : [])
    expect(own.length).toBeGreaterThan(10)
    let shownIn = 0
    for (const end of own) {
      const left = new MemoryBytesStore()
      for (const [i, [key, bytes]] of ops.entries()) if (i < end || !ofLog(key)) await (bytes === null ? left.delete(key) : left.put(key, bytes))
      const stored = new Set(ops.slice(0, end).filter(([, bytes]) => bytes !== null).map(([key]) => key))
      const facts = (d: Domain) => [...stored].filter(k => k.startsWith(`${log}${encodeURIComponent(d)}/`) && k.split('/')[4] === 'e').length + (stored.has(`${of}cb/${encodeURIComponent(d)}`) ? 1 : 0)
      if (!stored.has(`${of}cb/authority`)) { expect(facts('/') + facts('b'), `after ${end}`).toBe(0); continue }
      const again = await LogApplicationSession.open({ genesis: l.genesis, identity: l.admin, host: through(l.host, async () => { throw new Error('OFFLINE') }), store: left, syncIntervalMs: 0, now: l.now })
      again.setOnline(false)
      for (const d of ['/', 'b'] as const) {
        expect(shown(again, d), `${d} after ${end}`).toHaveLength(facts(d))
        await goesOn(again, d, shown(again, d), 'offline')
      }
      if (facts('/') === 4 && facts('b') === 2) shownIn++
      await again.close()
    }
    expect(shownIn).toBeGreaterThan(0)
    await l.close()
  }, 120_000)

  it('a sealed write from before the authority\'s checkpoint that only another device has comes over the link they have, with the history that no service gives', async () => {
    const l = await removedBetween('p')
    const old = await l.own.write('p', 'add', 'old', { authorTimeMs: l.clock.ms }), at = l.own.session.knownFact('p', old.id)!.head.at
    await l.own.caughtUp()
    await l.settle()
    await l.own.admit({ key: createLogIdentity().publicKeyHex, gives: [{ may: ['role:reader'] }] })
    await l.settle()
    await l.publishAuthority(l.own)
    const partial = withoutHistory(l.host)
    const kept = (entries: readonly StoredLogEntry[]) => entries.filter(e => e.at !== at)
    const forgetful = through(partial.host, async (args, answer) => { const page = await answer(); return args[1] === 'p' ? { ...page, entries: kept(page.entries) } : page }, async answer => {
      const boot = await answer()
      return { ...boot, deltaEntries: { ...boot.deltaEntries, p: kept(boot.deltaEntries['p'] ?? []) } }
    })
    const app = await l.open(l.admin, { host: forgetful })
    // The removal made a second key
    for (const epoch of [1, 2]) app.session.setGroupKey(l.group, keyNo(l.own.session, l.group, epoch)!.key)
    await app.sync()
    await vi.waitFor(() => { expect(app.session.heldForCheckpoint('p')).toBe(false) })
    const stop = new AbortController(), [left, right] = memoryFrameLanePair()
    onTestFinished(() => stop.abort())
    const [theirs, ours] = [[l.own.session, left] as const, [app.session, right] as const].map(([session, lane], i) =>
      new PeerFactLink({ session, lane, peerMayRead: () => true, selfReads: () => true, initiator: i === 0, signal: stop.signal })) as [PeerFactLink, PeerFactLink]
    theirs.start()
    ours.start()
    await vi.waitFor(() => { expect(theirs.stats.factsSent).toBeGreaterThan(0) }, { timeout: 10_000 })
    await Promise.all([theirs.settled(), ours.settled()])
    expect(partial.state.lost).toBe(true)
    await vi.waitFor(() => { expect(app.session.knownFact('p', old.id)).toBeDefined() }, { timeout: 10_000 })
    await l.close()
  }, 60_000)

  it('a later authority checkpoint does not take the place of what it holds, nor does a service without the bodies', async () => {
    const l = await removedBetween('/')
    const store = new MemoryBytesStore()
    const from = await l.open(l.admin, { store }), whole = l.own
    const base = from.session.checkpointBaseOf(AUTHORITY_DOMAIN)!
    await l.own.admit({ key: createLogIdentity().publicKeyHex, gives: [{ may: ['role:reader'] }] })
    await l.settle()
    expect(await l.publishAuthority(l.own)).toBe(true)
    const bundle = (await l.own.session.exportCheckpoint(AUTHORITY_DOMAIN))!
    expect(bundle.base.throughMs).toBeGreaterThan(base.throughMs)
    const checkpoint = (await l.host.getLatestCheckpoint(l.genesis.logId, AUTHORITY_DOMAIN))!
    for (const app of [from, whole]) {
      await app.caughtUp()
      expect(await app.session.installCheckpoints([{ checkpoint, bundle: encodeCheckpointBundle(bundle) }], { rebase: new Set([AUTHORITY_DOMAIN]) }))
        .toEqual({ installed: [], refused: [{ domain: AUTHORITY_DOMAIN, reason: 'CHECKPOINT_DOMAIN_NOT_EMPTY' }] })
      app.setOnline(false)
      await goesOn(app, '/', shown(app, '/'), 'offline')
      app.setOnline(true)
    }
    expect(from.session.checkpointBaseOf(AUTHORITY_DOMAIN)?.throughMs).toBe(base.throughMs)
    const had = shown(from, '/')
    await from.close()
    await l.own.admit({ key: createLogIdentity().publicKeyHex, gives: [{ may: ['role:reader'] }] })
    const bare = through(l.host, async (args, answer) => {
      const page = await answer()
      return args[1] === AUTHORITY_DOMAIN ? { ...page, entries: page.entries.map(({ entry: _, ...e }) => e) } : page
    })
    const again = await LogApplicationSession.open({ genesis: l.genesis, identity: l.admin, host: bare, store, syncIntervalMs: 0, now: l.now })
    await again.sync().catch(() => undefined)
    expect(again.session.prunedBehind()).toEqual([])
    await goesOn(again, '/', had, 'bare')
    await again.close()
    await l.close()
  }, 60_000)
})

describe('a change of rights refused as late', () => {
  it.each([false, true])('its effect on the writes after it is none, also where a later one hides it from the registers (%s)', async hidden => {
    const l = await log(), member = createLogIdentity()
    const m = await l.admit(member, 'helper')
    await l.write(m, '/', 'first')
    await l.settle()
    await l.own.publishCheckpoint('/')
    const dated = l.clock.ms
    for (const what of ['x', 'y', 'z']) { l.step(); await l.write(m, '/', what) }
    await l.settle()
    await l.helpers(false, l.clock.ms - dated)
    if (hidden) { l.step(); await l.helpers(true) }
    await l.settle()
    await l.publishAuthority(l.own)
    expect(shown(await agree(l), '/')).toHaveLength(4)
    const second = await l.open(l.second)
    await second.publishCheckpoint('/')
    expect(shown(await agree(l), '/')).toHaveLength(4)
    await l.close()
  }, 60_000)
})

/** A small seeded generator (mulberry32). */
function random(seed: number): () => number {
  let a = seed
  return () => { a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
}

describe('random writes, authority changes and checkpoints', () => {
  const seeds = process.env.AUTHORITY_BASE_SEEDS?.split(',').map(Number) ?? [1, 2, 3, 10, 11]
  it.each(seeds)('a new device says what a full replay says (seed %i)', async seed => {
    const l = await log(), next = random(seed)
    const pick = <T,>(of: readonly T[]): T => of[Math.floor(next() * of.length)]!
    const members = [createLogIdentity(), createLogIdentity()]
    const sessions = new Map<Identity, LogApplicationSession>()
    /** Whether helpers may write: a member that may not leaves the write to the owner. */
    const mayWrite = () => l.own.session.authority!.latest().registers.words.get('helper')!.may.includes('write')
    const trace: string[] = []
    const same = (whole?: LogApplicationSession) => agree(l, whole).catch((err: unknown) => { throw new Error(`seed ${seed}:\n${trace.join('\n')}`, { cause: err }) })
    for (const who of members) sessions.set(who, await l.admit(who, 'helper'))
    let n = 0
    for (let i = 0; i < 30; i++) {
      l.step(200 + Math.floor(next() * 800))
      const who = pick(members), name = `m${members.indexOf(who)}`, d = pick(DOMAINS)
      const joined = l.own.members().some(m => m.principalHex === who.id)
      const roll = next()
      if (roll < 0.45) {
        const app = joined && mayWrite() ? sessions.get(who) : undefined
        if (app !== undefined) await app.caughtUp()
        await l.write(app ?? l.own, d, `w${n++}`)
        trace.push(`${app === undefined ? 'owner' : name} writes w${n - 1} in ${d}`)
      } else if (roll < 0.52) {
        if (joined) await l.own.removeDevice(who.publicKeyHex)
        else {
          if (sessions.has(who)) await l.own.admit({ key: who.id, gives: [{ may: ['role:helper'] }] })
          else sessions.set(who, await l.admit(who, 'helper'))
        }
        trace.push(`${name} ${joined ? 'removed' : 'added'}`)
      } else if (roll < 0.56 && joined) {
        const on = !l.own.powers({ who: who.id }).some(({ may }) => may.includes('role:admin'))
        await l.role(who, 'admin', on)
        trace.push(`${name} ${on ? 'made' : 'no longer'} admin`)
      } else if (roll < 0.59) {
        const quietMs = pick(RULES)
        await l.finality(d, quietMs)
        trace.push(`${d} is final after ${quietMs} ms`)
      } else if (roll < 0.74) {
        const may = !mayWrite(), ago = next() < 0.7 ? Math.floor(next() * 12_000) : 0
        await l.helpers(may, ago)
        trace.push(`helpers ${may ? 'may' : 'may not'} write, dated ${ago} ms back`)
        if (next() < 0.85) {
          l.step()
          await l.helpers(!may)
          trace.push(`helpers ${may ? 'may not' : 'may'} write`)
        }
      } else if (roll < 0.77) {
        const version = 2 + Math.floor(next() * 8)
        await l.bind(d, version)
        trace.push(`${topicOf(d)} runs v${version}`)
      } else {
        await l.settle()
        const which = next() < 0.4 ? AUTHORITY_DOMAIN : pick(DOMAINS)
        // The owner's device, which held everything all along, or a new store of its
        const fresh = next() < 0.4, by = fresh ? await l.open(l.second) : l.own
        if (which === AUTHORITY_DOMAIN) await l.publishAuthority(by)
        else await by.publishCheckpoint(which)
        trace.push(`checkpoint of ${which}${fresh ? ' by a new device' : ''}`)
        await same(l.own)
      }
    }
    if (next() < 0.7) await l.settle()
    await same()
    await l.close()
  }, 120_000)
})
