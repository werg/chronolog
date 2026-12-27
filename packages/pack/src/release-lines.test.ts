/** Bindings that follow a release line: whoever may write puts in what is out, and nothing but that (docs/SHOWN.md §3). */
import { PAGE } from '@chronolog/authority'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { casRef, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import {
  buildLogGenesis, createLog, createLogIdentity, genesisLogId, LogApplicationSession, LogService, notaryPolicy, type AuthorityAssertion, type LogPrincipalIdentity,
} from '@chronolog/peer-session'
import { lawId, signLawClaim } from '@chronolog/peer-session/log-service'
import { approvedBy } from '@chronolog/peer-session/testing'
import { afterEach, describe, expect, it } from 'vitest'
import { refOf, SAYS_OTHERWISE } from '../../materializer/src/quickjs-builds.fixture.js'
import { createReleaseChannelLog, RELEASE_STREAMS, ReleaseChannelClient, type StageEntryInput } from './index.js'

const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })
const until = (what: () => unknown, is: unknown, timeout = 25_000) => expect.poll(what, { timeout, interval: 100 }).toEqual(is)

const KEY = 'pkg/notes', path = ['topic', 'releases', 'streams', RELEASE_STREAMS.dev, KEY], base = '1'.repeat(40)
/** A program for a state of one form: what it is told, with its own mark. It refuses a state of another form. */
const notes = (form: number, mark = '') => `export default { reduce(s, tx) {
  const at = s && s.form ? s : { form: ${form}, notes: [] }
  if (at.form !== ${form}) return { ok: false, code: 'form' }
  if (tx.payload.form !== undefined && tx.payload.form !== ${form}) return { ok: false, code: 'written_for_another' }
  return { ok: true, state: { ...at, notes: [...at.notes, tx.payload.text + '${mark}'] } }
} }`
const converter = (to: number, body = '') => `import { get, put } from 'chronolog:cas'
const text = hex => { let out = ''; for (let i = 0; i < hex.length; i += 2) out += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16)); return out }
export default { derive({ inputs, params }) {
  const before = JSON.parse(text(JSON.parse(get(inputs.state)).bytesHex))
  ${body}
  return { output: put(JSON.stringify({ passed: true, state: { form: ${to}, notes: (before.notes || []).map(n => n + '>${to}') } }), []) }
} }`

/** Syncs until it is there. */
async function syncing<T>(app: LogApplicationSession, what: Promise<T>): Promise<T> {
  const syncs = setInterval(() => { void app.sync() }, 100)
  try { return await what } finally { clearInterval(syncs) }
}

async function world(signers?: Parameters<typeof createLog>[1]['signers'], interpreter?: Uint8Array) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const session = async (genesis: Parameters<typeof LogApplicationSession.open>[0]['genesis'], identity: LogPrincipalIdentity, kept = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: kept, syncIntervalMs: 0, sandbox: new QuickJsSandbox() })
    open.push(app)
    await app.sync()
    return app
  }
  const [maker, owner, writer, reader] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const finality = notaryPolicy(host.info().voterId, { quietMs: 200, intervalMs: 0 })
  const lineGenesis = await createReleaseChannelLog(host, { creator: maker, finality }), line = await session(lineGenesis, maker), channel = await ReleaseChannelClient.bind(line)
  const about = { creator: owner, finality, trustedIssuers: [host.identity.publicKeyHex], ...(signers === undefined ? {} : { signers }) }
  const named = interpreter === undefined ? null : { ...buildLogGenesis({ ...about, createdAtMs: Date.now() }).genesis, interpreter: refOf(interpreter) }
  const genesis = named === null ? await createLog(host, about) : await host.openLog({ genesis: { ...named, logId: genesisLogId(named) } })
  const page = await session(genesis, owner)
  if (interpreter !== undefined) await page.session.publishContent([(await putBlobDag(page.cas, interpreter, 'public')).hash])
  const says = async (app: LogApplicationSession, ...a: AuthorityAssertion[]) => { const res = await app.session.submitAuthority(a); await app.sync(); return res }
  for (const [who, role] of [[writer, 'writer'], [reader, 'reader']] as const) {
    expect(await says(page, { relation: 'admit', principalHex: who.id }, { relation: 'grant', subject: `pid:${who.id}`, role, target: PAGE })).toMatchObject({ ok: true })
  }
  const store = async (app: LogApplicationSession, code: string) => { const hash = await app.cas.put(utf8(code), [], 'public'); await app.session.publishContent([hash]); return casRef(hash) }
  const release = async (version: string, code: string, more: Partial<StageEntryInput> = {}) => {
    await syncing(line, channel.stage(RELEASE_STREAMS.dev, [{ key: KEY, version, commitSha: base, pkgRef: await store(line, code), ...more }]))
    await until(() => channel.sign(), true)
  }
  const converts = async (from: readonly string[], to: number, body?: string) => ({ stateSchemaVersion: String(to), migrationProgram: { pkgRef: await store(line, converter(to, body)), profile: 'quickjs-inline', fromSchemaVersions: from, toSchemaVersion: String(to) } } as const)
  await page.setSource('desk', { logId: lineGenesis.logId, domain: '/', topics: ['releases'] })
  await page.bindTopic({ topic: 'notes', module: await store(page, notes(1)), config: { kept: true }, initialState: null, follows: { source: 'desk', path, seq: 0, stateSchemaVersion: '1' } })
  const write = async (app: LogApplicationSession, text: string, form?: number) => {
    const op = await app.submit({ updates: [{ topic: 'notes', command: 'add', input: { text, ...(form === undefined ? {} : { form }) } }] })
    // Final: one that came too late for its date is out for a moment, until it is written again
    return syncing(app, op.finalized())
  }
  /** The line's log is open beside `app`, and both go on until the release `seq` runs there. */
  const hears = async (app: LogApplicationSession, seq: number, who: LogPrincipalIdentity = createLogIdentity()) => {
    const there = await session(lineGenesis, who), stop = app.hearFrom(there)
    await until(async () => { await line.sync(); await there.sync(); await app.sync(); return app.followedReleases()[0]!.line.seq }, seq)
    stop()
  }
  return { host, line, lineGenesis, channel, genesis, page, owner, writer, reader, session, says, store, release, converts, write, hears }
}

describe('a binding that follows a release line', () => {
  it('gets the new program from anybody who may write, with everything else as it was', async () => {
    const w = await world(), a = await w.session(w.genesis, w.writer), before = a.session.authority!.latest().registers.bindings.get('notes')!
    await w.write(a, 'one')
    await w.page.close()
    await w.release('1.1.0', notes(1, '!'), { stateSchemaVersion: '1' })
    await w.hears(a, 1)
    await w.write(a, 'two')
    const { module: _, programHash: was, ...rest } = before, { module, programHash, ...now } = a.session.authority!.latest().registers.bindings.get('notes')!
    expect(a.topic('notes')).toEqual({ form: 1, notes: ['one', 'two!'] })
    expect([module === before.module, programHash === was]).toEqual([false, false])
    expect(now).toMatchObject({ topics: rest.topics, domain: '/', config: { kept: true }, builtins: rest.builtins, interpreter: rest.interpreter, interpreterRef: rest.interpreterRef, revision: 1 })
    expect(a.followedReleases()).toMatchObject([{ topics: ['notes'], line: { source: 'desk', seq: 1, stateSchemaVersion: '1' }, withdrawn: null, refused: null, waits: null }])
    const late = await w.session(w.genesis, w.reader)
    expect(late.topic('notes')).toEqual(a.topic('notes'))
  }, 90_000)

  it('takes nothing that the line does not show, nothing older, and nothing from somebody who may only read', async () => {
    const w = await world(), a = await w.session(w.genesis, w.writer), r = await w.session(w.genesis, w.reader), own = await w.session(w.lineGenesis, createLogIdentity())
    await w.release('1.1.0', notes(1, '!'), { stateSchemaVersion: '1' })
    const { releaseNews } = await import('../../peer-session/src/release-news.js')
    let news!: Awaited<ReturnType<typeof releaseNews>>[number]
    await until(async () => { await w.line.sync(); await own.sync(); news = (await releaseNews(a.session.authority!.latest().registers, own))[0]!; return news.shown !== null }, true)
    const says = news.says as Extract<AuthorityAssertion, { readonly relation: 'rebind' }>, shown = news.shown!
    await own.session.fetchContent(news.content)
    await w.page.cas.putManyVerified(await own.cas.collectSubgraph(news.content, { allowedPartition: 'public' }))
    await w.page.session.publishContent(news.content)
    const other = await w.store(w.page, notes(1, ' (mine)'))
    const tries = async (app: LogApplicationSession, change: object, options: object = { shown }) => { const res = await app.session.submitAuthority([{ ...says, ...change }], options); return res.ok ? 'in' : res.code }
    expect(await tries(r, {})).toBe('AUTHORITY_UNAUTHORIZED')
    for (const change of [
      { module: other }, { exportName: 'more' }, { config: { kept: false } }, { builtins: { 'chronolog:more': 'more' } }, { release: { ...says.release!, seq: 2 } },
      { release: { ...says.release!, stateSchemaVersion: '7' } }, { release: { ...says.release!, withdrawn: '' } },
    ]) expect([change, await tries(a, change)]).toEqual([change, 'AUTHORITY_RELEASE'])
    expect(await tries(a, {}, {})).toBe('AUTHORITY_RELEASE')
    // Without `release` it is an administrator's act
    const { release: _, ...plain } = says
    expect(await a.session.submitAuthority([plain], { shown })).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(await tries(a, {})).toBe('in')
    expect(await tries(a, { release: { ...says.release!, seq: 1 }, module: other })).not.toBe('in')
    // An administrator's own version ends it: the line would put it out again
    await w.page.sync()
    await w.page.rebindTopic({ topic: 'notes', module: other, config: { kept: true } })
    expect(w.page.followedReleases()).toEqual([])
    await a.sync()
    expect(await tries(a, {})).toBe('AUTHORITY_RELEASE')
  }, 90_000)

  it('brings no program that isn\'t shown to keep the laws of the topic', async () => {
    const w = await world(), own = await w.session(w.lineGenesis, createLogIdentity()), { session } = w.page, digest = (label: string) => bytesToHex(sha256Sync(utf8(label)))
    const law = lawId({ checker: digest('checker'), asks: ['keeps(', ')'], shell: null, of: 'answer' })
    await session.setLawPolicy({ liars: 0, checkers: [w.owner.publicKeyHex] })
    const show = async (program: string) => {
      const said = { law, program, proof: digest(`proof ${program}`), marks: digest('marks') }
      await session.commitLawCheck(said)
      await session.showLaw({ program, law, by: 'claims', from: said.proof, marks: said.marks, claims: [signLawClaim(w.genesis.logId, w.owner, said)] })
    }
    const bound = session.authority!.latest().registers.bindings.get('notes')!
    await show(bound.programHash)
    await w.page.rebindTopic({ topic: 'notes', module: bound.module, config: { kept: true }, laws: [law] })
    await w.release('1.1.0', notes(1, '!'), { stateSchemaVersion: '1' })
    const { releaseNews } = await import('../../peer-session/src/release-news.js')
    let news!: Awaited<ReturnType<typeof releaseNews>>[number]
    await until(async () => { await w.line.sync(); await own.sync(); news = (await releaseNews(session.authority!.latest().registers, own))[0]!; return news.shown !== null }, true)
    const says = news.says as Extract<AuthorityAssertion, { readonly relation: 'rebind' }>
    await own.session.fetchContent(news.content)
    await w.page.cas.putManyVerified(await own.cas.collectSubgraph(news.content, { allowedPartition: 'public' }))
    await session.publishContent(news.content)
    const tries = async () => { const res = await session.submitAuthority([says], { shown: news.shown! }); return res.ok ? 'in' : res.code }
    expect(await tries()).toBe('AUTHORITY_LAW_NOT_SHOWN')
    await show(session.programToBind({ module: says.module, config: { kept: true } }).program)
    expect(await tries()).toBe('in')
    expect(session.authority!.latest().registers.bindings.get('notes')).toMatchObject({ module: says.module, laws: [law] })
  }, 90_000)

  it('brings its releases without an approval where the topic asks for one, and only the owner\'s approval changes the line', async () => {
    const passkey = createLogIdentity(), origin = 'https://home.example', approved = approvedBy(passkey, origin)
    const w = await world({ proofs: { [passkey.id]: 'passkey' } }), a = await w.session(w.genesis, w.writer)
    await w.page.setApproval({ origin, on: ['topic:notes'] }, { approved })
    await w.page.sync()
    await w.release('1.1.0', notes(1, '!'), { stateSchemaVersion: '1' })
    await w.hears(a, 1)
    await w.write(a, 'one')
    expect(a.topic('notes')).toEqual({ form: 1, notes: ['one!'] })
    await w.page.sync()
    const mine = { topic: 'notes', module: await w.store(w.page, notes(1, ' (mine)')), config: { kept: true } }, elsewhere = { logId: 'ab'.repeat(32), domain: '/', topics: ['releases'] }
    await expect(w.page.rebindTopic(mine)).rejects.toMatchObject({ code: 'APPROVAL_REQUIRED' })
    await expect(w.page.setSource('desk', elsewhere)).rejects.toMatchObject({ code: 'APPROVAL_REQUIRED' })
    await w.page.setSource('desk', elsewhere, { approved })
    expect(w.page.followedReleases()).toMatchObject([{ line: { source: 'desk', seq: 1 } }])
  }, 90_000)

  it('converts the state with every device, once for those who come later, and an entry for the former state is refused', async () => {
    const w = await world(), a = await w.session(w.genesis, w.writer)
    await w.write(a, 'one', 1)
    await w.release('2.0.0', notes(2), await w.converts(['1'], 2))
    await w.hears(a, 1)
    await until(async () => { await a.sync(); await w.page.sync(); return [a.topic('notes'), w.page.topic('notes')] }, [{ form: 2, notes: ['one>2'] }, { form: 2, notes: ['one>2'] }])
    expect(await w.write(a, 'old', 1)).toMatchObject({ outcome: 'rejected', rejectionCode: 'written_for_another' })
    expect(await w.write(w.page, 'new', 2)).toMatchObject({ outcome: 'accepted' })
    await a.sync()
    const late = await w.session(w.genesis, w.reader)
    expect([late.topic('notes'), a.topic('notes')]).toEqual([{ form: 2, notes: ['one>2', 'new'] }, { form: 2, notes: ['one>2', 'new'] }])
  }, 90_000)

  it('converts under the interpreter of the log, also where the device was built with another', async () => {
    const w = await world(undefined, SAYS_OTHERWISE), a = await w.session(w.genesis, w.writer)
    await w.write(a, 'first')
    await w.release('2.0.0', notes(2), await w.converts(['1'], 2, 'try { before.none = 1n / 0n } catch (e) { before.notes = before.notes.map(n => `${n}, ${e.message}`) }'))
    await w.hears(a, 1)
    expect(a.topic('notes')).toMatchObject({ form: 2, notes: ['first, BigInt division by null>2'] })
  }, 60_000)

  it('keeps the program and the state where converting fails, says so, and takes the next release that can', async () => {
    const w = await world(), a = await w.session(w.genesis, w.writer)
    await w.write(a, 'one')
    let seq = 0
    for (const body of ["throw new Error('no')", 'for (;;) {}']) {
      const how = await w.converts(['1'], 2, body)
      await w.release(`2.0.${seq}`, notes(2), { ...how, migrationProgram: { ...how.migrationProgram, maxFuel: 50 } })
      await w.hears(a, ++seq)
      await w.write(a, `after ${seq}`)
      expect(a.followedReleases()[0]).toMatchObject({ line: { seq }, refused: expect.stringContaining('converter') })
    }
    expect(a.topic('notes')).toEqual({ form: 1, notes: ['one', 'after 1', 'after 2'] })
    // For the page the state is of form 2 by now, but here it isn't: this one could not go on from it
    await w.release('2.0.8', notes(2, '?'), { stateSchemaVersion: '2' })
    await w.hears(a, ++seq)
    expect(a.followedReleases()[0]!.refused).toContain('no way from state 1 to 2')
    expect((await a.releaseNotices()).map(r => r.refused)).toEqual([expect.stringContaining('no way from state 1 to 2')])
    expect(await a.releaseNotices()).toEqual([])
    const late = await w.session(w.genesis, w.reader)
    expect(late.topic('notes')).toEqual(a.topic('notes'))
    await w.release('2.0.9', notes(2), await w.converts(['1'], 2))
    await w.hears(a, seq + 1)
    await w.write(a, 'last')
    await late.sync()
    const last = await w.session(w.genesis, w.reader)
    for (const app of [a, late, last]) expect([app.topic('notes'), app.followedReleases()[0]!.refused]).toEqual([{ form: 2, notes: ['one>2', 'after 1>2', 'after 2>2', 'last'] }, null])
  }, 180_000)

  it('says once, and not at every opening, that a release could not take over', async () => {
    const w = await world(), store = new MemoryBytesStore(), a = await w.session(w.genesis, w.writer, store)
    await w.write(a, 'one')
    await w.release('2.0.0', notes(2), await w.converts(['1'], 2, "throw new Error('no')"))
    await w.hears(a, 1)
    await until(async () => (await a.releaseNotices()).length, 1)
    await a.close()
    const again = await w.session(w.genesis, w.writer, store)
    expect([await again.releaseNotices(), again.followedReleases()[0]!.refused === null, again.topic('notes')]).toEqual([[], false, { form: 1, notes: ['one'] }])
  }, 90_000)

  it('brings the same to everybody when a device comes back that wrote before a release and between two of them', async () => {
    const w = await world(), a = await w.session(w.genesis, w.writer), away = createLogIdentity()
    await w.says(w.page, { relation: 'admit', principalHex: away.id }, { relation: 'grant', subject: `pid:${away.id}`, role: 'writer', target: PAGE })
    const b = await w.session(w.genesis, away)
    await w.page.close()
    await w.write(a, 'first')
    await b.sync()
    b.setOnline(false)
    await b.submit({ updates: [{ topic: 'notes', command: 'add', input: { text: 'before' } }] })
    await w.release('2.0.0', notes(2), await w.converts(['1'], 2))
    await w.hears(a, 1)
    await w.write(a, 'second')
    await b.submit({ updates: [{ topic: 'notes', command: 'add', input: { text: 'between' } }] })
    await w.release('3.0.0', notes(3), await w.converts(['2'], 3))
    await w.hears(a, 2)
    await w.write(a, 'third')
    const c = await w.session(w.genesis, w.reader)
    b.setOnline(true)
    await until(async () => { for (const app of [b, a, c]) await app.sync(); return [b.status.pendingOperations, ...[a, b, c].map(app => (app.topic('notes') as { notes: string[] }).notes.length)] }, [0, 5, 5, 5])
    expect([b.topic('notes'), c.topic('notes')]).toEqual([a.topic('notes'), a.topic('notes')])
    const d = await w.session(w.genesis, w.reader), { form, notes: all } = a.topic('notes') as { form: number; notes: string[] }
    expect(d.topic('notes')).toEqual(a.topic('notes'))
    expect([form, all.map(n => n.split('>')[0]).sort()]).toEqual([3, ['before', 'between', 'first', 'second', 'third']])
    // Each was converted as often as releases came after it
    for (const note of all) expect([note, note.includes('>2') && !note.includes('>3')]).toEqual([note, false])
  }, 120_000)

  it('never changes by itself where it follows no line', async () => {
    const w = await world(), a = await w.session(w.genesis, w.writer), { module, revision } = a.session.authority!.latest().registers.bindings.get('notes')!
    await w.page.rebindTopic({ topic: 'notes', module, config: { kept: true }, follows: null })
    await a.sync()
    await w.release('1.1.0', notes(1, '!'), { stateSchemaVersion: '1' })
    const there = await w.session(w.lineGenesis, createLogIdentity())
    a.hearFrom(there)
    w.page.hearFrom(there)
    for (let i = 0; i < 40; i++) { await w.line.sync(); await there.sync(); await a.sync(); await w.page.sync(); await new Promise(r => setTimeout(r, 100)) }
    expect(a.session.authority!.latest().registers.bindings.get('notes')).toMatchObject({ module, revision: revision + 1 })
    expect([a.followedReleases(), await a.releaseNotices()]).toEqual([[], []])
  }, 60_000)

  it('waits for an administrator where a release needs more than the binding was given', async () => {
    const w = await world(), a = await w.session(w.genesis, w.writer), there = await w.session(w.lineGenesis, createLogIdentity())
    await w.release('1.1.0', notes(1, '!'), { stateSchemaVersion: '1', builtins: { 'chronolog:more': 'more' } })
    a.hearFrom(there)
    await until(async () => { await w.line.sync(); await there.sync(); await a.sync(); return a.followedReleases()[0]!.waits }, { seq: 1, needs: ['builtin chronolog:more'] })
    expect(a.followedReleases()[0]!.line.seq).toBe(0)
  }, 90_000)

  it('says that what runs was taken back, and why, and never puts in what was', async () => {
    const w = await world(), a = await w.session(w.genesis, w.writer)
    await w.release('1.1.0', notes(1, '!'), { stateSchemaVersion: '1' })
    await w.hears(a, 1)
    await syncing(w.line, w.channel.yank({ stream: RELEASE_STREAMS.dev, key: KEY, reason: 'It loses notes.' }))
    await until(() => w.channel.sign(), true)
    await w.hears(a, 2)
    await w.write(a, 'one')
    expect([a.topic('notes'), a.followedReleases()]).toMatchObject([{ notes: ['one!'] }, [{ withdrawn: 'It loses notes.', line: { seq: 2 } }]])
    await w.release('1.2.0', notes(1, '?'), { stateSchemaVersion: '1' })
    await w.hears(a, 3)
    expect(a.followedReleases()[0]!.withdrawn).toBe(null)
    // Taken back before it came here: nothing to say of it, and nothing to put in
    await w.release('1.3.0', notes(1, '#'), { stateSchemaVersion: '1' })
    await syncing(w.line, w.channel.yank({ stream: RELEASE_STREAMS.dev, key: KEY }))
    await until(() => w.channel.sign(), true)
    const there = await w.session(w.lineGenesis, createLogIdentity())
    a.hearFrom(there)
    for (let i = 0; i < 40; i++) { await w.line.sync(); await there.sync(); await a.sync(); await new Promise(r => setTimeout(r, 100)) }
    expect(a.followedReleases()).toMatchObject([{ withdrawn: null, line: { seq: 3 } }])
  }, 120_000)

  it('converts a large state', async () => {
    const w = await world(), a = await w.session(w.genesis, w.writer), long = 'x'.repeat(30_000)
    for (let i = 0; i < 20; i++) await w.write(a, long + i)
    await w.release('2.0.0', notes(2), await w.converts(['1'], 2))
    await w.hears(a, 1)
    expect([a.followedReleases()[0]!.refused, (a.topic('notes') as { notes: string[] }).notes.length]).toEqual([null, 20])
  }, 180_000)

  it('comes to the same whether a device was there for every release or comes after all of them', async () => {
    let state = 7
    const next = (n: number): number => { state = (state * 1_103_515_245 + 12_345) % 2_147_483_648; return state % n }
    for (let round = 0; round < 3; round++) {
      const w = await world(), a = await w.session(w.genesis, w.writer)
      await w.write(a, 'one')
      const said: string[] = []
      for (let seq = 1, form = 1; seq <= 7; seq++) {
        // The next form or the same, with a converter or without, one that fails or not
        const to = form + next(2), from = [...Array(to).keys()].map(String).slice(1), how = next(3)
        const more = to === form && how === 0 ? { stateSchemaVersion: String(to) } : await w.converts([...from, ...to === form ? [] : [String(form)]].filter((v, i, all) => all.indexOf(v) === i), to, how === 1 ? "throw new Error('no')" : '')
        await w.release(`1.0.${seq}`, notes(to, `.${seq}`), more)
        await w.hears(a, seq)
        said.push(`${form}>${to}/${how}`)
        form = to
      }
      const late = await w.session(w.genesis, w.reader)
      expect([said, late.topic('notes'), late.followedReleases()[0]!.refused]).toEqual([said, a.topic('notes'), a.followedReleases()[0]!.refused])
      await w.write(a, 'end')
      await late.sync()
      expect(late.topic('notes')).toEqual(a.topic('notes'))
    }
  }, 600_000)
})
