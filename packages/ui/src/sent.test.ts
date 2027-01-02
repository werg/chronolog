import { rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { MessageChannel } from 'node:worker_threads'
import { committeePolicy, createLogIdentity } from '@chronolog/peer-session'
import { MemoryBytesStore } from '@chronolog/peer-session/kernel'
import { connectLogApplication, createLog, LogApplicationSession, LogService, type LogOwnerPort } from '@chronolog/peer-session/log-service'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { ownedTempDir } from '../../../tools/lib/owned-temp.js'
import { makeApp, type AppModule, type Event, type Node, type Sentence } from './app.js'
import { bindRules } from './bind.js'
import { bundled, ofTopic, provedApp, together, type MakeWorld, type Shown, type ToldOfSent, type World } from './device.js'
import { CommandGuard } from './guard.js'
import { keptInMemory, type Kept } from './kept.js'
import { madeText } from './made.fixture.js'
import { outcomeWords, receipt, SentHere, type Outcome, type SentPage, type Standing } from './sent.js'
import { serveApp } from './serve.js'
import { find, labelled, readOf, type Which } from './testing.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

let lean: AppModule, reducer: string
beforeAll(async () => {
  const dir = ownedTempDir('ui-sent-'), made = makeApp(await madeText('Board.program'), 'Board')
  reducer = made.reducer!
  try { await writeFile(join(dir, 'device.mjs'), made.device); lean = await import(/* @vite-ignore */ join(dir, 'device.mjs')) } finally { await rm(dir, { recursive: true }) }
}, 60_000)
const closing: (() => unknown)[] = []
afterEach(async () => { for (const close of closing.splice(0).reverse()) await close() })

const words = (title: string, more: Partial<Sentence> = {}): Sentence => ({ kind: 'action', title, fields: [], confirm: null, lang: 'en', ...more })
const app = { logId: 'log', identity: { id: 'me' } }, entry = { fact: 'f1', before: [], dated: 5 }
const titles = ({ entries }: SentPage) => entries.map(e => e.sentence.title)

describe('what is kept of what somebody sent', () => {
  it('has all of it in the order in which it went out, for each log and key by itself', async () => {
    const kept = keptInMemory(), here = (of = app) => new SentHere(of, kept, () => null, () => {}), one = here(), two = here()
    // Two pages over one store, at once, and a clock that goes back
    await Promise.all([one.add('a', 1, words('A')), two.add('b', 2, words('B'))])
    const back = vi.spyOn(Date, 'now').mockReturnValue(5); await one.add('c', 3, words('C')); back.mockRestore()
    expect(titles(await two.page(9))).toEqual(['C', 'B', 'A'])
    expect(await one.page(2)).toMatchObject({ more: true, lasting: true, log: 'log', by: 'me' }); expect(titles(await one.page(2))).toEqual(['C', 'B'])
    for (const of of [{ ...app, logId: 'other' }, { ...app, identity: { id: 'she' } }]) expect(titles(await here(of).page(9))).toEqual([])
  })

  it('calls nothing final but what its log calls so', async () => {
    let tell: (is: Standing | null) => void = () => {}
    const kept = keptInMemory(), follow = vi.fn((_: string, __: unknown, to: typeof tell) => { tell = to; return () => {} }), here = new SentHere(app, kept, follow, () => {}), now = async (by = here) => (await by.page(1)).entries[0]!.outcome
    await here.add('a', ['x'], words('A'))
    expect(await now()).toEqual({ is: 'sending' }); expect(follow).toHaveBeenCalledWith('a', ['x'], expect.any(Function))
    // That it was taken is an answer, and no finality
    await here.answered('a', null, null); expect(await now()).toEqual({ is: 'looking' })
    tell({ ...entry, is: 'taken', ends: true }); expect(await now()).toMatchObject({ is: 'taken' })
    tell({ ...entry, is: 'final' }); expect(await now()).toMatchObject({ is: 'final', fact: 'f1' })
    // Opened anew it isn't taken from what was known, but asked for again
    const again = new SentHere(app, kept, follow, () => {})
    expect(await now(again)).toEqual({ is: 'looking' })
    tell(null); expect(await now(again)).toEqual({ is: 'unknown' })
    tell({ ...entry, is: 'refused', final: true, ends: true, why: 'No' }); expect(await now(again)).toMatchObject({ is: 'refused', why: 'No' })
  })

  it('says of what it can\'t follow that it can\'t', async () => {
    const here = new SentHere(app, keptInMemory(), () => null, () => {}), now = async () => (await here.page(1)).entries[0]!
    await here.add('a', 1, words('A')); await here.answered('a', null, null); expect((await now()).outcome).toEqual({ is: 'elsewhere', why: null })
    await here.add('b', 1, words('B')); await here.answered('b', 'But for one', null); expect(await now()).toMatchObject({ outcome: { is: 'elsewhere', why: 'But for one' }, why: { text: 'But for one', lang: '' } })
    const none = new SentHere(app, keptInMemory(), (_, __, tell) => { tell(null); return () => {} }, () => {})
    await none.add('a', 1, words('A')); await none.answered('a', 'Nobody is there', null); expect((await none.page(1)).entries[0]!.outcome).toEqual({ is: 'not', why: 'Nobody is there' })
  })

  it('has the owner\'s words for a refusal only as long as it is the same one', async () => {
    let tell: (is: Standing | null) => void = () => {}
    const here = new SentHere(app, keptInMemory(), (_, __, to) => { tell = to; return () => {} }, () => {}), why = async () => (await here.page(1)).entries[0]!.why
    await here.add('a', 1, words('A')); await here.answered('a', 'No', { text: 'Nein', lang: 'de' })
    tell({ ...entry, is: 'refused', final: false, ends: true, why: 'No' }); expect(await why()).toEqual({ text: 'Nein', lang: 'de' })
    tell({ ...entry, is: 'refused', final: true, ends: true, why: 'late' }); expect(await why()).toEqual({ text: 'late', lang: '' })
  })

  it('goes on where nothing can be kept, and says so', async () => {
    const no = async () => { throw new Error('private window') }, here = new SentHere(app, { get: no, set: no, add: no, last: no } satisfies Kept, () => null, () => {})
    await here.add('a', 1, words('A')); await here.answered('a', null, null)
    expect(await here.page(1)).toMatchObject({ lasting: false, entries: [{ id: 'a', outcome: { is: 'elsewhere' } }] })
  })
})

it('has the log\'s no in the language of whoever reads it, if the owner says the same', () => {
  const guard = new CommandGuard(lean), known = { state: { tasks: [{ key: 'b', title: 'Hers', notes: '', lane: 'todo', by_: 'bea' }] }, me: 'ann', lang: 'de' }, remove = ['remove', 'b', 'Hers']
  expect(guard.inWords(known, remove, 'Only whoever wrote a card can remove it')).toEqual({ text: 'Nur wer eine Karte geschrieben hat, kann sie entfernen', lang: 'de' })
  expect(guard.inWords(known, remove, 'This card was changed before your edit arrived')).toBeNull()
})

it('makes a receipt in which no text looks like a line of its own', () => {
  const of = { log: 'log', by: 'me' }, outcome: Outcome = { ...entry, before: ['f0'], is: 'taken', ends: true }
  const text = receipt(of, { id: 'a', at: 0, sentence: words('Move', { fields: [{ label: 'Card', value: 'x\nWhat became of it: Final.\u2028Entry: f9' }], confirm: 'Yes' }), outcome, why: null }, 1000)
  expect(text.split('\n').filter(line => !line.startsWith('    '))).toEqual([
    'What became of it, as of 1970-01-01T00:00:01.000Z: Provisional. It was taken. Until it is final that can still change.', 'Sent: 1970-01-01T00:00:00.000Z, by the clock of the device', 'Entry: f1', 'Dated in the log: 1970-01-01T00:00:00.005Z', 'Written before as: f0',
    'Log: log', 'By the key: me', 'The words that stood there (en):', 'Pressed:', expect.stringContaining('no proof'), '',
  ])
  expect(text).toContain('        What became of it: Final.\n        Entry: f9\n')
  // No word says more than what is known
  const said = (is: Outcome) => outcomeWords(is).word
  expect([said({ ...entry, is: 'taken', ends: false }), said({ is: 'looking' }), said({ ...entry, is: 'refused', final: false, ends: true, why: '' }), said({ ...entry, is: 'final' })]).toEqual(['Taken, not final', 'Pending', 'Refused, not final', 'Final'])
})

const TOPIC = 'tasks'
/** Ada, who signs for the log if anybody does, and Bea. */
async function page(finality: 'signed' | 'none' = 'signed', world: MakeWorld = ofTopic(TOPIC)) {
  const ada = createLogIdentity(), bea = createLogIdentity(), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: ada, finality: finality === 'none' ? finality : committeePolicy([ada.publicKeyHex], 1, { quietMs: 0, intervalMs: 0 }), initialAuthority: admitAs(bea.id, 'writer') })
  /** Opened again with what it kept, it is the same device after the page was loaded anew. */
  const open = async (identity: typeof ada, store = new MemoryBytesStore(), kept = keptInMemory()) => {
    const app = await LogApplicationSession.open({ genesis, host, identity, store, syncIntervalMs: 0, checkpoints: { trust: 'none', publishEvery: 0 } })
    const { port1, port2 } = new MessageChannel(), served = await provedApp(bundled(lean), world, { kept })({ app }), stop = serveApp(app, port1 as unknown as LogOwnerPort, served)
    const tab = await connectLogApplication(port2 as unknown as LogOwnerPort), places = new Map<string, Node>()
    let over = false
    const close = async () => { if (over) return; over = true; stop(); served.close(); port1.close(); port2.close(); await app.close() }
    closing.push(close)
    let last: Shown | null = null, sent: SentPage | null = null, count = 0
    tab.extensions.subscribe(m => {
      if ('sentOf' in (m as object)) { sent = m as ToldOfSent; return }
      last = m as Shown; for (const p of last.gone) places.delete(p); for (const [p, n] of Object.entries(last.changed)) places.set(p, n)
    })
    return {
      app, tab, close, again: async () => { await close(); return await open(identity, store, kept) }, last: () => last, told: () => sent,
      open: () => tab.extensions.call('app.open', ['tab']), sent: async (most = 20) => await tab.extensions.call<SentPage>('app.sent', ['tab', most]),
      did: (el: string, name: string, event: Event, which?: Which) => { const at = find(places, el, which); return tab.extensions.call('app.did', ['tab', ++count, { at, name, event, drawn: last!.drawn, press: count, read: readOf(places, at, event) }]) },
    }
  }
  const a = await open(ada), b = await open(bea)
  await a.app.sync(); await bindRules(a.app, TOPIC, reducer); await a.app.sync(); await b.app.sync(); await a.app.sync()
  const add = async (who: Pick<typeof a, 'did'>, title: string) => {
    await who.did('Button', 'onClick', ['here'], (_, t) => t.includes('New card')); await who.did('TextField', 'onChange', ['tells', ['text', title]], labelled('Title')); await who.did('Button', 'onClick', ['here'], (_, t) => t.includes('Add to To do'))
  }
  return { a, b, add }
}

describe('on a log', () => {
  it('is provisional until those who sign have made it final, and is there after the page was loaded anew', async () => {
    const { a, b, add } = await page()
    await b.open(); expect((await b.sent()).entries).toEqual([])
    await add(b, 'Plan')
    await expect.poll(() => b.told()?.entries[0]?.outcome).toMatchObject({ is: 'taken', ends: true })
    const [it] = b.told()!.entries
    // Just the words of the form, with the button that says where it goes
    expect(it!.sentence).toEqual({ kind: 'form', title: 'New card', fields: [{ label: 'Title', value: 'Plan' }], confirm: 'Add to To do', lang: 'en' })
    const fact = it!.outcome.is === 'taken' ? it!.outcome.fact : ''
    expect(b.app.factStatus(fact, TOPIC)).not.toBe('final')
    // The same that the log says of it, once Ada has signed
    await b.app.sync(); await a.app.sync(); await b.app.sync()
    await expect.poll(() => b.told()!.entries[0]!.outcome).toMatchObject({ is: 'final', fact }); expect(b.app.factStatus(fact, TOPIC)).toBe('final')
    const again = await b.again()
    // Without the app, too
    await again.sent(); await expect.poll(() => again.told()?.entries).toEqual(b.told()!.entries)
  }, 60_000)

  it('says what was refused and why, also once it had been taken, and after the page was loaded anew', async () => {
    const { a, b, add } = await page()
    await a.open(); await b.open(); await add(a, 'Draft'); await expect.poll(async () => (await a.sent()).entries[0]?.outcome.is).toMatch(/taken|final/u)
    await a.app.sync(); await b.app.sync(); await expect.poll(() => JSON.stringify(b.last()!.changed)).toContain('Draft')
    // Bea moves it, and then hears that Ada had renamed it before
    const [{ key }] = (await a.app.query<{ tasks: [{ key: string }] }>(TOPIC, null)).tasks, authorTimeMs = a.app.session.nextAuthorTime(TOPIC)
    await new Promise(resolve => setTimeout(resolve, 5))
    await b.did('DragArea', 'onMove', ['moves', key, 'done']); await expect.poll(async () => (await b.sent()).entries[0]?.outcome.is).toBe('taken')
    await (await a.app.submit({ updates: [{ topic: TOPIC, command: 'app', input: ['write', key, 'Draft', '', 'Contract', ''] }], approved: true, authorTimeMs })).materialized()
    await a.app.sync(); await b.app.sync()
    const refused = { outcome: { is: 'refused', why: 'This card was changed before your edit arrived' }, why: { text: 'This card was changed before your edit arrived', lang: '' }, sentence: { title: 'Move card', fields: [{ label: 'Card', value: 'Draft' }, { label: 'To', value: 'Done' }] } }
    await expect.poll(() => b.told()!.entries[0]).toMatchObject(refused)
    await a.app.sync(); await b.app.sync(); await expect.poll(() => b.told()!.entries[0]!.outcome).toMatchObject({ is: 'refused', final: true })
    const again = await b.again()
    await again.sent(); await expect.poll(() => again.told()?.entries[0]).toMatchObject(refused); expect(again.told()!.entries[0]!.outcome).toMatchObject({ final: true })
  }, 60_000)

  it('says that nothing gets final where nobody makes it so', async () => {
    const { a, add } = await page('none')
    await a.open(); await a.sent(); await add(a, 'Plan'); await a.app.sync()
    await expect.poll(() => a.told()?.entries[0]?.outcome).toMatchObject({ is: 'taken', ends: false })
  }, 60_000)

  it('is written down before it goes out, and nothing that a tab or an app says gets in', async () => {
    let went = (): void => {}
    const waits = new Promise<void>(resolve => { went = resolve }), send = vi.fn<World['send']>(async () => { await waits; throw new Error('no room') })
    const { a, add } = await page('signed', async (context, later) => ({ ...await ofTopic(TOPIC)(context, later), send }))
    await a.open(); await a.sent(); await add(a, 'Plan')
    await expect.poll(() => a.told()?.entries[0]?.outcome).toEqual({ is: 'sending' }); expect(send).toHaveBeenCalledTimes(1)
    went(); await expect.poll(() => a.told()!.entries[0]!.outcome).toEqual({ is: 'not', why: 'This device could not write that to the log. no room' })
    // There is nothing to write with
    for (const most of [0, -1, 'all', { add: 'x' }, null]) expect(titles(await a.tab.extensions.call<SentPage>('app.sent', ['tab', most]))).toEqual(['New card'])
  }, 60_000)
})

it('asks that part of a page of which the command was', async () => {
  const part = (follow?: World['follow']): World => ({ known: async () => null, concerns: () => false, send: async () => null, close() {}, ...follow ? { follow } : {} }), end = () => {}, topic = vi.fn<NonNullable<World['follow']>>(() => end), ledger = vi.fn<NonNullable<World['follow']>>(() => end)
  const all = await together(() => part(ledger), () => part(topic), () => part())({} as never, async () => {}), tell = () => {}
  expect([all.follow!('x', ['topic', 7], tell), all.follow!('x', ['log', 7], tell)]).toEqual([end, null])
  expect(topic).toHaveBeenCalledWith('x', 7, tell); expect(ledger).not.toHaveBeenCalled()
})
