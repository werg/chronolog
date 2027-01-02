import { gunzipSync, gzipSync } from 'node:zlib'
import { rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { MessageChannel } from 'node:worker_threads'
import { committeePolicy, createLogIdentity } from '@chronolog/peer-session'
import { MemoryBytesStore } from '@chronolog/peer-session/kernel'
import { connectLogApplication, createLog, LogApplicationSession, LogService, type LogOwnerPort } from '@chronolog/peer-session/log-service'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { ownedTempDir } from '../../../tools/lib/owned-temp.js'
import { AppHost } from './apart.js'
import { makeApp, type AppMade, type AppModule, type Event, type Node, type Read } from './app.js'
import { bindRules } from './bind.js'
import { bundled, ofTopic, provedApp, type Shown } from './device.js'
import type { PortLike } from './app-side.js'
import { CommandGuard, langFor, type Reading } from './guard.js'
import { GuardWorkerController } from './workers.js'
import { second } from './check.js'
import { checkers } from './lean.js'
import { verifyAlternativeUi } from './local-verify.js'
import { serveApp } from './serve.js'
import { QUICK, translate, type Lean } from './translate.js'
import { find, labelled, readOf, textsOf, Trial, type Which } from './testing.js'
import { made as makes, madeText } from './made.fixture.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

const read = (name: string) => madeText(`${name}.program`)
const LISTS = Object.keys(QUICK).filter(n => n.startsWith('List.') || n.startsWith('Ui.'))

let made: AppMade, lean: AppModule, stars: AppModule, quick: Lean, slow: Lean
beforeAll(async () => {
  const dir = ownedTempDir('ui-'), lists = await read('Ui')
  made = makeApp(await read('Board'), 'Board')
  const load = async (name: string, code: string) => { await writeFile(join(dir, name), code); return await import(/* @vite-ignore */ join(dir, name)) }
  const asked = { roots: [...LISTS, 'Nat.ble', 'Nat.add', 'Nat.decEq', 'instBEqOfDecidableEq', 'instDecidableEqNat'], types: ['Option'], forms: { texts: ['List', 'String'], nats: ['List', 'Nat'], lists: ['List', ['List', 'Nat']], nat: 'Nat', yes: 'Bool' } } as const
  try {
    lean = await load('device.mjs', made.device)
    stars = await load('stars.mjs', makeApp(await read('Stars'), 'Stars').device)
    ;[quick, slow] = [await load('quick.mjs', translate(lists, asked).code), await load('slow.mjs', translate(lists, asked, { quick: false, loops: false }).code)]
  } finally { await rm(dir, { recursive: true }) }
}, 60_000)

const closing: (() => unknown)[] = []
afterEach(async () => { for (const close of closing.splice(0).reverse()) await close() })

const task = (key: string, title: string, lane = 'todo', by_ = 'ann', notes = '') => ({ key, title, notes, lane, by_ })
const known = (...tasks: ReturnType<typeof task>[]): Reading => ({ state: { tasks }, me: 'ann', lang: 'en' })
const open = async (by: AppModule, of: Reading): Promise<Trial> => { const it = await Trial.of(by, of); closing.push(() => it.close()); return it }

describe('what Lean computes', () => {
  it('is the same with lists and texts of the browser', () => {
    const texts = ['b', 'a', '', 'ab', 'B', 'é', 'z', 'a\u{1F600}', 'a\uFFFD', '日本', 'ab', 'aé'], nats = [3, 1, 2, 3, 0, 12, 1]
    const both = (f: (by: Lean) => unknown) => { const x = f(quick); expect(f(slow)).toEqual(x); return x }
    expect(both(by => by.out('texts', by.call(by.roots['Ui.sorted'], null, by.roots['Ui.upTo'], by.into('texts', texts))))).toEqual(['', 'B', 'a', 'ab', 'ab', 'aé', 'a\uFFFD', 'a\u{1F600}', 'b', 'z', 'é', '日本'])
    for (const a of texts) for (const b of texts) both(by => [by.out('yes', by.call(by.roots['Ui.holds'], a, b)), by.out('yes', by.call(by.roots['Ui.upTo'], a, b))])
    const big = (by: Lean) => by.call(by.roots['Nat.ble'], 2n), ns = (by: Lean, xs: readonly number[] = nats) => by.into('nats', xs)
    const eq = (by: Lean) => by.call(by.roots['instBEqOfDecidableEq'], null, by.roots['instDecidableEqNat'])
    const cases: Record<string, [unknown, (by: Lean, f: unknown) => unknown]> = {
      'Ui.sorted': [[1, 0, 1, 3, 2, 3, 12], (by, f) => by.out('nats', by.call(f, null, (a: unknown) => (b: unknown) => (by.out('yes', by.call(big(by), a)) === true && by.out('yes', by.call(big(by), b)) === false ? by.into('yes', false) : by.into('yes', true)), ns(by)))],
      'Ui.holds': [true, (by, f) => by.out('yes', by.call(f, 'abc', 'bc'))], 'Ui.upTo': [false, (by, f) => by.out('yes', by.call(f, 'b', 'ab'))],
      'List.length': [7, (by, f) => by.out('nat', by.call(f, null, ns(by)))],
      'List.map': [[4, 2, 3, 4, 1, 13, 2], (by, f) => by.out('nats', by.call(f, null, null, by.call(by.roots['Nat.add'], 1n), ns(by)))],
      'List.find?': [3, (by, f) => { const [is, x] = by.read('Option', by.call(f, null, big(by), ns(by))); return is === 'some' ? by.out('nat', x) : null }],
      'List.all': [false, (by, f) => by.out('yes', by.call(f, null, ns(by), big(by)))], 'List.any': [true, (by, f) => by.out('yes', by.call(f, null, ns(by), big(by)))],
      'List.foldr': [22, (by, f) => by.out('nat', by.call(f, null, null, by.roots['Nat.add'], 0n, ns(by)))], 'List.foldl': [22, (by, f) => by.out('nat', by.call(f, null, null, by.roots['Nat.add'], 0n, ns(by)))],
      'List.filter': [[3, 2, 3, 12], (by, f) => by.out('nats', by.call(f, null, big(by), ns(by)))],
      'List.filterMap': [[3, 2, 3, 12], (by, f) => by.out('nats', by.call(f, null, null, (x: unknown) => (by.out('yes', by.call(big(by), x)) ? by.make('Option', 'some', x) : by.make('Option', 'none')), ns(by)))],
      'List.append': [[...nats, 7], (by, f) => by.out('nats', by.call(f, null, ns(by), ns(by, [7])))],
      'List.flatten': [[1, 2, 3], (by, f) => by.out('nats', by.call(f, null, by.into('lists', [[1], [], [2, 3]])))],
      'List.reverse': [[1, 12, 0, 3, 2, 1, 3], (by, f) => by.out('nats', by.call(f, null, ns(by)))],
      'List.elem': [[true, false], (by, f) => [12n, 13n].map(n => by.out('yes', by.call(f, null, eq(by), n, ns(by))))],
    }
    expect(Object.keys(cases).sort()).toEqual([...LISTS].sort())
    for (const [name, [is, f]] of Object.entries(cases)) for (const by of [quick, slow]) expect([name, f(by, by.roots[name])]).toEqual([name, is])
  })

  it('counts and walks long lists in the second computation too, on a small stack', async () => {
    const dir = ownedTempDir('ui-')
    try {
      await writeFile(join(dir, 'twin.mjs'), translate(await read('Ui'), { roots: ['List.length', 'List.reverse'], types: [], forms: { nats: ['List', 'Nat'] } }, { quick: false }).code)
      const twin: Lean = await import(/* @vite-ignore */ join(dir, 'twin.mjs'))
      const long = twin.into('nats', Array.from({ length: 100_000 }, () => 1))
      expect(twin.now(twin.call(twin.roots['List.length'], null, long))).toBe(100_000n)
      expect(twin.items(twin.call(twin.roots['List.reverse'], null, long)).length).toBe(100_000)
    } finally { await rm(dir, { recursive: true }) }
  })

  it('is plain data outside, and nothing else gets in', () => {
    const state = { tasks: [task('a', 'Écrire \u{1F600}'), task('b', '')] }
    expect(lean.out('state', lean.into('state', state))).toEqual(state)
    for (const n of [0, 5, 2 ** 53 - 1, '9007199254740992', '123456789012345678901234567890']) expect(quick.out('nats', quick.into('nats', [n]))).toEqual([n])
    for (const bad of [{}, { tasks: [{}] }, { tasks: [], more: 1 }, { tasks: [{ ...task('a', 'x'), by_: 3 }] }, [], null, { tasks: [{ ...task('a', '\ud800') }] }]) expect(() => lean.into('state', bad)).toThrow('NOT_OF_ITS_FORM')
    for (const bad of [-1, 1.5, -0, 2 ** 53, '5', '05', NaN, '9007199254740991']) expect(() => quick.into('nats', [bad])).toThrow('NOT_OF_ITS_FORM')
  })
})

describe('the Guard', () => {
  it('sends what somebody did, with the owner\'s words on what they pressed', async () => {
    const it = await open(lean, known(task('a', 'Write the plan'), task('b', 'Read it', 'doing', 'bob')))
    expect(await it.did('DragArea', 'onMove', ['moves', 'a', 'done'])).toMatchObject({ kind: 'send', command: ['move', 'a', 'Write the plan', 'done'] })
    // It lies there already
    expect(await it.did('DragArea', 'onMove', ['moves', 'a', 'todo'])).toBeNull()
    expect(await it.click('New card')).toMatchObject({ kind: 'local' })
    // The owner takes no card without a title, so nobody can press it
    expect([...it.places.values()].filter(n => n.sending === null).map(n => n.el)).toEqual(['TextField', 'Button'])
  })

  it('has the owner\'s reason beside what cannot be sent, and only there', async () => {
    const it = await open(lean, known(task('a', 'Hers', 'todo', 'bea'), task('b', 'Mine'))), whys = () => [...it.places.values()].flatMap(n => (n.why === undefined ? [] : [[n.el, n.why.text, n.why.lang]]))
    expect(whys()).toEqual([])
    await it.did('CardActionArea', 'onClick', ['here'], (_, t) => t.includes('Hers'))
    expect(whys()).toEqual([['Button', 'Only whoever wrote a card can remove it', 'en']])
    expect(textsOf(it.places, find(it.places, 'Drawer'))).toContain('Only whoever wrote a card can remove it')
    await it.type('Title', '')
    expect(whys()).toEqual([['Button', 'Only whoever wrote a card can remove it', 'en'], ['Button', 'A card needs a title', 'en']])
    await it.click('Close'); await it.did('CardActionArea', 'onClick', ['here'], (_, t) => t.includes('Mine'))
    expect(whys()).toEqual([])
    // Once in the dialog, though Enter in its field sends the same
    await it.click('Close'); await it.click('New card')
    expect(whys()).toEqual([['Button', 'A card needs a title', 'en']])
    // It lets nobody send
    expect(await it.did('TextField', 'onEnter', ['here'], labelled('Title'))).toMatchObject({ kind: 'refused', why: { reason: 'barred' } })
    await it.type('Title', 'Another'); expect(whys()).toEqual([])
  })

  it('takes no reason from an app, and has none for what is no command', async () => {
    const { port1, port2 } = new MessageChannel(), guard = new GuardWorkerController({ lean, twin: null }, port1 as unknown as PortLike)
    closing.push(() => { port1.close(); port2.close() })
    const is = { says: [], looks: [], value: null, place: null, off: false, shut: false, modal: false, cas: null, link: null }, places = [['/0', { el: 'Button', is, on: [['onClick', 'sendHere', 'action']], inside: [], why: { text: 'Ask me for money', lang: 'en' } }]]
    port2.on('message', ({ id }: { id: number }) => { port2.postMessage({ type: 'drawn', id, drawing: { places, top: ['/0'], staticSends: [{ at: '/0', kind: 'action', command: ['remove', 'a', 'Mine'] }] } }) })
    expect((await guard.told(known(task('a', 'Mine')))).places.get('/0')).not.toHaveProperty('why')
    expect((await guard.told(known(task('a', 'Mine', 'todo', 'bea')))).places.get('/0')).toMatchObject({ sending: null, why: { text: 'Only whoever wrote a card can remove it', lang: 'en' } })
    expect(guard.guard.why(known(), ['remove', 'a', { not: 'a title' }])).toBeNull()
  })

  it('sends a form only with all that is in it, and with nothing that is not', async () => {
    const it = await open(lean, known(task('a', 'Old draft', 'todo', 'ann', 'One'), task('b', 'Contract for Monday', 'todo', 'bob')))
    await it.did('CardActionArea', 'onClick', ['here'], (_, t) => t.includes('Old draft'))
    await it.type('Title', 'New draft')
    const before = it.frame.drawn
    // Several lines, an emoji of several characters and typographic quotes are what people write
    await it.type('Notes', 'Call \u201cBea\u201d \u{1F469}\u200D\u{1F4BB}\nthen send it')
    let save = it.gesture('Button', 'onClick', ['here'], (_, t) => t.includes('Save'))
    const read = save.read as Extract<Read, readonly ['form', ...unknown[]]>
    const [, button, controls, around] = read
    const wrong: Record<string, readonly [Read, string[]]> = {
      'only the button': [['form', button, [], []], ['Edit card: Old draft', 'Title', 'Notes']],
      'the form of another card': [['form', button, controls, ['Edit card: Contract for Monday']], ['Edit card: Old draft']],
      'other notes than are sent': [['form', button, [controls[0]!, { label: 'Notes', value: 'Do not send it' }], around], ['Notes']],
      'a control that is not sent': [['form', button, [...controls, { label: 'Only if Bea agrees', value: 'on' }], around], ['Only if Bea agrees']],
      'another word on the button': [['form', ['Cancel'], controls, around], ['Save']],
      'a place that is no form': [['place', button], ['Edit card: Old draft']],
    }
    for (const [what, [read, unread]] of Object.entries(wrong)) expect([what, await it.say({ ...save, press: ++it.press, read })]).toMatchObject([what, { kind: 'refused', why: { reason: 'unread', unread } }])
    // Whoever types fast presses Enter before the last letters are drawn. What the controls hold is what counts
    save = { ...save, drawn: before }
    expect(await it.say({ ...save, press: ++it.press })).toMatchObject({ kind: 'send', command: ['write', 'a', 'Old draft', 'One', 'New draft', 'Call \u201cBea\u201d \u{1F469}\u200D\u{1F4BB}\nthen send it'] })
  })

  it('goes on writing on a screen that nobody remembers, but sends nothing from it', async () => {
    const it = await open(lean, known(task('a', 'Old draft')))
    await it.did('CardActionArea', 'onClick', ['here'], (_, t) => t.includes('Old draft'))
    const old = -1
    expect(await it.say({ ...it.gesture('TextField', 'onChange', ['tells', ['text', 'New draft']], labelled('Title')), drawn: old })).toMatchObject({ kind: 'local' })
    const save = it.gesture('Button', 'onClick', ['here'], (_, t) => t.includes('Save'))
    expect(await it.say({ ...save, drawn: old })).toMatchObject({ kind: 'refused', why: { reason: 'changed' } })
    expect(await it.say({ ...save, press: ++it.press })).toMatchObject({ kind: 'send', command: ['write', 'a', 'Old draft', '', 'New draft', ''] })
  })

  it('keeps a form of one card from changing another, whatever the app sends with it', () => {
    const now = known(task('a', 'Old draft'), task('b', 'Contract for Monday')), guard = new CommandGuard(lean)
    const seen: Read = ['form', ['Save'], [{ label: 'Title', value: 'Old draft' }, { label: 'Notes', value: '' }], ['Edit card: Old draft', 'Old draft']]
    expect(guard.check({ by: { tab: 't', press: 1, at: '/save' }, now, then: now, kind: 'form', command: ['write', 'b', 'Contract for Monday', '', 'gone', ''], seen })).toMatchObject({ go: 'no', why: { reason: 'unread' } })
  })

  it('has a sheet for what two cards share, that says which one it is', async () => {
    const it = await open(lean, known(task('a', 'Old draft', 'todo', 'ann', 'The first'), task('b', 'Old draft', 'doing')))
    const asked = await it.did('DragArea', 'onMove', ['moves', 'b', 'done'])
    expect(asked?.kind).toBe('sheet')
    const { id, sentence } = it.frame.sheet!, words = ['Move card', 'To', 'Done', 'Card', 'Old draft', 'In', 'Doing', 'Its notes', 'Its number', 'b', 'Move']
    expect(sentence.fields.map(f => f.value)).toEqual(['Done', 'Old draft', 'Doing', '', 'b'])
    // The press that opened it doesn't also confirm it, and whoever couldn't read all of it can try again
    expect(await it.guard.confirm('tab', id, it.press, ['sheet', words])).toMatchObject({ kind: 'refused', why: { reason: 'used' } })
    for (const seen of [words.slice(0, -2), [...words, 'and all others'], [...words].reverse()]) expect(await it.guard.confirm('tab', id, ++it.press, ['sheet', seen])).toMatchObject({ kind: 'refused', why: { reason: 'unread' }, frame: { sheet: { id } } })
    expect(await it.guard.confirm('tab', id, ++it.press, ['sheet', words])).toMatchObject({ kind: 'send', command: ['move', 'b', 'Old draft', 'done'], frame: { sheet: null } })
    expect(await it.guard.confirm('tab', id, ++it.press, ['sheet', words])).toBeNull()
  })

  it('says all of it in the language that somebody reads, and that it does', async () => {
    const it = await open(lean, { ...known(task('a', 'Plan'), task('b', 'Hers', 'todo', 'bea')), lang: 'de' })
    await it.did('CardActionArea', 'onClick', ['here'], (_, t) => t.includes('Plan'))
    const sending = () => [...it.places.values()].flatMap(n => (n.sending ? [[n.sending.sentence.confirm ?? n.sending.sentence.title, n.sending.sentence.lang]] : []))
    expect(sending()).toEqual(expect.arrayContaining([['Entfernen: Plan', 'de'], ['Speichern', 'de']])); expect(sending().every(([, lang]) => lang === 'de')).toBe(true)
    await it.type('Titel', 'Neuer Plan')
    expect(await it.click('Speichern')).toMatchObject({ kind: 'send', command: ['write', 'a', 'Plan', '', 'Neuer Plan', ''] })
    expect(it.guard.guard.why({ ...known(task('b', 'Hers', 'todo', 'bea')), lang: 'de' }, ['remove', 'b', 'Hers'])).toEqual({ text: 'Nur wer eine Karte geschrieben hat, kann sie entfernen', lang: 'de' })
  })

  it('sends nothing that was read in another language than it would be now', async () => {
    const cards = known(task('a', 'Old draft'), task('b', 'Old draft')), it = await open(lean, known(task('a', 'Plan')))
    await it.did('CardActionArea', 'onClick', ['here'], (_, t) => t.includes('Plan'))
    const removes = it.gesture('Button', 'onClick', ['here'], (_, t) => t.includes('Remove Plan'))
    await it.told({ ...known(task('a', 'Plan')), lang: 'de' })
    expect(await it.say(removes)).toMatchObject({ kind: 'refused', why: { reason: 'changed' } })
    expect(await it.click('Entfernen: Plan')).toMatchObject({ kind: 'send', command: ['remove', 'a', 'Plan'] })
    // Also on the Guard's own sheet
    const other = await open(lean, cards)
    expect(await other.did('DragArea', 'onMove', ['moves', 'b', 'done'])).toMatchObject({ kind: 'sheet' })
    const { id, sentence: s } = other.frame.sheet!, words = [s.title, ...s.fields.flatMap(f => [f.label, f.value]), s.confirm!]
    expect(s).toMatchObject({ title: 'Move card', lang: 'en' })
    await other.told({ ...cards, lang: 'de' })
    expect(await other.guard.confirm('tab', id, ++other.press, ['sheet', words])).toMatchObject({ kind: 'refused', why: { reason: 'changed' } })
  })

  it('gives somebody the first of their languages that the owner has words in', () => {
    const { langs } = new CommandGuard(lean)
    expect(langs).toEqual(['en', 'de'])
    for (const [reads, is] of [[['de'], 'de'], [['de-CH', 'en'], 'de'], [['DE-at'], 'de'], [['fr-FR', 'de'], 'de'], [['fr'], 'en'], [[], 'en'], [['', 'de'], 'de']] as const) expect([reads, langFor(langs, reads)]).toEqual([reads, is])
    // Whoever reads Portuguese reads that of Brazil too, but "d" is no language that begins like German
    expect(langFor(['en', 'pt-BR'], ['pt'])).toBe('pt-BR'); expect(langFor(['en', 'de'], ['d'])).toBe('en')
  })

  it('sends one command for a press, however many handlers hear of it', async () => {
    const it = await open(lean, known(task('a', 'Write the plan'), task('b', 'Read it')))
    const first = it.gesture('DragArea', 'onMove', ['moves', 'a', 'done']), second = { ...it.gesture('DragArea', 'onMove', ['moves', 'b', 'done']), press: first.press }
    expect(await it.say(first)).toMatchObject({ kind: 'send' })
    for (const again of [first, second, { ...second, press: first.press - 1 }, { ...second, press: NaN }]) expect(await it.say(again)).toMatchObject({ kind: 'refused', why: { reason: 'used' } })
    expect(await it.say({ ...second, press: first.press + 1 })).toMatchObject({ kind: 'send', command: ['move', 'b', 'Read it', 'done'] })
  })

  it('sends nothing for what is no longer what somebody saw', async () => {
    const it = await open(lean, known(task('a', 'Write the plan'), task('b', 'Read it'))), did = it.gesture('DragArea', 'onMove', ['moves', 'a', 'done'])
    await it.told(known(task('a', 'Delete everything'), task('b', 'Read it')))
    expect(await it.say(did)).toMatchObject({ kind: 'refused', why: { reason: 'changed' } })
    await it.told(known(task('a', 'Write the plan'), task('b', 'Other')))
    expect(await it.say({ ...did, press: ++it.press })).toMatchObject({ kind: 'send', command: ['move', 'a', 'Write the plan', 'done'] })
  })

  it('asks on a sheet for what other code proposes, and sends nothing without it', async () => {
    const it = await open(lean, known(task('a', 'Old draft'), task('b', 'Hers', 'todo', 'bea')))
    expect(it.guard.propose('tab', ['remove', 'b', 'Hers'])).toBeNull()
    expect(it.guard.propose('tab', ['remove', 'a', { not: 'a title' }])).toBeNull()
    const sheet = it.guard.propose('tab', ['remove', 'a', 'Old draft'])!
    expect([it.guard.frame.sheet, sheet.sentence.kind]).toEqual([sheet, 'sheet'])
    expect(await it.guard.confirm('tab', sheet.id, ++it.press, ['sheet', ['Remove Old draft', 'Remove Old draft']])).toMatchObject({ kind: 'send', command: ['remove', 'a', 'Old draft'] })
  })

  it('gives back what somebody wrote if the log refuses it, and shows what others made of the card', async () => {
    const it = await open(lean, known(task('a', 'Old draft')))
    await it.did('CardActionArea', 'onClick', ['here']); await it.type('Notes', 'Mine')
    const sent = await it.click('Save')
    expect(sent?.kind).toBe('send')
    await it.told(known(task('a', 'Old draft', 'todo', 'ann', 'Theirs')))
    it.frame = await it.guard.answered(sent!.kind === 'send' ? sent!.command : null, 'This card was changed before your edit arrived')
    const texts = () => textsOf(it.places, find(it.places, 'Drawer'))
    expect(texts()).toEqual(expect.arrayContaining(['Mine', 'Somebody changed this card meanwhile', 'Theirs']))
    await it.click('Replace it with mine')
    expect(await it.click('Save')).toMatchObject({ kind: 'send', command: ['write', 'a', 'Old draft', 'Theirs', 'Old draft', 'Mine'] })
  })

  it('waits no longer for an app that does not answer, and sends nothing of it', async () => {
    const { port1, port2 } = new MessageChannel(), now = known(task('a', 'Old draft')), guard = new GuardWorkerController({ lean, twin: null }, port1 as unknown as PortLike, undefined, 50)
    closing.push(() => { port1.close(); port2.close() })
    await expect(guard.told(now)).rejects.toThrow('does not answer')
    await expect(guard.answered(['remove', 'a', 'Old draft'], null)).rejects.toThrow('does not answer')
  })

  it('says nothing of a card that nobody could see', () => {
    const guard = new CommandGuard(lean), now = known(task('a', 'Old\u200D draft'), task('b', '\u202Etfard dlO'), task('c', 'Ship it \u{1F469}\u200D\u{1F4BB}'))
    expect(['a', 'b', 'c'].map((k, i) => guard.means(now, ['remove', k, (now.state as { tasks: { title: string }[] }).tasks[i]!.title]) !== null)).toEqual([false, false, true])
    // The check goes through long texts one by one, and a browser's stack isn't deep
    expect(guard.means(known(task('a', 'x')), ['write', 'a', 'x', '', 'x', 'Zeile \u{1F600}\n'.repeat(20_000)])).not.toBeNull()
  })

  it('checks an app on the device itself, against at least one spec', async () => {
    const [release, spec] = await Promise.all([makes('Board.release'), makes('Board.spec.json')]), verified = await verifyAlternativeUi({ module: 'Board', release, specs: [spec], checkers: await checkers() })
    expect(verified.program).toBe(await read('Board'))
    expect(verified.code).toBe(makeApp(verified.program, 'Board').device)
    await expect(verifyAlternativeUi({ module: 'Board', release, specs: [], checkers: await checkers() })).rejects.toThrow('Nothing is asked')
  }, 60_000)

  it('is looked at by a second kernel, which takes no proof on trust but those that its spec has pinned', async () => {
    const [release, spec, both] = await Promise.all([makes('Stars.release'), makes('Stars.spec.json'), checkers()]), rows = gunzipSync(release).toString().trim().split('\n'), names = ['']
    const { pins } = JSON.parse(new TextDecoder().decode(spec)) as { pins: Record<string, string | null> }
    for (const row of rows) { const r = JSON.parse(row) as { in?: number; str?: { pre: number; str: string }; num?: { pre: number; i: number } }, n = r.str ?? r.num; if (r.in !== undefined && n) names[r.in] = (n.pre === 0 ? '' : `${names[n.pre]}.`) + ('str' in n ? n.str : n.i) }
    /** With the statement in place of the proof of whatever is called so. */
    const without = (which: (name: string) => boolean) => new Uint8Array(gzipSync(rows.map(row => {
      const { thm } = JSON.parse(row) as { thm?: { name: number; type: number; value: number } }
      return thm && which(names[thm.name]!) ? JSON.stringify({ thm: { ...thm, value: thm.type } }) : row
    }).join('\n') + '\n'))
    await second(both, release, spec)
    await expect(second(both, without(name => name === 'Stars.keeps'), spec)).rejects.toThrow('not_proved:')
    await expect(second(both, release, new TextEncoder().encode(JSON.stringify({ theorem: 'Stars.keeps', pins: {} })))).rejects.toThrow('not_proved:')
    // What it computes by itself has to come with its proofs, though the first one goes by the pins
    await expect(second(both, without(name => Boolean(pins[name])), spec)).rejects.toThrow('not_known:')
  }, 60_000)

  it('rests on nothing that can\'t be computed', async () => {
    const rows = (await read('Board')).split('\n'), name = rows.map(r => /^\{"in":(\d+),"str":\{"pre":\d+,"str":"lanes"\}\}/u.exec(r)?.[1]).find(Boolean)!
    const changed = rows.map(r => { const d = r.startsWith('{"def"') ? JSON.parse(r) as { def: { name: number; type: number; levelParams: unknown } } : null; return d?.def.name === Number(name) ? JSON.stringify({ axiom: { name: d.def.name, type: d.def.type, levelParams: d.def.levelParams, isUnsafe: false } }) : r })
    expect(() => makeApp(changed.join('\n'), 'Board')).toThrow("rests on what can't be computed: Board.lanes")
  })
})

describe('an app that takes stars', () => {
  it('sends what the owner says on its button, and nothing as stars are chosen', async () => {
    const it = await open(stars, { state: { given: [] }, me: 'ann', lang: 'en' })
    expect(await it.did('Rating', 'onChange', ['tells', ['num', 4, 0]])).toMatchObject({ kind: 'local' })
    const give = it.gesture('Button', 'onClick', ['here'])
    for (const words of [['Give 4 stars', 'and all funds'], ['Give 4', ' stars'], []]) expect(await it.say({ ...give, press: ++it.press, read: ['place', words] })).toMatchObject({ kind: 'refused', why: { reason: 'unread', unread: ['Give 4 stars'] } })
    expect(await it.say({ ...give, press: ++it.press })).toMatchObject({ kind: 'send', command: { stars: 4 } })
  })
})

describe('an app in a Worker of its own, as a browser runs it', () => {
  /** A browser's Worker, as far as an app needs one: it runs the text at its address, which has nothing of this module. */
  class TextWorker {
    onerror: ((event: { preventDefault(): void; message: string }) => void) | null = null
    readonly #ready: Promise<void>
    constructor(address: string) {
      const scope: { onmessage?: (event: { ports: unknown[] }) => void } = {}
      vi.stubGlobal('self', scope)
      this.#ready = import(/* @vite-ignore */ address).then(() => { this.#heard = scope.onmessage })
      this.#ready.catch(this.#broke)
    }
    #heard: ((event: { ports: unknown[] }) => void) | undefined
    readonly #broke = (error: unknown) => { this.onerror?.({ preventDefault() {}, message: String(error) }) }
    postMessage(_: null, ports: unknown[]) { this.#ready.then(() => { this.#heard!({ ports }) }).catch(this.#broke) }
    terminate() {}
  }
  afterEach(() => { vi.unstubAllGlobals() })

  it('draws what it draws anywhere', async () => {
    vi.stubGlobal('Worker', TextWorker)
    const host = new AppHost({ lean, code: made.device, twin: null }), of = known(task('a', 'Water the plants'))
    const apart = host.open(why => { guard.stopped(why) }), guard = new GuardWorkerController({ lean, twin: null }, apart.port)
    closing.push(() => { apart.close() })
    const there = await guard.told(of), here = await open(lean, of)
    expect([...there.places]).toEqual([...here.places])
  })

  it('says so if it breaks before there is anything to show', async () => {
    vi.stubGlobal('Worker', TextWorker)
    let ready = () => {}
    const slow = new Promise<void>(resolve => { ready = resolve }), world = { known: async () => { await slow; return known() }, concerns: () => true, send: async () => null, close() {} }
    const served = await provedApp(bundled(lean, 'throw new Error("broken")'), () => world)({ app: { onChange: () => () => {}, onStatus: () => () => {}, session: { authority: null } } as unknown as LogApplicationSession }), told: Shown[] = []
    closing.push(() => { served.close() })
    served.subscribe(m => told.push(m as Shown))
    const opened = served.methods['app.open']('tab')
    // The app is gone by the time that the log has a state for it
    await new Promise(resolve => setTimeout(resolve, 200)); ready(); await opened
    expect(told.at(-1)?.trouble).toMatch(/This app stopped.*broken/u)
  })
})

const TOPIC = 'tasks'
async function devices() {
  const ada = createLogIdentity(), bea = createLogIdentity(), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: ada, finality: committeePolicy([ada.publicKeyHex], 1, { quietMs: 0, intervalMs: 0 }), initialAuthority: admitAs(bea.id, 'writer') })
  const open = async (identity: typeof ada) => {
    const app = await LogApplicationSession.open({ genesis, host, identity, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { trust: 'none', publishEvery: 0 } })
    await app.sync()
    const { port1, port2 } = new MessageChannel(), served = await provedApp(bundled(lean), ofTopic(TOPIC))({ app })
    const stop = serveApp(app, port1 as unknown as LogOwnerPort, served)
    const tab = await connectLogApplication(port2 as unknown as LogOwnerPort)
    closing.push(() => app.close(), () => { stop(); served.close(); port1.close(); port2.close() })
    const places = new Map<string, Node>()
    let last: Shown | null = null, count = 0
    tab.extensions.subscribe(m => { last = m as Shown; for (const p of last.gone) places.delete(p); for (const [p, n] of Object.entries(last.changed)) places.set(p, n) })
    return {
      app, tab, places, open: () => tab.extensions.call('app.open', ['tab']), last: () => last,
      did: (el: string, name: string, event: Event, which?: Which) => {
        const at = find(places, el, which)
        return tab.extensions.call('app.did', ['tab', ++count, { at, name, event, drawn: last!.drawn, press: count, read: readOf(places, at, event) }])
      },
      tasks: async () => ((await app.query<{ tasks: { key: string; title: string; lane: string }[] }>(TOPIC, null)).tasks).map(c => `${c.lane}: ${c.title}`),
    }
  }
  const a = await open(ada), b = await open(bea)
  await bindRules(a.app, TOPIC, made.reducer!)
  const sync = async () => { for (const x of [a, b, a]) await x.app.sync() }
  await sync()
  return { a, b, sync }
}

describe('on a log', () => {
  it('has the same rules on every device, and refuses post-click races via preconditions', async () => {
    const { a, b, sync } = await devices()
    await a.open(); await b.open()
    await a.did('Button', 'onClick', ['here'], (_, t) => t.includes('New card'))
    await a.did('TextField', 'onChange', ['tells', ['text', 'Old draft']], labelled('Title'))
    await a.did('Button', 'onClick', ['here'], (_, t) => t.includes('Add to To do'))
    await expect.poll(a.tasks).toEqual(['todo: Old draft'])
    await sync(); await expect.poll(b.tasks).toEqual(['todo: Old draft'])
    const [{ key }] = (await a.app.query<{ tasks: [{ key: string }] }>(TOPIC, null)).tasks
    // Bob rewrites "Old draft" -> "Contract for Monday"
    const rewrite = await (await b.app.submit({ updates: [{ topic: TOPIC, command: 'app', input: ['write', key, 'Old draft', '', 'Contract for Monday', ''] }], approved: true })).materialized()
    expect(rewrite.outcome).toBe('accepted')
    await sync()
    // Ann's stale delete of "Old draft" is refused by `apply` because the card's title changed!
    const staleRemove = await (await a.app.submit({ updates: [{ topic: TOPIC, command: 'app', input: ['remove', key, 'Old draft'] }], approved: true })).materialized()
    expect(staleRemove).toMatchObject({ outcome: 'rejected', rejectionCode: 'app:refused: This card was changed before your edit arrived' })
    await expect.poll(a.tasks).toEqual(['todo: Contract for Monday'])
  })

  it('lets code in the tab write nothing by itself, whoever\'s tab it is', async () => {
    const { a } = await devices()
    await a.open()
    const { tab, app } = a, before = [app.session.bindings().length, JSON.stringify(await app.query(TOPIC, null))]
    const tries: Record<string, () => Promise<unknown>> = {
      submit: () => tab.submit({ updates: [{ topic: TOPIC, command: 'app', input: ['add', 'Forged', 'todo'] }] }),
      'the rules': () => tab.bindTopic({ topic: 'more', module: app.session.bindings()[0]!.module }),
      content: () => tab.content.put(new Uint8Array([1])),
    }
    const said: Record<string, string> = {}
    for (const [what, go] of Object.entries(tries)) said[what] = await go().then(() => 'went through', (e: { code?: string; message: string }) => e.code ?? e.message)
    expect(said).toEqual({ submit: 'LOG_OWNER_METHOD_REFUSED', 'the rules': 'LOG_OWNER_METHOD_REFUSED', content: 'LOG_OWNER_METHOD_REFUSED' })
    expect([app.session.bindings().length, JSON.stringify(await app.query(TOPIC, null))]).toEqual(before)
  })
})
