import { rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { MessageChannel } from 'node:worker_threads'
import { committeePolicy, createLogIdentity } from '@chronolog/peer-session'
import { MemoryBytesStore } from '@chronolog/peer-session/kernel'
import { connectLogApplication, createLog, LogApplicationSession, LogService, type LogOwnerPort } from '@chronolog/peer-session/log-service'
import { afterEach, beforeAll, expect, it } from 'vitest'
import { ownedTempDir } from '../../../tools/lib/owned-temp.js'
import { makeApp, type AppMade, type AppModule, type Event, type Node, type Sentence } from './app.js'
import { bindRules } from './bind.js'
import { bundled, provedApp, type PendingSheet, type Shown } from './device.js'
import { besideOwner, type Members } from './owner.js'
import { serveApp } from './serve.js'
import { find, labelled, readOf, textsOf, type Which } from './testing.js'
import { madeText } from './made.fixture.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

/** `lean/Tasks.lean`: the board, with its owner's acts under it. */
let made: AppMade, lean: AppModule
beforeAll(async () => {
  made = makeApp(await madeText('Tasks.program'), 'Tasks')
  const dir = ownedTempDir('tasks-')
  try { await writeFile(join(dir, 'tasks.mjs'), made.device); lean = await import(/* @vite-ignore */ join(dir, 'tasks.mjs')) as AppModule } finally { await rm(dir, { recursive: true }) }
}, 60_000)
const closing: (() => unknown)[] = []
afterEach(async () => { for (const close of closing.splice(0).reverse()) await close() })

const membersOf = (app: LogApplicationSession): Members => ({
  people: () => app.members().filter(m => m.principalHex !== app.identity.id).map(m => ({ who: m.principalHex, name: 'Bea', role: m.role === 'reader' ? 'reader' : 'writer' })),
  remove: who => app.removeDevice(who), setRole: async () => {}, invitations: () => [], invite: async () => ({ id: '', link: '' }), withdraw: async () => {},
})
async function page() {
  const ada = createLogIdentity(), bea = createLogIdentity(), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: ada, finality: committeePolicy([ada.publicKeyHex], 1, { quietMs: 0, intervalMs: 0 }), initialAuthority: admitAs(bea.id, 'writer') })
  const open = async (identity: typeof ada) => {
    const app = await LogApplicationSession.open({ genesis, host, identity, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { trust: 'none', publishEvery: 0 } })
    await app.sync()
    if (identity === ada) { await bindRules(app, 'board', made.reducer!); await app.sync() }
    const { port1, port2 } = new MessageChannel(), served = await provedApp(bundled(lean), besideOwner({ module: 'Tasks', topic: 'board', releases: 'app' }, membersOf(app)))({ app })
    const stop = serveApp(app, port1 as unknown as LogOwnerPort, served), tab = await connectLogApplication(port2 as unknown as LogOwnerPort), places = new Map<string, Node>()
    closing.push(() => app.close(), () => { stop(); served.close(); port1.close(); port2.close() })
    let drawn = 0, count = 0, sheet: PendingSheet | null = null, trouble = ''
    tab.extensions.subscribe(m => {
      const now = m as Shown
      for (const at of now.gone) places.delete(at)
      for (const [at, node] of Object.entries(now.changed)) places.set(at, node)
      drawn = now.drawn; sheet = now.sheet; trouble = now.trouble ?? ''
    })
    const did = (el: string, name: string, event: Event, which?: Which) => { const at = find(places, el, which); return tab.extensions.call('app.did', ['tab', ++count, { at, name, event, drawn, press: count, read: readOf(places, at, event) }]) }
    const texts = () => [...places.keys()].flatMap(p => textsOf(places, p)).join('\n') + trouble
    /** Of all that sends. */
    const langs = () => [...new Set([...places.values()].flatMap(n => (n.sending ? [n.sending.sentence.lang] : [])))]
    return { app, identity, tab, did, texts, langs, sees: (what: string) => expect.poll(texts, { timeout: 15_000 }).toContain(what),
      click: (words: string) => did('Button', 'onClick', ['here'], (_, t) => t.includes(words)), type: (label: string, text: string) => did('TextField', 'onChange', ['tells', ['text', text]], labelled(label)),
      /** All that stands on the sheet, and then its button. */
      async yes(): Promise<readonly string[]> {
        await expect.poll(() => sheet, { timeout: 15_000 }).not.toBeNull()
        const { id, sentence: s } = sheet as unknown as { id: string; sentence: Sentence }
        const words = [s.title, ...s.fields.flatMap(f => [f.label, f.value]), s.confirm ?? s.title]
        expect(await tab.extensions.call('app.confirm', ['tab', ++count, id, count, ['sheet', words]])).toBe(true)
        return words
      } }
  }
  const a = await open(ada), b = await open(bea)
  for (const x of [a, b]) await x.tab.extensions.call('app.open', ['tab'])
  return { a, b, sync: async () => { for (const x of [a, b, a, b]) await x.app.sync() } }
}

it('has a board that everybody writes to, and under it what only its owner sees', async () => {
  const { a, b, sync } = await page()
  await a.sees('Who is here'); await b.sees('New card')
  expect(b.texts()).not.toContain('Who is here')
  expect(b.texts()).not.toContain('Invite')
  // Somebody without the right can't have it asked for either
  expect(await b.tab.extensions.call('app.propose', ['tab', ['log', ['people', ['remove', a.identity.id]]]])).toBeNull()
  await b.click('New card'); await b.sees('Title'); await b.type('Title', 'Buy milk'); await b.click('Add to To do')
  await b.sees('Buy milk'); await sync(); await a.sees('Buy milk')
}, 60_000)

it('gives each part in the best language that its owner has, and marks which one that is', async () => {
  const { a } = await page()
  await a.sees('Who is here'); await a.tab.extensions.call('app.speak', ['tab', ['de-CH', 'en']])
  await a.sees('Neue Karte'); await a.sees('Who is here')
  await a.click('Neue Karte'); await a.sees('Titel'); await a.type('Titel', 'Blumen gießen'); await a.click('Anlegen unter Zu tun'); await a.sees('Blumen gießen')
  await expect.poll(a.langs, { timeout: 15_000 }).toEqual(expect.arrayContaining(['en']))
  await a.did('CardActionArea', 'onClick', ['here'], (_, t) => t.includes('Blumen gießen')); await a.sees('Entfernen: Blumen gießen')
  expect(a.langs()).toEqual(expect.arrayContaining(['de', 'en']))
}, 60_000)

it('takes somebody off the page on a sheet, and the cards stay', async () => {
  const { a, b, sync } = await page()
  await a.click('New card'); await a.sees('Title'); await a.type('Title', 'Water the plants'); await a.click('Add to To do'); await a.sees('Water the plants')
  expect(await a.tab.extensions.call('app.propose', ['tab', ['log', ['people', ['remove', b.identity.id]]]])).not.toBeNull()
  expect(await a.yes()).toContain('Bea')
  await expect.poll(() => a.app.members().some(m => m.principalHex === b.identity.id), { timeout: 15_000 }).toBe(false)
  await sync().catch(() => {}); await a.sees('Water the plants')
}, 60_000)
