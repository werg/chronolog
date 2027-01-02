import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, onTestFinished } from 'vitest'
import { bindApplicationSession } from './application-binding.js'
import { defineApplication, defineCommand } from './definition.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { LogService } from './log-service-runtime.js'
import { createLog, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { createScopedApplicationTools } from './tools.js'
import { admitAs } from './authority-page.fixture.js'

/** Counts its commands. `retire` needs `bind`, `sign` asks for it as it runs, and a query may ask for it too. */
const SHOP = `export default {
  reduce(state, tx, ctx) { if (tx.payload.sign) ctx.need('bind'); return { ok: true, state: { n: state.n + 1 } } },
  query(state, input, ctx) { if (input?.for) ctx.need('bind', { who: input.for }); return state },
  describe() { return { commands: [{ name: 'retire', needs: 'bind' }, { name: 'add' }] } },
}`
const LACKS = { word: 'bind', at: 'topic:notes' }, ASK = 'AUTHORITY_ASK:bind@topic:notes'

/** A page whose owner lets in Ann, who writes everywhere and may bind at `crm`. Each has a session, and a client of it in another tab. */
async function page() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity(), ann = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, initialAuthority: admitAs(ann.publicKeyHex, 'writer', undefined, [{ role: 'admin', target: 'topic:crm' }]) })
  const open = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const serve = async (app: LogApplicationSession) => {
    const { port1, port2 } = new MessageChannel(), stop = serveLogApplication(app, port1), tab = await connectLogApplication(port2)
    onTestFinished(() => { tab.close(); stop(); port1.close(); port2.close() })
    return tab
  }
  const owners = await open(owner), module = `cas:sha256-${await owners.cas.put(utf8(SHOP), [], 'public')}`
  for (const topic of ['crm', 'notes']) expect(await owners.session.bindTopic({ topic, module, initialState: { n: 0 } })).toMatchObject({ ok: true })
  await owners.sync()
  const anns = await open(ann)
  return { owner, ann, owners, anns, module, ownersTab: await serve(owners), annsTab: await serve(anns) }
}

describe('a client of a session in another tab', () => {
  it('says at once what its own device may do anywhere, as the session and their views do', async () => {
    const { owners, anns, ownersTab, annsTab } = await page()
    for (const [app, tab] of [[owners, ownersTab], [anns, annsTab]] as const) {
      const [here, there] = [await app.readView(), await tab.readView()]
      onTestFinished(() => { here.release(); there.release() })
      for (const word of ['read', 'write', 'bind', 'govern', 'do:add']) {
        for (const at of [undefined, '/', 'crm', 'topic:crm', 'notes']) {
          const asking = at === undefined ? {} : { at }, held = app.can(word, asking)
          expect([word, at, tab.can(word, asking), here.can(word, asking), there.can(word, asking)]).toEqual([word, at, held, held, held])
        }
      }
    }
    expect([annsTab.can('bind'), annsTab.can('bind', { at: 'crm' }), annsTab.can('bind', { at: 'notes' }), annsTab.can('do:add', { at: 'notes' })]).toEqual([false, true, false, true])
  }, 120_000)

  it('of others knows the page, and never says no where it doesn\'t know: the session does', async () => {
    const { owner, ann, owners, ownersTab, annsTab } = await page(), stranger = createLogIdentity()
    expect([ownersTab.can('write', { who: ann.id }), ownersTab.can('bind', { who: ann.publicKeyHex }), annsTab.can('govern', { who: owner.id }), ownersTab.can('read', { who: stranger.id })]).toEqual([true, false, true, false])
    expect([ownersTab.isMember(), ownersTab.isMember(ann.id), ownersTab.isMember(stranger.id)]).toEqual([true, true, false])
    const view = await ownersTab.readView()
    onTestFinished(() => { view.release() })
    for (const tab of [ownersTab, view]) {
      expect(() => tab.can('bind', { who: ann.id, at: 'crm' })).toThrow(expect.objectContaining({ code: 'RIGHTS_NOT_HERE' }))
      expect(() => tab.can('write', { at: 'nothing-here' })).toThrow(expect.objectContaining({ code: 'RIGHTS_NOT_HERE' }))
    }
    expect(await ownersTab.rights({ who: ann.id, at: 'crm' })).toEqual(owners.rights({ who: ann.id, at: 'crm' }))
    expect(await ownersTab.rights({ who: ann.id, at: 'crm' })).toContain('bind')
    expect(await ownersTab.rights({ who: ann.id })).not.toContain('bind')
    expect(await ownersTab.rights({ at: 'nothing-here' })).toContain('write')
  }, 120_000)

  it('asks the session what a word is narrowed to, by the kinds that it reads', async () => {
    const { ann, owners, ownersTab } = await page(), docs = { of: 'table', any: ['orders'] }
    await owners.give({ who: ann.id, may: ['crm.sales'], at: 'crm', only: [docs] })
    await owners.sync()
    const asking = { who: ann.id, at: 'crm' }
    for (const app of [owners, ownersTab]) {
      expect([await app.only('crm.sales', { ...asking, reads: ['table'] }), await app.only('crm.sales', asking), await app.only('bind', asking)]).toEqual([[[docs]], [], [[]]])
    }
    expect([owners.can('crm.sales', asking), owners.rights(asking).includes('crm.sales')]).toEqual([false, false])
    expect(() => owners.only('crm.sales', { ...asking, reads: 'table' as never })).toThrow('capability:asking')
  }, 120_000)

  it('takes a question that is none for a mistake, as the session does', async () => {
    const { ann, owners, ownersTab } = await page(), view = await ownersTab.readView()
    onTestFinished(() => { view.release() })
    for (const asked of [owners, ownersTab, view]) {
      // No word, whoever it is asked about and wherever; a declared one is a word from then on
      for (const word of ['administrator', 'bnid', 'crm.sales']) for (const asking of [{}, { who: ann.id, at: 'crm' }]) expect(() => asked.can(word, asking)).toThrow('capability:unknown')
      expect(() => asked.can('bind', { at: '' })).toThrow('capability:place')
      // A key given alone isn't a question about this device
      expect(() => asked.can('bind', ann.id as never)).toThrow('capability:asking')
      expect(() => asked.can('bind', { topic: 'crm' } as never)).toThrow('capability:asking')
    }
    await owners.session.submitAuthority([{ relation: 'words', at: '/', name: 'seller', may: ['crm.sales'] }])
    await owners.sync()
    await expect.poll(() => { try { return [ownersTab.can('crm.sales'), ownersTab.can('crm.sales', { who: ann.id })] } catch { return null } }).toEqual([true, false])
  }, 120_000)

  it('hears of a right that came at one topic, and a view goes on as it was', async () => {
    const { ann, owners, anns, annsTab } = await page(), before = await annsTab.readView()
    onTestFinished(() => { before.release() })
    await owners.give({ who: ann.id, may: ['role:admin'], at: 'notes' })
    await anns.sync()
    await expect.poll(() => annsTab.can('bind', { at: 'notes' })).toBe(true)
    expect([annsTab.can('bind'), before.can('bind', { at: 'notes' })]).toEqual([false, false])
  }, 120_000)

  it('is told which word a command needs, and which was missing wherever one is refused', async () => {
    const { ann, anns, annsTab } = await page(), view = await annsTab.readView()
    onTestFinished(() => { view.release() })
    for (const asked of [anns, annsTab, view]) {
      expect([await asked.needOf('notes', 'retire'), await asked.needOf('notes', 'add'), await asked.needOf('notes', 'nothing'), await asked.needOf('notes', 'setReducer')]).toEqual(['bind', null, null, null])
      await expect(asked.needOf('nothing-here', 'add')).rejects.toThrow()
    }
    const told: unknown[] = []
    onTestFinished(annsTab.onRefusal(({ operationId, code, lacks }) => { told.push([operationId, code, lacks]) }))
    expect(await (await annsTab.write('notes', 'retire', {})).materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: ASK, lacks: LACKS })
    const signing = await annsTab.write('notes', 'add', { sign: true }, { operationId: 'signed' })
    expect(await signing.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: ASK, lacks: LACKS })
    expect((await signing.inspect()).materialized).toMatchObject({ lacks: LACKS })
    await anns.recheckOwnWrites()
    await expect.poll(() => told).toContainEqual(['signed', ASK, expect.objectContaining(LACKS)])
    // The same at a topic where they may
    expect(await (await annsTab.write('crm', 'retire', {})).materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    expect((await annsTab.simulate({ updates: [{ topic: 'notes', command: 'retire', input: {} }] })).outcomes).toMatchObject([{ outcome: 'rejected', reason: ASK, lacks: LACKS }])
    expect(await view.queryMany([{ topic: 'notes', input: { for: ann.id } }])).toMatchObject([{ ok: false, lacks: { ...LACKS, who: ann.id } }])
    await expect(annsTab.query('notes', { for: ann.id })).rejects.toMatchObject({ lacks: { ...LACKS, who: ann.id } })
    expect((await annsTab.history({ topics: ['notes'] })).commands.flatMap(c => c.parts)).toMatchObject([{ command: 'retire', lacks: LACKS }, { command: 'add', lacks: LACKS }])
  }, 120_000)

  it('tells an agent what each of its tools needs, and offers it all the same', async () => {
    const { anns, annsTab } = await page(), input = { type: 'object', properties: {} } as const, command = (description: string, name: string, topic = 'notes') => defineCommand({ description, input, topic, command: name })
    const definition = defineApplication({ id: 'shop', version: '1', queries: {}, commands: { add: command('Add one', 'add'), gone: command('Ask nobody', 'add', 'nothing-here'), retire: command('Retire', 'retire') } })
    for (const session of [anns, annsTab]) {
      const { commands } = await bindApplicationSession(session, definition).describe()
      expect(Object.fromEntries(commands.map(({ name, needs }) => [name, needs]))).toEqual({ add: 'write', gone: undefined, retire: 'bind' })
    }
    const offered = await createScopedApplicationTools(anns, { definition }).list()
    expect(Object.fromEntries(offered.map(({ name, description }) => [name, description]))).toEqual({ add: 'Add one', gone: 'Ask nobody', retire: 'Retire (needs `bind` at `notes`)' })
  }, 120_000)

  it('a reducer whose needs nobody could read is refused before it is signed', async () => {
    const { anns } = await page(), module = async (needs: string) => `cas:sha256-${await anns.cas.put(utf8(SHOP.replace("needs: 'bind'", `needs: '${needs}'`)), [], 'public')}`
    await expect(anns.session.setReducer({ topic: 'duel', module: await module('administrator'), state: { n: 0 } })).rejects.toThrow('COMMAND_NEEDS_INVALID')
    expect((await anns.session.setReducer({ topic: 'duel', module: await module('govern'), state: { n: 0 } })).provisionalOutcome).toMatchObject({ status: 'accepted' })
    expect(await anns.needOf('duel', 'retire')).toBe('govern')
  }, 120_000)
})
