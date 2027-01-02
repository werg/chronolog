import { createInProcessSandbox, seedStandardModules, type ReducerSandbox } from '@chronolog/materializer'
import { describe, expect, it } from 'vitest'
import { ANYONE, SIGNED_IN } from '@chronolog/authority'
import { createLogIdentity } from './log-session.js'
import { rightsFold, type FoldingDevice } from './rights-fold.fixture.js'
import { admitAs } from './authority-page.fixture.js'

/** What a program says its commands need besides `write` (docs/POWERS.md §4), read from `describe()` by the host of programs and asked for by the fold. */
const call = (command: string) => ({ command, arguments: {} })
const LACKS = { status: 'rejected', reason: 'AUTHORITY_ASK:bind@topic:crm', lacks: { word: 'bind', at: 'topic:crm' }, totalFuel: 0 }

/** A program that counts its commands, and says of itself what `describe` does. */
const describing = (describes: string, more = ''): string => `${more}
export default { reduce(state, tx) { return { ok: true, state: { n: (state.n ?? 0) + 1 } } }, query(state) { return state }, ${describes} }`
const needing = (...commands: readonly object[]): string => describing(`describe() { return ${JSON.stringify({ commands })} }`)

/** A log with a writer and somebody who is an admin of `crm` alone. */
async function page(source: string, more: Partial<Parameters<typeof rightsFold>[0]> = {}) {
  const log = await rightsFold({ source, topics: ['crm'], ...more }), writer = createLogIdentity(), head = createLogIdentity()
  log.say(log.owner, [...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(head.publicKeyHex, 'writer', undefined, [{ role: 'admin', target: 'topic:crm' }])])
  return { ...log, writer, head }
}
const needsOf = async ({ program }: FoldingDevice, command: string, input: unknown = {}): Promise<readonly string[]> => program.needsOf!(command, input, 'public')

describe('what a command reads', () => {
  const WIKI = `import { defineReducer, isMeant } from 'chronolog/reducer'
  const edit = (state, args, tx, ctx) => {
    if (!isMeant(ctx.only('wiki.edit'), { path: args.path })) ctx.reject('not_yours')
    return { state: { ...state, [args.path]: (state[args.path] ?? 0) + 1 } }
  }
  const input = { type: 'object', properties: { path: { type: 'string' } } }
  export default defineReducer({
    commands: { edit: { needs: 'wiki.edit', reads: ['path'], input, run: edit }, blind: { needs: 'wiki.edit', input, run: edit }, other: { needs: 'wiki.edit', reads: ['host'], input, run: edit },
      asks: { needs: 'wiki.edit', reads: ['path'], input, run: (state, args, tx, ctx) => { ctx.need('wiki.edit'); return { state } } } },
    queries: {
      lines: { reads: ['path'], input: { type: 'object', properties: { who: { type: 'string' } } }, run: (_state, { who }, ctx) => ctx.only('wiki.edit', { who }) },
      blind: { input: { type: 'object', properties: { who: { type: 'string' } } }, run: (_state, { who }, ctx) => ctx.only('wiki.edit', { who }) },
    },
  })`

  it('counts for its own run: whoever has the word narrowed by that kind does what they may mean, and by no other command', async () => {
    const { owner, writer, head, say, write, device } = await page(WIKI, { imports: cas => seedStandardModules(cas, ['chronolog/reducer']) })
    say(owner, [{ relation: 'power', who: `pid:${writer.id}`, may: ['wiki.edit'], at: 'crm', only: [{ of: 'path', any: ['docs'] }] }, { relation: 'power', who: `pid:${head.id}`, may: ['wiki.edit'], at: 'crm' }])
    const d = device(), edit = (who: typeof writer, path: string, name = 'edit', inside = name) => d.fold(write(who, 'crm', name, { command: inside, arguments: { path } }))
    expect(await edit(writer, 'docs')).toMatchObject({ status: 'accepted' })
    expect(await edit(writer, 'blog')).toMatchObject({ status: 'rejected', reason: expect.stringContaining('not_yours') as string })
    const lacks = { status: 'rejected', reason: 'AUTHORITY_ASK:wiki.edit@topic:crm' }
    for (const [name, inside] of [['blind', 'blind'], ['other', 'other'], ['edit', 'blind'], ['blind', 'edit']] as const) expect(await edit(writer, 'docs', name, inside), name).toMatchObject(lacks)
    // What is asked without looking at the narrowings is the word in full
    expect(await edit(writer, 'docs', 'asks')).toMatchObject({ ...lacks, lacks: { word: 'wiki.edit', by: 'crm' } })
    // In full it is had by every command, whatever that reads
    for (const name of ['edit', 'blind', 'other', 'asks']) expect(await edit(head, 'blog', name)).toMatchObject({ status: 'accepted' })
    expect(d.engine.getTopicState('crm')).toEqual({ docs: 1, blog: 3 })
    const ask = (query: string) => d.ask('crm', { query, arguments: { who: writer.id } })
    expect([await ask('lines'), await ask('blind')]).toEqual([[[{ of: 'path', any: ['docs'] }]], []])
  }, 60_000)

  it('what it says of it has to be readable', async () => {
    for (const reads of ['path', ['Path'], [1]]) {
      const { writer, write, device } = await page(needing({ name: 'add', reads })), d = device()
      expect(await d.fold(write(writer, 'crm', 'add', {}))).toMatchObject({ status: 'rejected', reason: expect.stringContaining('COMMAND_READS_INVALID') as string })
    }
  }, 60_000)
})

describe('what a command needs', () => {
  const SHOP = `import { defineReducer } from 'chronolog/reducer'
  const mark = name => state => ({ state: { ...state, [name]: (state[name] ?? 0) + 1 } })
  export default defineReducer({ commands: { retire: { needs: 'bind', run: mark('retired') }, add: { run: mark('added') } } })`

  it('is declared beside it, and refuses whoever lacks it, by whichever name the command is called', async () => {
    const { writer, head, write, device } = await page(SHOP, { imports: cas => seedStandardModules(cas, ['chronolog/reducer']) }), d = device()
    expect([await needsOf(d, 'retire'), await needsOf(d, 'add'), await needsOf(d, 'nothing')]).toEqual([['bind'], [], []])
    expect(await d.fold(write(writer, 'crm', 'add', call('add')))).toMatchObject({ status: 'accepted' })
    expect(await d.fold(write(writer, 'crm', 'retire', call('retire')))).toMatchObject(LACKS)
    // A program goes by the name in the input, or by an action in it, whatever the entry calls the command
    expect(await d.fold(write(writer, 'crm', 'add', call('retire')))).toMatchObject(LACKS)
    expect(await d.fold(write(writer, 'crm', 'add', { action: 'retire' }))).toMatchObject(LACKS)
    expect(await d.fold(write(writer, 'crm', 'retire', call('add')))).toMatchObject(LACKS)
    expect(d.engine.getTopicState('crm')).toEqual({ added: 1 })
    expect(await d.fold(write(head, 'crm', 'retire', call('retire')))).toMatchObject({ status: 'accepted' })
    expect(d.engine.getTopicState('crm')).toEqual({ added: 1, retired: 1 })
  }, 60_000)

  it('is a word that the log knows by the time of the entry: a binding declares it, or a role or a power names it', async () => {
    const { owner, writer, say, write, device } = await page(needing({ name: 'sell', needs: 'crm.sales' })), d = device()
    const unknown = await d.fold(write(writer, 'crm', 'sell', {}))
    expect(unknown).toMatchObject({ status: 'rejected', reason: expect.stringContaining('COMMAND_NEED_UNKNOWN:crm.sales') as string })
    expect(unknown).not.toHaveProperty('lacks')
    say(owner, [{ relation: 'words', at: '/', name: 'seller', may: ['crm.sales'] }])
    expect(await d.fold(write(writer, 'crm', 'sell', {}))).toMatchObject({ reason: 'AUTHORITY_ASK:crm.sales@topic:crm', lacks: { word: 'crm.sales', at: 'topic:crm' } })
    expect(await d.fold(write(owner, 'crm', 'sell', {}))).toMatchObject({ status: 'accepted' })
  }, 60_000)

  it('costs no entry anything to look up: a device that had looked comes to the same as one that had not, at any limit', async () => {
    // The module has something to do before it can say anything: that is what an entry must not pay for twice, or only on one device
    const { head, write, device } = await page(describing(`describe() { let n = 0; for (let i = 0; i < 20000; i++) n += i; return { commands: [{ name: 'retire', needs: 'bind' }] } }`, 'const table = []; for (let i = 0; i < 20000; i++) table.push(i * 7 % 13);'))
    const entry = write(head, 'crm', 'retire', {}), used = (await device().fold(entry)).totalFuel
    expect(used).toBeGreaterThan(0)
    for (const [fuel, status] of [[used + 1, 'accepted'], [Math.floor(used / 2), null]] as const) {
      const [ready, fresh] = [device(), device()]
      expect(await needsOf(ready, 'retire')).toEqual(['bind'])
      const one = await ready.fold(entry, fuel)
      expect(await fresh.fold(entry, fuel)).toEqual(one)
      if (status === null) expect(one.status).not.toBe('accepted')
      else expect(one).toMatchObject({ status, totalFuel: used })
    }
  }, 60_000)

  const INVALID = 'COMMAND_NEEDS_INVALID'
  it.each([
    ['a role in place of a word', needing({ name: 'retire', needs: 'administrator' }), INVALID],
    ['the word of one command', needing({ name: 'retire', needs: 'do:x' }), INVALID],
    ['no text', needing({ name: 'retire', needs: ['bind'] }), INVALID],
    ['a need of a phase that nobody calls', needing({ name: 'admit', needs: 'bind' }), INVALID],
    ['a need of a command without a name', needing({ needs: 'bind' }), INVALID],
    ['two needs of one command', needing({ name: 'retire', needs: 'bind' }, { name: 'retire', needs: 'govern' }), INVALID],
    ['commands that are no list', describing('describe() { return { commands: { retire: { needs: "bind" } } } }'), INVALID],
    ['a describe that throws', describing('describe() { throw new Error("not today") }'), null],
    ['a describe that never ends', describing('describe() { for (;;); }'), null],
  ])('refuses every command of a program that says %s, the same on every device', async (_, source, code) => {
    const { owner, write, device } = await page(source), [ready, fresh] = [device(), device()]
    // It can't be read, and that is known from then on
    for (let i = 0; i < 2; i++) await expect(needsOf(ready, 'add')).rejects.toMatchObject({ name: 'ProgramRejectedError' })
    const reasons = new Set<string | undefined>()
    for (const command of ['retire', 'add']) {
      const entry = write(owner, 'crm', command, {}), one = await ready.fold(entry)
      expect(one).toMatchObject({ status: 'rejected', totalFuel: 0 })
      expect(one).not.toHaveProperty('lacks')
      expect(await fresh.fold(entry)).toEqual(one)
      reasons.add(one.reason)
    }
    // One reason for all of them
    expect(reasons.size).toBe(1)
    if (code !== null) expect([...reasons][0]).toContain(code)
    for (const d of [ready, fresh]) expect(d.engine.getTopicState('crm')).toEqual({})
  }, 60_000)

  it.each([
    ['accounts', 'doubleEntryAccounts', 'reclaimAllowance', { allowanceId: 'a' }],
    ['sql', 'sqlDatabase', 'setConfig', {}],
  ])('of chronolog/%s is the word that its config names in place of `bind`', async (name, exportName, command, args) => {
    const { owner, head, say, write, device } = await page(`export { ${exportName} as default } from 'chronolog/${name}'`, { imports: cas => seedStandardModules(cas), config: { policy: { word: 'crm.keep' } } })
    say(owner, [{ relation: 'words', at: '/', name: 'keeper', may: ['crm.keep'] }])
    const d = device(), entry = { command, arguments: args }
    expect(await needsOf(d, command)).toEqual(['crm.keep'])
    // An admin of the topic may bind there, and has not the word
    expect(await d.fold(write(head, 'crm', command, entry))).toMatchObject({ status: 'rejected', reason: 'AUTHORITY_ASK:crm.keep@topic:crm' })
    expect(await d.fold(write(owner, 'crm', command, entry))).not.toHaveProperty('lacks')
  }, 60_000)

  it('is nothing where a program says nothing of it, or asks for what every command needs', async () => {
    for (const source of [describing('about: 1'), describing('describe() { return "a counter" }'), needing({ name: 'add' }, { name: 'retire', needs: 'write' })]) {
      const { writer, write, device } = await page(source), d = device()
      for (const command of ['add', 'retire']) {
        expect(await needsOf(d, command)).toEqual([])
        expect(await d.fold(write(writer, 'crm', command, {}))).toMatchObject({ status: 'accepted' })
      }
    }
  }, 60_000)

  it('is asked for again after this device failed to read it, and never taken for a refusal', async () => {
    const { writer, write, device } = await page(needing({ name: 'retire', needs: 'bind' })), real = createInProcessSandbox()
    let out = true
    const failing: ReducerSandbox = new Proxy(real, {
      get: (of, name) => {
        if (name === 'invoke') return (input: Parameters<ReducerSandbox['invoke']>[0]) => input.method === 'describe' && out ? Promise.reject(new Error('the disk is gone')) : of.invoke(input)
        const member = Reflect.get(of, name, of) as unknown
        return typeof member === 'function' ? (member as (...args: unknown[]) => unknown).bind(of) : member
      },
    })
    const d = device(failing), entry = write(writer, 'crm', 'retire', {})
    await expect(d.fold(entry)).rejects.toMatchObject({ reason: 'host-fault', detail: 'the disk is gone' })
    out = false
    expect(await d.fold(entry)).toMatchObject(LACKS)
  }, 60_000)
})

describe('a key that has not joined', () => {
  const BOOK = `export default {
    reduce(state, tx, ctx) { return { ok: true, state: { rights: [ctx.can('write'), ctx.can('bind'), ctx.can('write', { at: '/' })], confirmed: 'confirmed' in tx, guest: tx.guest !== undefined } } },
    query(state) { return state }, describe() { return { commands: [{ name: 'close', needs: 'bind' }] } },
  }`
  const REFUSED = { status: 'rejected', reason: 'AUTHORITY_ASK:bind@topic:crm', lacks: { word: 'bind', at: 'topic:crm' } }

  it('has the rights that its first entry brings, on a page that is open to writers', async () => {
    const { write, device } = await page(BOOK, { powers: [{ who: ANYONE, may: ['role:writer'], at: '/' }] }), d = device(), fresh = createLogIdentity()
    expect(await d.fold(write(fresh, 'crm', 'sign', {}))).toMatchObject({ status: 'accepted' })
    expect(d.engine.getTopicState('crm')).toEqual({ rights: [true, false, true], confirmed: false, guest: false })
    expect(await d.fold(write(fresh, 'crm', 'close', {}))).toMatchObject(REFUSED)
  }, 60_000)

  it('has what its sign-in gives a guest, at the one topic that is open', async () => {
    const { write, credential, device } = await page(BOOK, { powers: [{ who: SIGNED_IN, may: ['role:writer'], at: 'crm' }] }), d = device(), guest = createLogIdentity()
    const notes = [credential(guest, 'visitor')]
    // Without its sign-in it is nobody
    expect(await d.fold(write(guest, 'crm', 'sign', {}))).toMatchObject({ status: 'rejected', reason: 'AUTHORITY_ASK:write@topic:crm' })
    expect(await d.fold(write(guest, 'crm', 'sign', {}, notes))).toMatchObject({ status: 'accepted' })
    expect(d.engine.getTopicState('crm')).toEqual({ rights: [true, false, false], confirmed: false, guest: true })
    expect(await d.fold(write(guest, 'crm', 'close', {}, notes))).toMatchObject(REFUSED)
  }, 60_000)
})
