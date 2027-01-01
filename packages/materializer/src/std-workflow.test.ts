import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'
import { mayAll } from './who-may.fixture.js'
import { oneProgram } from './std/one-program.fixture.js'

const ADMIN = 'ab'.repeat(1952), HOUR = 3_600_000

it('a step has the time that held when the item came into its state, and each such time is a deadline', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas), sandbox = new QuickJsSandbox()
  let state: JsonValue = null, seq = 0
  const send = async (command: string, args: Record<string, JsonValue>, atMs: number) => {
    const opId = (++seq).toString(16).padStart(64, '0'), payload = { command, arguments: args }
    const res = await sandbox.invoke({
      imports, builtins: {}, moduleSpecifier: 'chronolog/workflow', exportName: 'stateMachine', method: 'reduce', logId: '12'.repeat(32), state, payload, topics: {},
      tx: { logId: '12'.repeat(32), author: ADMIN, authorTimestampMs: atMs, operationId: opId, opId, updates: [{ topic: 't', input: payload }], updateIndex: 0, visibility: 'public' },
      topic: 't', whoMay: mayAll({ [ADMIN]: ['read', 'write', 'bind'] }), cas, casPartition: 'public', readOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000,
    })
    if (!res.ok) return [res.code]
    const out = res.value as { ok: boolean; code?: string; state?: JsonValue }
    if (out.ok) state = out.state!
    return [out.ok ? 'ok' : out.code!, ...res.deadlines?.set ?? []]
  }
  const definition = (slaMs: number) => ({ states: ['open', 'answered', 'lapsed'], initialState: 'open', transitions: [{ name: 'answer', from: 'open', to: 'answered', slaMs, expiredTo: 'lapsed' }] })
  expect(await send('configure', { definition: definition(HOUR) }, 1)).toEqual(['ok'])
  for (const id of ['a', 'b', 'c']) expect(await send('create', { id }, 10)).toEqual(['ok', 10 + HOUR])
  expect(await send('configure', { definition: definition(5) }, 11)).toEqual(['ok'])
  expect(await send('create', { id: 'd' }, 12)).toEqual(['ok', 17])
  expect(await send('transition', { id: 'a', transition: 'answer' }, 9 + HOUR)).toEqual(['ok'])
  expect(await send('transition', { id: 'b', transition: 'answer' }, 10 + HOUR)).toEqual(['workflow:sla_expired'])
  expect(await send('expire', { id: 'c' }, 9 + HOUR)).toEqual(['workflow:not_yet_expired'])
  expect(await send('expire', { id: 'c' }, 10 + HOUR)).toEqual(['ok'])
})

it('a transition is for whom its roles name, and for no guest unless the config lets guests in', async () => {
  const BINDER = 'a'.repeat(64), WRITER = 'b'.repeat(64), ARBITER = 'c'.repeat(64), FRIEND = 'd'.repeat(64), GUEST = 'e'.repeat(64), CIRCLE = `circle:${'1'.repeat(64)}:${'2'.repeat(32)}`
  // The log lets guests write here too, and puts one into the circle
  const program = await oneProgram('chronolog/workflow', 'stateMachine',
    { [BINDER]: ['bind', 'write'], [WRITER]: ['write'], [ARBITER]: ['write', 'escrow.arbiter'], [FRIEND]: ['write'], [GUEST]: ['write'] }, { [CIRCLE]: [FRIEND, GUEST] })
  type Who = readonly [string, { readonly guest?: boolean; readonly agent?: boolean }?]
  const everybody: readonly Who[] = [[BINDER], [WRITER], [ARBITER], [FRIEND], [WRITER, { agent: true }], [GUEST, { guest: true }]]
  const may = async (roles: JsonValue | undefined, config?: JsonValue) => {
    const definition = { states: ['open', 'done'], initialState: 'open', transitions: [{ name: 'end', from: 'open', to: 'done', ...(roles === undefined ? {} : { roles }) }] }
    const { state } = await program.reduce(WRITER, 'create', { command: 'create', arguments: { id: 'x' } }, { state: { definition, items: {} } })
    const answers: boolean[] = []
    for (const [who, more] of everybody) {
      const out = await program.reduce(who, 'transition', { command: 'transition', arguments: { id: 'x', transition: 'end' } }, { state: state!, ...(config === undefined ? {} : { config }), ...more })
      if (!out.ok) expect(out.code).toBe('workflow:role_required')
      answers.push(out.ok)
    }
    return answers
  }
  try {
    //                               binder writer arbiter friend agent guest
    expect(await may(undefined)).toEqual([true, true, true, true, true, true])
    expect(await may(['write'])).toEqual([true, true, true, true, true, false])
    expect(await may(['write'], { guests: true })).toEqual([true, true, true, true, true, true])
    expect(await may(['bind'], { guests: true })).toEqual([true, false, false, false, false, false])
    expect(await may(['escrow.arbiter'])).toEqual([false, false, true, false, false, false])
    expect(await may([CIRCLE])).toEqual([false, false, false, true, false, false])
    expect(await may([CIRCLE], { guests: true })).toEqual([false, false, false, true, false, true])
    expect(await may(['agent'])).toEqual([false, false, false, false, true, false])
    // A word that the log doesn't know is a mistake in the definition, and not a no
    await expect(may(['nobody.knows'])).rejects.toThrow('capability:unknown')
  } finally { program.dispose() }
})

it('with `policy.word`, that word and not `bind` configures, chooses the first state and reviews', async () => {
  const BINDER = 'a'.repeat(64), KEEPER = 'b'.repeat(64)
  const program = await oneProgram('chronolog/workflow', 'stateMachine', { [BINDER]: ['bind', 'write'], [KEEPER]: ['write', 'app.keeper'] })
  const config = { policy: { word: 'app.keeper' } }
  const send = (who: string, command: string, args: Record<string, JsonValue>, state: JsonValue = null) =>
    program.asked(who, command, { command, arguments: args }, { state, config })
  try {
    const definition = { states: ['open'], initialState: 'open', transitions: [] }
    expect(await send(BINDER, 'configure', { definition })).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:app.keeper@topic:t' })
    expect(await send(KEEPER, 'configure', { definition })).toMatchObject({ ok: true })
    for (const [who, state] of [[BINDER, 'proposed'], [KEEPER, 'approved']] as const) {
      expect((await send(who, 'create', { id: 'x', initialState: 'approved' })).state).toMatchObject({ items: { x: { state } } })
    }
    const { state } = await send(BINDER, 'create', { id: 'x' })
    const approve = (who: string) => send(who, 'transition', { id: 'x', transition: 'approve' }, state)
    expect(await approve(BINDER)).toMatchObject({ ok: false, code: 'workflow:role_required' })
    expect(await approve(KEEPER)).toMatchObject({ ok: true })
  } finally { program.dispose() }
})
