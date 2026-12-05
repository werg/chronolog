import { describe, expect, it } from 'vitest'
import { applicationCommand, applicationDefinitionDigest, applicationInterfaceDigest, defineApplication, defineCommand, defineQuery } from './definition.js'
import { bindApplicationSession } from './application-binding.js'
import { sessionFixture } from './test-fixture.js'

const command = defineCommand({ description: 'Store a value', input: { type: 'string', minLength: 1 }, topic: 'values', command: 'put' })
const query = defineQuery({ description: 'Read values', input: { type: 'null' }, topic: 'values', query: 'all' })
const definition = (runtime = '1'.repeat(64), program = '2'.repeat(64)) => defineApplication({
  id: 'values', version: '1', commands: { put: command }, queries: { values: query },
  execution: { runtime, programs: { values: program } },
})

describe('declarative application interfaces', () => {
  it('constructs one invocation and validates before it is signed', () => {
    expect(applicationCommand(command, 'hello')).toEqual({ topic: 'values', input: { command: 'put', arguments: 'hello' } })
    expect(() => applicationCommand(command, '')).toThrow()
    expect(() => defineCommand({ ...command, prepare: () => [] } as never)).toThrow('APPLICATION_COMMAND_INVALID')
    expect(() => defineQuery({ ...query, read: () => null } as never)).toThrow('APPLICATION_QUERY_INVALID')
  })

  it('changes executable identity when code or runtime changes, even with an unchanged interface', async () => {
    const base = definition(), changedProgram = definition('1'.repeat(64), '3'.repeat(64)), changedRuntime = definition('4'.repeat(64))
    expect(await applicationInterfaceDigest(base)).toBe(await applicationInterfaceDigest(changedProgram))
    expect(await applicationDefinitionDigest(base)).not.toBe(await applicationDefinitionDigest(changedProgram))
    expect(await applicationDefinitionDigest(base)).not.toBe(await applicationDefinitionDigest(changedRuntime))
    await expect(applicationDefinitionDigest(defineApplication({ id: 'values', version: '1', commands: { put: command }, queries: {} }))).rejects.toThrow('APPLICATION_EXECUTION_REQUIRED')
    expect(() => defineApplication({ ...base, execution: { runtime: '1'.repeat(64), programs: {} } })).toThrow('APPLICATION_EXECUTION_PROGRAM_MISSING')
  })

  it('binds local and remote-shaped owners through the production executor and releases query views on failure', async () => {
    const f = await sessionFixture({ count: 1 }), session = await f.open(0)
    try {
      const bound = bindApplicationSession(session, defineApplication({ id: 'messages', version: '1',
        commands: { post: defineCommand({ description: 'Post', input: { type: 'string' }, topic: 'messages', command: 'say' }) },
        queries: { all: defineQuery({ description: 'All', input: { type: 'null' }, topic: 'messages', query: 'messages' }) },
      }))
      await (await bound.command('post', 'bound')).materialized()
      expect((await bound.query('all')).value).toMatchObject({ events: [{ payload: 'bound' }] })
      expect(bound.revision()).toEqual(session.revision())
      expect(Reflect.get(bound, 'revision')).toBe(Reflect.get(bound, 'revision'))
      await expect(bound.command('post', 9)).rejects.toThrow()
      let released = 0
      const failing = bindApplicationSession({
        applicationId: session.applicationId, submit: async () => null, command: async () => null, query: async (_name: string, _input?: unknown) => null,
        readView: async () => ({ revision: session.revision(), query: async () => { throw Error('missing-page') }, release() { released++ } }),
      }, definition())
      await expect(failing.query('values', null)).rejects.toThrow('missing-page')
      expect(released).toBe(1)
    } finally { await session.close() }
  })
})
