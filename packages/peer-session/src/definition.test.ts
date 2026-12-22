import { describe, expect, it } from 'vitest'
import { applicationCommand, applicationDefinitionDigest, applicationInterfaceDigest, defineApplication, defineCommand, defineQuery } from './definition.js'
import { bindApplicationSession } from './application-binding.js'
import { openMessages } from './log-ux.fixture.js'
import { createApplicationBackend } from './application-backend.js'
import { createScopedApplicationTools } from './tools.js'

const command = defineCommand({ description: 'Store a value', input: { type: 'string', minLength: 1 }, topic: 'values', command: 'put' })
const query = defineQuery({ description: 'Read values', input: { type: 'null' }, topic: 'values', query: 'all' })
const definition = (runtime = '1'.repeat(64), program = '2'.repeat(64)) => defineApplication({
  id: 'values', version: '1', commands: { put: command }, queries: { values: query },
  execution: { runtime, programs: { values: program } },
})

describe('declarative application interfaces', () => {
  it('gives inline and explicitly defined object schemas the same interface digest', async () => {
    const route = { ...command, input: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } } as const
    const inline = defineApplication({ ...definition(), commands: { put: route } })
    const explicit = defineApplication({ ...definition(), commands: { put: defineCommand(route) } })
    expect(await applicationInterfaceDigest(inline)).toBe(await applicationInterfaceDigest(explicit))
    expect(() => applicationCommand(inline.commands.put, { id: 'value', unknown: true })).toThrow('APPLICATION_INPUT_INVALID')
  })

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
    const { session } = await openMessages()
    try {
      const bound = bindApplicationSession(session, defineApplication({ id: 'messages', version: '1',
        commands: { post: defineCommand({ description: 'Post', input: { type: 'string' }, topic: 'messages', command: 'say' }) },
        queries: { all: defineQuery({ description: 'All', input: { type: 'null' }, topic: 'messages', query: 'messages' }) },
      }))
      await (await bound.command('post', 'bound')).materialized()
      expect((await bound.query('all')).value).toMatchObject({ events: [{ payload: 'bound' }] })
      expect(bound.revision).toEqual(session.revision)
      expect(['command', 'definition', 'describe', 'readView', 'nothing'].map(name => name in bound)).toEqual([true, true, true, true, false])
      expect(Reflect.get(bound, 'readView')).toBe(Reflect.get(bound, 'readView'))
      await expect(bound.command('post', 9)).rejects.toThrow()
      const backend = createApplicationBackend(bound)
      expect((await backend.events.read()).events).toHaveLength(1)
      expect(await backend.queryFinal?.('messages', { query: 'messages', arguments: null }))
        .toEqual(await session.queryFinal('messages', { query: 'messages', arguments: null }))
      const allowed = ['post']
      const tools = createScopedApplicationTools(session, { definition: bound.definition, commands: allowed })
      allowed.push('anything')
      await expect(tools.execute({ kind: 'command', name: 'anything', operationId: 'denied' }, { caller: 'one' }))
        .rejects.toThrow('APPLICATION_TOOL_COMMAND_FORBIDDEN')
      const request = { kind: 'command', name: 'post', input: 'once', operationId: 'retry' } as const
      await tools.execute(request, { caller: 'one' })
      await tools.execute(request, { caller: 'one' })
      expect(session.topic('messages')).toHaveLength(2)
      await expect(tools.execute({ kind: 'wait', operationId: 'retry', fact: 'nonsense' as never }, { caller: 'one' }))
        .rejects.toThrow('APPLICATION_TOOL_FACT_INVALID')
      await expect(tools.execute({ kind: 'inspect', operationId: 'retry' }, { caller: 'two' })).rejects.toThrow('APPLICATION_TOOL_OPERATION_FORBIDDEN')
      let released = 0
      const failing = bindApplicationSession({
        applicationId: session.applicationId, submit: async () => null, command: async () => null, query: async (_name: string, _input?: unknown) => null,
        readView: async () => ({ revision: session.revision, query: async () => { throw Error('missing-page') }, release() { released++ } }),
      }, definition())
      await expect(failing.query('values', null)).rejects.toThrow('missing-page')
      expect(released).toBe(1)
    } finally { await session.close() }
  })
})
