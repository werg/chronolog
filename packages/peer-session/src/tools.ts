import { check, recordDigest, type ApplicationDescription } from '@chronolog/authority'
import type { LogApplicationSession, LogOperation, LogRevision } from './log-application.js'
import { bindApplicationSession, type LogCommandOptions } from './application-binding.js'
import { commandNeeds, describeApplication, type ApplicationDefinition } from './definition.js'
import { awaitOwnedTask } from './lifetime.js'

type ToolSession = Pick<LogApplicationSession, 'applicationId' | 'id' | 'needOf' | 'operations' | 'readView' | 'signal' | 'submit'> & {
  readonly definition?: ApplicationDefinition
  command?(name: string, input: unknown, options?: LogCommandOptions): Promise<LogOperation>
  query(name: string, input: unknown): Promise<unknown>
}

export interface ScopedToolRequest {
  readonly kind: 'command' | 'query' | 'inspect' | 'retry' | 'wait'
  readonly name?: string
  readonly input?: unknown
  readonly operationId?: string
  readonly basedOn?: LogRevision
  readonly fact?: 'stored' | 'materialized' | 'finalized'
}

export interface ScopedToolContext {
  readonly signal?: AbortSignal
  readonly caller: string
  readonly timeoutMs?: number
}

/** Named executable allowlists and caller-scoped idempotency cannot be widened by request input. */
export function createScopedApplicationTools(
  owner: ToolSession,
  options: {
    readonly commands?: readonly string[]
    readonly queries?: readonly string[]
    readonly definition?: ApplicationDefinition
    readonly description?: ApplicationDescription
  } = {},
) {
  const session: ToolSession = options.definition ? bindApplicationSession(owner, options.definition) : owner
  const command = session.command?.bind(session)
  check(command !== undefined, 'APPLICATION_TOOL_DEFINITION_REQUIRED')
  const description = session.definition ? describeApplication(session.definition) : options.description
  check(description !== undefined, 'APPLICATION_TOOL_DESCRIPTION_REQUIRED')

  const commands = [...(options.commands ?? description.commands.map(c => c.name))]
  const queries = [...(options.queries ?? description.queries.map(q => q.name))]
  for (const name of commands) check(description.commands.some(entry => entry.name === name), 'APPLICATION_TOOL_COMMAND_UNKNOWN')
  for (const name of queries) check(description.queries.some(entry => entry.name === name), 'APPLICATION_TOOL_QUERY_UNKNOWN')

  const result = async (operation: LogOperation) => {
    const state = await operation.inspect()
    check(state.applicationId === session.applicationId && state.author === session.id, 'APPLICATION_TOOL_OPERATION_FORBIDDEN')
    return {
      state,
      operationReference: {
        applicationId: state.applicationId,
        author: state.author,
        operationId: state.operationId,
        opId: state.opId,
      },
    }
  }

  const scopedOperationId = async (rawId: string, context: { readonly caller: string }): Promise<string> => {
    check(typeof context.caller === 'string' && context.caller.length > 0 && context.caller.length <= 512 && typeof rawId === 'string' && rawId.length > 0 && rawId.length <= 512, 'APPLICATION_TOOL_SCOPE_INVALID')
    const digest = await recordDigest(['scoped-tool-operation', session.applicationId, session.id, context.caller, rawId])
    return digest
  }

  return {
    operationId: scopedOperationId,
    /** A command that needs more than `write` says so, and is offered to whoever lacks it too: its refusal names what is missing. */
    async list() {
      const routes = session.definition, needs = routes === undefined ? {} : await commandNeeds(routes, session)
      const said = (name: string, text: string) => Object.hasOwn(needs, name) && needs[name] !== 'write' ? `${text} (needs \`${needs[name]}\` at \`${routes!.commands[name]!.topic}\`)` : text
      return [
        ...description.commands.filter(entry => commands.includes(entry.name)).map(entry => ({ name: entry.name, kind: 'command' as const, description: said(entry.name, entry.description), inputSchema: entry.input })),
        ...description.queries.filter(entry => queries.includes(entry.name)).map(entry => ({ name: entry.name, kind: 'query' as const, description: entry.description, inputSchema: entry.input })),
      ]
    },
    async execute(request: ScopedToolRequest, context: ScopedToolContext): Promise<unknown> {
      context.signal?.throwIfAborted()
      check(typeof context.caller === 'string' && context.caller.length > 0 && context.caller.length <= 512, 'APPLICATION_TOOL_CALLER_REQUIRED')
      if (request.kind === 'query') {
        check(request.name !== undefined && queries.includes(request.name), 'APPLICATION_TOOL_QUERY_FORBIDDEN')
        return session.query(request.name, request.input)
      }
      check(typeof request.operationId === 'string' && request.operationId.length > 0 && request.operationId.length <= 512, 'APPLICATION_TOOL_OPERATION_ID_REQUIRED')
      const operationId = await scopedOperationId(request.operationId, context)
      if (request.kind === 'command') {
        check(request.name !== undefined && commands.includes(request.name), 'APPLICATION_TOOL_COMMAND_FORBIDDEN')
        if (request.basedOn !== undefined) {
          const view = await session.readView()
          try { check(view.revision.digest === request.basedOn.digest, 'APPLICATION_TOOL_VIEW_STALE') }
          finally { view.release() }
        }
        const operation = await command(request.name, request.input, { operationId })
        context.signal?.throwIfAborted()
        return result(operation)
      }
      const operation = await session.operations[request.kind === 'retry' ? 'retry' : 'get'](operationId)
      check(operation !== null && (await operation.inspect()).author === session.id, 'APPLICATION_TOOL_OPERATION_FORBIDDEN')
      if (request.kind === 'wait') {
        const fact = request.fact ?? 'materialized'
        check(['stored', 'materialized', 'finalized'].includes(fact), 'APPLICATION_TOOL_FACT_INVALID')
        if (fact !== 'stored') {
          const signals = [session.signal]
          if (context.signal) signals.push(context.signal)
          if (context.timeoutMs !== undefined) signals.push(AbortSignal.timeout(context.timeoutMs))
          const signal = AbortSignal.any(signals)
          await awaitOwnedTask<unknown>(signal, () => fact === 'finalized' ? operation.finalized({ signal }) : operation.materialized({ signal }))
        }
      } else {
        check(request.kind === 'inspect' || request.kind === 'retry', 'APPLICATION_TOOL_KIND_INVALID')
      }
      return result(operation)
    },
  }
}
