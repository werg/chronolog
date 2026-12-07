import type { JsonValue, TopicUpdate } from '@chronolog/protocol'
import { applicationCommand, applicationQuery, defineApplication, describeApplication, type ApplicationDefinition } from './definition.js'
import type { CommandOptions, MaterializedRevision } from './session-types.js'
import type { LogRevision } from './log-application.js'

export interface BindableApplicationSession {
  readonly applicationId: string
  submit(input: CommandOptions & { readonly updates: readonly TopicUpdate[] }): Promise<unknown>
  /** Commands the definition does not route (a session without one refuses them). */
  command?(name: string, input?: unknown, options?: CommandOptions): Promise<unknown>
  query(name: string, input?: unknown, options?: { readonly provisional?: boolean }): Promise<unknown>
  readView(options?: { readonly provisional?: boolean }): Promise<{
    readonly revision: MaterializedRevision | LogRevision
    query(topic: string, input?: JsonValue): Promise<JsonValue>
    release(): void | Promise<void>
  }>
}

/**
 * Bind a serializable application interface to any local or remote session owner.
 * Commands use the same invocation compiler as ApplicationSession.command(). Queries use
 * one immutable read view and the production runtime; no app code runs in this facade.
 */
export function bindApplicationSession<S extends BindableApplicationSession, D extends ApplicationDefinition>(session: S, definition: D): S & { readonly definition: D } {
  const checked = defineApplication(definition)
  const description = describeApplication(checked)
  const methods = new Map<PropertyKey, unknown>()
  const command = async (name: string, input: unknown = {}, options: CommandOptions = {}) => {
    const route = Object.hasOwn(checked.commands, name) ? checked.commands[name] : undefined
    if (route !== undefined) return session.submit({ ...options, updates: [applicationCommand(route, input)] })
    if (session.command === undefined) throw Object.assign(new Error(`UNKNOWN_COMMAND:${name}`), { code: 'UNKNOWN_COMMAND' })
    return session.command(name, input, options)
  }
  const query = async (name: string, input: unknown = null, options: { readonly provisional?: boolean } = {}) => {
    const binding = Object.hasOwn(checked.queries, name) ? checked.queries[name] : undefined
    if (binding === undefined) return session.query(name, input, options)
    const route = applicationQuery(binding, input)
    const view = await session.readView(options)
    try { return { applicationId: session.applicationId, revision: view.revision, value: await view.query(route.topic, route.input) } }
    finally { await view.release() }
  }
  return new Proxy(session, {
    get(target, property) {
      if (property === 'definition') return checked
      if (property === 'command') return command
      if (property === 'query') return query
      if (property === 'describe') return async () => structuredClone(description)
      if (methods.has(property)) return methods.get(property)
      const value = Reflect.get(target, property, target) as unknown
      if (typeof value !== 'function') return value
      const bound = value.bind(target) as unknown
      methods.set(property, bound)
      return bound
    },
  }) as S & { readonly definition: D }
}
