import type { LogApplicationSession, LogReadView, LogRevision, LogSubmission } from './log-application.js'
import { applicationCommand, applicationQuery, defineApplication, describeApplication, type ApplicationDefinition, type ApplicationDescription } from './definition.js'

export type LogCommandOptions = Omit<LogSubmission, 'updates'>

export interface BindableApplicationSession {
  readonly applicationId: string
  submit(input: LogSubmission): Promise<unknown>
  command?(name: string, input?: unknown, options?: LogCommandOptions): Promise<unknown>
  query(name: string, input: unknown): Promise<unknown>
  readView(): Promise<Pick<LogReadView, 'revision' | 'query'> & { release(): void | Promise<void> }>
}

export type BoundApplicationSession<S extends BindableApplicationSession = LogApplicationSession,
  D extends ApplicationDefinition = ApplicationDefinition> = {
  readonly definition: D
  describe(): Promise<ApplicationDescription>
  command(name: string, input?: unknown, options?: LogCommandOptions): ReturnType<S['submit']>
  query(name: keyof D['queries'] & string, input?: unknown): Promise<{
    readonly applicationId: string
    readonly revision: LogRevision
    readonly value: unknown
  }>
} & S

/** Route named queries through one captured view and commands through the log's normal submit path. */
export function bindApplicationSession<S extends BindableApplicationSession, D extends ApplicationDefinition>(session: S, definition: D): BoundApplicationSession<S, D> {
  const checked = defineApplication(definition)
  const description = describeApplication(checked)
  const methods = new Map<PropertyKey, unknown>()
  const command = async (name: string, input: unknown = {}, options: LogCommandOptions = {}) => {
    const route = Object.hasOwn(checked.commands, name) ? checked.commands[name] : undefined
    if (route !== undefined) return session.submit({ ...options, updates: [applicationCommand(route, input)] })
    if (session.command === undefined) throw Object.assign(new Error(`UNKNOWN_COMMAND:${name}`), { code: 'UNKNOWN_COMMAND' })
    return session.command(name, input, options)
  }
  const query = async (name: string, input: unknown = null) => {
    const binding = Object.hasOwn(checked.queries, name) ? checked.queries[name] : undefined
    if (binding === undefined) return session.query(name, input)
    const route = applicationQuery(binding, input)
    const view = await session.readView()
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
    // `'command' in session` says what reading it does
    has: (target, property) => property === 'definition' || property === 'command' || property === 'query' || property === 'describe' || Reflect.has(target, property),
  }) as BoundApplicationSession<S, D>
}
