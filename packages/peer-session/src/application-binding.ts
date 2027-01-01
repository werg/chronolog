import type { LogApplicationSession, LogReadView, LogRevision, LogSubmission, ReadViewOptions } from './log-application.js'
import {
  applicationCommand,
  applicationQuery,
  commandNeeds,
  defineApplication,
  describeApplication,
  type ApplicationCommand,
  type ApplicationDefinition,
  type ApplicationDescription,
  type ApplicationQuery,
} from './definition.js'

export type LogCommandOptions = Omit<LogSubmission, 'updates'>

export type CommandInputOf<C> = C extends ApplicationCommand<infer I> ? I : unknown
export type QueryInputOf<Q> = Q extends ApplicationQuery<infer I, unknown> ? I : unknown
export type QueryResultOf<Q> = Q extends ApplicationQuery<unknown, infer R> ? R : unknown

export interface BindableApplicationSession {
  readonly applicationId: string
  submit(input: LogSubmission): Promise<unknown>
  command?(name: string, input?: unknown, options?: LogCommandOptions): Promise<unknown>
  query(name: string, input: unknown): Promise<unknown>
  needOf?(topic: string, command: string): Promise<string | null>
  readView(options?: ReadViewOptions): Promise<Pick<LogReadView, 'revision' | 'query'> & { release(): void | Promise<void> }>
}

/** An application's interface as it is on one log: with the word that each command needs there, where its topic's program can be asked (`commandNeeds`). */
export interface BoundApplicationDescription extends Omit<ApplicationDescription, 'commands'> {
  readonly commands: readonly (ApplicationDescription['commands'][number] & { readonly needs?: string })[]
}

export type BoundApplicationSession<
  S extends BindableApplicationSession = LogApplicationSession,
  D extends ApplicationDefinition = ApplicationDefinition,
> = {
  readonly definition: D
  describe(): Promise<BoundApplicationDescription>
  command<K extends keyof D['commands'] & string>(
    name: K,
    input?: CommandInputOf<D['commands'][K]>,
    options?: LogCommandOptions,
  ): ReturnType<S['submit']>
  query<K extends keyof D['queries'] & string>(
    name: K,
    input?: QueryInputOf<D['queries'][K]>,
  ): Promise<{
    readonly applicationId: string
    readonly revision: LogRevision
    readonly value: QueryResultOf<D['queries'][K]>
  }>
} & Omit<S, 'command' | 'query' | 'describe' | 'definition'>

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
    const view = await session.readView({ topics: [route.topic] })
    try { return { applicationId: session.applicationId, revision: view.revision, value: await view.query(route.topic, route.input) } }
    finally { await view.release() }
  }
  const describe = async (): Promise<BoundApplicationDescription> => {
    const needs = session.needOf === undefined ? {} : await commandNeeds(checked, { needOf: (topic, name) => session.needOf!(topic, name) }), { commands, ...rest } = structuredClone(description)
    return { ...rest, commands: commands.map(entry => Object.hasOwn(needs, entry.name) ? { ...entry, needs: needs[entry.name]! } : entry) }
  }
  return new Proxy(session, {
    get(target, property) {
      if (property === 'definition') return checked
      if (property === 'command') return command
      if (property === 'query') return query
      if (property === 'describe') return describe
      if (methods.has(property)) return methods.get(property)
      const value = Reflect.get(target, property, target) as unknown
      if (typeof value !== 'function') return value
      const bound = value.bind(target) as unknown
      methods.set(property, bound)
      return bound
    },
    // `'command' in session` says what reading it does
    has: (target, property) => property === 'definition' || property === 'command' || property === 'query' || property === 'describe' || Reflect.has(target, property),
  }) as unknown as BoundApplicationSession<S, D>
}
