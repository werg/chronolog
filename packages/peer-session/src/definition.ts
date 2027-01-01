import { canonicalJson, normalizeJsonValue, type EventPayload, type JsonValue, type TopicUpdate } from '@chronolog/protocol'
import {
  applicationDescriptionDigest,
  checkedApplicationInputSchema,
  parseApplicationInput,
  recordDigest,
  validateApplicationDescription,
  type ApplicationDescription,
  type ApplicationInput,
  type ApplicationInputSchema,
} from '@chronolog/authority'

export { parseApplicationInput, type ApplicationDescription, type ApplicationInput, type ApplicationInputSchema } from '@chronolog/authority'
export {
  commandNeeds,
  describeApplicationRoute,
  exampleFromInputSchema,
  introspectApplication,
  type ApplicationIntrospection,
  type ApplicationRouteDoc,
  type CommandNeeds,
} from './application-introspect.js'

/** A serializable invocation of code pinned by the topic's authenticated definition. */
export interface ApplicationCommand<Input = never> {
  readonly description: string
  readonly input: ApplicationInputSchema
  readonly topic: string
  readonly command: string
  readonly _input?: Input
}

/** Queries execute in the same pinned runtime over an immutable revision. */
export interface ApplicationQuery<Input = never, Result = unknown, View = unknown> {
  readonly description: string
  readonly input: ApplicationInputSchema
  readonly topic: string
  readonly query: string
  readonly _input?: Input
  readonly _result?: Result
  readonly _view?: View
}

export interface ApplicationExecution {
  /** Content identity of the complete runtime profile, including builtins and limits. */
  readonly runtime: string
  /** Topic name to pinned executable package; packages commit their transitive imports. */
  readonly programs: Readonly<Record<string, string>>
}

export interface ApplicationDefinition<
  Commands extends Readonly<Record<string, ApplicationCommand<unknown>>> = Readonly<Record<string, ApplicationCommand<unknown>>>,
  Queries extends Readonly<Record<string, ApplicationQuery<unknown>>> = Readonly<Record<string, ApplicationQuery<unknown>>>,
> {
  readonly id: string
  readonly version: string
  readonly commands: Commands
  readonly queries: Queries
  /** Needed for an executable identity; an interface alone never identifies code. */
  readonly execution?: ApplicationExecution
}

const NAME = /^[A-Za-z][A-Za-z0-9_./-]{0,127}$/u
const validTopic = (value: string): boolean => value.length > 0 && value.length <= 256 && [...value].every(character => {
  const code = character.codePointAt(0)!
  return code > 0x20 && code !== 0x7f
})
const REF = /^(?:cas:sha256-)?[0-9a-f]{64}$/u
const RESERVED = new Set(['__proto__', 'constructor', 'prototype'])
const fail = (code: string): never => { throw Object.assign(new Error(code), { code }) }

function frozen<T>(value: T): T {
  if (value !== null && typeof value === 'object') {
    for (const item of Object.values(value)) frozen(item)
    Object.freeze(value)
  }
  return value
}

function checkedRoute(options: { readonly description: string; readonly input: ApplicationInputSchema; readonly topic: string }, name: unknown, kind: 'command' | 'query') {
  if (typeof options.description !== 'string' || options.description.length > 4096 ||
    typeof options.topic !== 'string' || !validTopic(options.topic) || RESERVED.has(options.topic) ||
    typeof name !== 'string' || !NAME.test(name) || RESERVED.has(name) ||
    Object.keys(options).some(key => !['description', 'input', 'topic', kind].includes(key))) fail(`APPLICATION_${kind.toUpperCase()}_INVALID`)
  return frozen({ description: options.description, input: structuredClone(checkedApplicationInputSchema(options.input)), topic: options.topic })
}

export function defineCommand<const S extends ApplicationInputSchema>(options: {
  readonly description: string
  readonly input: S
  readonly topic: string
  readonly command: string
}): ApplicationCommand<ApplicationInput<S>> {
  return Object.freeze({ ...checkedRoute(options, options.command, 'command'), command: options.command })
}

export function defineQuery<const S extends ApplicationInputSchema, Result = unknown>(options: {
  readonly description: string
  readonly input: S
  readonly topic: string
  readonly query: string
}): ApplicationQuery<ApplicationInput<S>, Result> {
  return Object.freeze({ ...checkedRoute(options, options.query, 'query'), query: options.query })
}

/**
 * Curried helper for declaring a query with an explicit `Result` type while inferring
 * the input type from the `input` schema literal.
 */
export function typedQuery<Result>(): <const S extends ApplicationInputSchema>(options: {
  readonly description: string
  readonly input: S
  readonly topic: string
  readonly query: string
}) => ApplicationQuery<ApplicationInput<S>, Result> {
  return <const S extends ApplicationInputSchema>(options: {
    readonly description: string
    readonly input: S
    readonly topic: string
    readonly query: string
  }): ApplicationQuery<ApplicationInput<S>, Result> => defineQuery<S, Result>(options)
}

/** Construct only the signed invocation; application meaning lives in the pinned program. */
export function applicationCommand(command: ApplicationCommand<unknown>, value: unknown): TopicUpdate {
  return { topic: command.topic, input: { command: command.command, arguments: normalizeJsonValue(parseApplicationInput(command.input, value)) } }
}

export function applicationQuery(query: ApplicationQuery<unknown>, value: unknown): { readonly topic: string; readonly input: JsonValue } {
  return { topic: query.topic, input: { query: query.query, arguments: normalizeJsonValue(parseApplicationInput(query.input, value)) } }
}

function checkedExecution(execution: ApplicationExecution, topics: readonly string[]): ApplicationExecution {
  if (execution === null || typeof execution !== 'object' || typeof execution.runtime !== 'string' || !REF.test(execution.runtime) ||
    execution.programs === null || typeof execution.programs !== 'object' || Array.isArray(execution.programs) ||
    Object.keys(execution).some(key => key !== 'runtime' && key !== 'programs')) fail('APPLICATION_EXECUTION_INVALID')
  const programs = Object.fromEntries(Object.entries(execution.programs).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))
  for (const [topic, reference] of Object.entries(programs)) {
    if (!validTopic(topic) || RESERVED.has(topic) || typeof reference !== 'string' || !REF.test(reference)) fail('APPLICATION_EXECUTION_INVALID')
  }
  if (topics.some(topic => !Object.hasOwn(programs, topic))) fail('APPLICATION_EXECUTION_PROGRAM_MISSING')
  return frozen({ runtime: execution.runtime, programs })
}

export function defineApplication<
  const Commands extends Readonly<Record<string, ApplicationCommand<unknown>>>,
  const Queries extends Readonly<Record<string, ApplicationQuery<unknown>>>,
>(definition: ApplicationDefinition<Commands, Queries>): ApplicationDefinition<Commands, Queries> {
  for (const value of [definition.id, definition.version]) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/u.test(value)) fail('APPLICATION_DEFINITION_ID_INVALID')
  }
  for (const [kind, entries] of [['command', definition.commands], ['query', definition.queries]] as const) {
    if (!entries || typeof entries !== 'object' || Array.isArray(entries)) fail('APPLICATION_DEFINITION_INVALID')
    const names = Object.keys(entries)
    if (names.length > 128) fail('APPLICATION_DEFINITION_TOO_LARGE')
    for (const name of names) {
      if (!/^[A-Za-z][A-Za-z0-9_.-]{0,127}$/u.test(name) || RESERVED.has(name)) fail('APPLICATION_DEFINITION_NAME_INVALID')
      const entry = entries[name]!
      checkedRoute(entry, kind === 'command' ? (entry as ApplicationCommand<unknown>).command : (entry as ApplicationQuery<unknown>).query, kind)
    }
  }
  const topics = [...Object.values(definition.commands), ...Object.values(definition.queries)].map(entry => entry.topic)
  return Object.freeze({ id: definition.id, version: definition.version,
    commands: frozen(structuredClone(definition.commands)), queries: frozen(structuredClone(definition.queries)),
    ...(definition.execution === undefined ? {} : { execution: checkedExecution(definition.execution, topics) }) })
}

export function describeApplication(definition: ApplicationDefinition): ApplicationDescription {
  const describe = (entries: Readonly<Record<string, { readonly description: string; readonly input: ApplicationInputSchema }>>) =>
    Object.keys(entries).sort().map(name => ({ name, description: entries[name]!.description, input: checkedApplicationInputSchema(entries[name]!.input) }))
  return validateApplicationDescription({ id: definition.id, version: definition.version, commands: describe(definition.commands), queries: describe(definition.queries) })
}

/** Human-facing interface identity, deliberately separate from executable identity. */
export function applicationInterfaceDigest(definition: ApplicationDefinition): Promise<string> {
  return applicationDescriptionDigest(describeApplication(definition))
}

/** Code, runtime, schemas and routes are all committed. Missing code identity fails closed. */
export async function applicationDefinitionDigest(definition: ApplicationDefinition): Promise<string> {
  const checked = defineApplication(definition)
  if (checked.execution === undefined) fail('APPLICATION_EXECUTION_REQUIRED')
  return recordDigest(['chronolog/application-definition/v1', canonicalJson(checked as unknown as EventPayload)])
}
