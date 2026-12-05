import { canonicalEventPayload, canonicalJson, JSON_VALUE_LIMITS, type EventPayload } from '@chronolog/protocol'
import { check, recordDigest } from './codec.js'
import { checkedInputSchema, validateInput, type ApplicationInputSchema } from './input-schema.js'
export type { ApplicationInputSchema } from './input-schema.js'
function isArray(value: unknown): value is unknown[] { return Array.isArray(value) }
function object(value: unknown, keys: readonly string[]): void { check(value !== null && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)), 'APPLICATION_DESCRIPTION_INVALID') }

export type ApplicationInput<S extends ApplicationInputSchema> =
  ApplicationInputSchema extends S ? EventPayload :
  S extends true ? EventPayload :
  S extends { readonly anyOf: readonly (infer T extends ApplicationInputSchema)[] } ? ApplicationInput<T> :
  S extends { readonly type: 'string'; readonly enum: readonly (infer T extends string)[] } ? T :
  S extends { readonly type: 'string' } ? string :
  S extends { readonly type: 'number' | 'integer' } ? number :
  S extends { readonly type: 'boolean' } ? boolean :
  S extends { readonly type: 'null' } ? null :
  S extends { readonly type: 'array'; readonly items: infer T extends ApplicationInputSchema } ? readonly ApplicationInput<T>[] :
  S extends { readonly type: 'object'; readonly properties: infer P extends Readonly<Record<string, ApplicationInputSchema>> } ?
    { readonly [K in keyof P as K extends RequiredInputKeys<S> ? K : never]: ApplicationInput<P[K]> } &
    { readonly [K in keyof P as K extends RequiredInputKeys<S> ? never : K]?: ApplicationInput<P[K]> } &
    (S extends { readonly additionalProperties: true | ApplicationInputSchema } ? Readonly<Record<string, EventPayload>> : unknown) : never

type RequiredInputKeys<S> = S extends { readonly required: readonly (infer K extends string)[] } ? K : never

/** Validate, copy and freeze JSON. Accessors, prototypes, undefined, NaN and sparse arrays fail. */
export function parseApplicationInput(schema: ApplicationInputSchema, value: unknown): EventPayload {
  const checked = checkedInputSchema(schema)
  const copy = JSON.parse(canonicalJson(value as EventPayload, JSON_VALUE_LIMITS)) as EventPayload
  const result = validateInput(checked, copy)
  if (!result.ok) throw Object.assign(new Error(`APPLICATION_INPUT_INVALID:${result.detail}`), { code: 'APPLICATION_INPUT_INVALID', detail: result.code })
  return freeze(copy)
}

export function checkedApplicationInputSchema(value: ApplicationInputSchema): ApplicationInputSchema {
  return freeze(checkedInputSchema(value))
}

function freeze<T>(value: T): T {
  if (value !== null && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child)
    Object.freeze(value)
  }
  return value
}


export interface ApplicationDescription {
  readonly id: string
  readonly version: string
  readonly commands: readonly ApplicationEntryDescription[]
  readonly queries: readonly ApplicationEntryDescription[]
}
export interface ApplicationEntryDescription {
  readonly name: string
  readonly description: string
  readonly input: ApplicationInputSchema
}

/** One bounded, executable schema contract is used by peers, host metadata, and tools. */
export function validateApplicationDescription(value: ApplicationDescription): ApplicationDescription {
  const bytes = descriptionJson(value)
  check(new TextEncoder().encode(bytes).length <= 262_144, 'APPLICATION_DESCRIPTION_TOO_LARGE')
  const copy = JSON.parse(bytes) as ApplicationDescription
  object(copy, ['id', 'version', 'commands', 'queries'])
  for (const text of [copy.id, copy.version]) check(typeof text === 'string' && /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/u.test(text), 'APPLICATION_DEFINITION_ID_INVALID')
  for (const entries of [copy.commands, copy.queries]) {
    check(isArray(entries) && entries.length <= 128, 'APPLICATION_DEFINITION_TOO_LARGE')
    let previous = ''
    for (const entry of entries) {
      object(entry, ['name', 'description', 'input'])
      check(typeof entry.name === 'string' && /^[A-Za-z][A-Za-z0-9_./-]{0,511}$/u.test(entry.name) && !['__proto__', 'constructor', 'prototype'].includes(entry.name) && entry.name > previous, 'APPLICATION_DEFINITION_NAME_INVALID')
      previous = entry.name
      check(typeof entry.description === 'string' && entry.description.length <= 4096, 'APPLICATION_DESCRIPTION_INVALID')
      const checked = checkedApplicationInputSchema(entry.input)
      check(canonicalEventPayload(entry.input) === canonicalEventPayload(checked), 'APPLICATION_SCHEMA_NOT_CANONICAL')
    }
  }
  return freeze(copy)
}

/** Authenticates published schemas and semantic version without executable application code. */
export async function applicationDescriptionDigest(value: ApplicationDescription): Promise<string> {
  const description = validateApplicationDescription(value)
  return recordDigest(['application-description/v1', descriptionJson(description)])
}

function descriptionJson(value: ApplicationDescription): string {
  return canonicalJson(value as unknown as EventPayload, { maxBytes: 262_144, maxNodes: 65_536, maxDepth: 32 })
}
