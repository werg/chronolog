import { JSON_VALUE_LIMITS } from '../../canonical/src/json-limits.js'

/** Pure application-schema language. The same code is compiled into chronolog/schema. */
export type ApplicationInputSchema = true | ((
  | { readonly type: 'string'; readonly minLength?: number; readonly maxLength?: number; readonly enum?: readonly string[]; readonly pattern?: string }
  | { readonly type: 'number' | 'integer'; readonly minimum?: number; readonly maximum?: number }
  | { readonly type: 'boolean' | 'null' }
  | { readonly type: 'array'; readonly items: ApplicationInputSchema; readonly minItems?: number; readonly maxItems?: number }
  | { readonly type: 'object'; readonly properties: Readonly<Record<string, ApplicationInputSchema>>; readonly required?: readonly string[]; readonly additionalProperties?: false | ApplicationInputSchema }
  | { readonly anyOf: readonly ApplicationInputSchema[] }
) & { readonly description?: string })
type Json = null | boolean | number | string | readonly Json[] | { readonly [key: string]: Json }
export type InputValidation = { readonly ok: true } | { readonly ok: false; readonly code: string; readonly detail: string }
const own = (value: object, key: PropertyKey): boolean => Object.hasOwn(value, key)
const fail = (code = 'APPLICATION_SCHEMA_INVALID'): never => { throw new Error(code) }
const record = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value) && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)

const SCHEMA_LIMITS = Object.freeze({ maxBytes: 65_536, maxNodes: 4096, maxDepth: 32 })

/** Validate shape and canonical JSON size in one bounded traversal without a second full copy. */
function isJson(value: unknown, limits = JSON_VALUE_LIMITS): value is Json {
  let nodes = 0, bytes = 0
  const text = (value: string): boolean => {
    if (bytes + value.length + 2 > limits.maxBytes) return false
    bytes += 2
    for (let index = 0; index < value.length; index++) {
      const code = value.charCodeAt(index)
      if (code === 34 || code === 92) bytes += 2
      else if (code < 32) bytes += code === 8 || code === 9 || code === 10 || code === 12 || code === 13 ? 2 : 6
      else if (code < 128) bytes++
      else if (code < 2048) bytes += 2
      else if (code >= 0xd800 && code <= 0xdbff && value.charCodeAt(index + 1) >= 0xdc00 && value.charCodeAt(index + 1) <= 0xdfff) { bytes += 4; index++ }
      else bytes += code >= 0xd800 && code <= 0xdfff ? 6 : 3
      if (bytes > limits.maxBytes) return false
    }
    return bytes <= limits.maxBytes
  }
  const visit = (item: unknown, depth: number): boolean => {
    if (++nodes > limits.maxNodes || depth > limits.maxDepth || bytes > limits.maxBytes) return false
    if (item === null || typeof item === 'boolean') { bytes += item === false ? 5 : 4; return bytes <= limits.maxBytes }
    if (typeof item === 'string') return text(item)
    if (typeof item === 'number') { bytes += String(item).length; return Number.isFinite(item) && bytes <= limits.maxBytes }
    if (Array.isArray(item)) {
      if (item.length >= limits.maxNodes || Reflect.ownKeys(item).length !== item.length + 1) return false
      bytes += 2 + Math.max(0, item.length - 1)
      for (let index = 0; index < item.length; index++) {
        const descriptor = Object.getOwnPropertyDescriptor(item, index)
        if (descriptor === undefined || !own(descriptor, 'value') || descriptor.enumerable !== true || !visit(descriptor.value, depth + 1)) return false
      }
      return bytes <= limits.maxBytes
    }
    if (!record(item)) return false
    const keys = Object.keys(item)
    if (Reflect.ownKeys(item).length !== keys.length) return false
    bytes += 2 + Math.max(0, keys.length - 1) + keys.length
    for (const key of keys) {
      const descriptor = Object.getOwnPropertyDescriptor(item, key)!
      if (!own(descriptor, 'value') || !text(key) || !visit(descriptor.value, depth + 1)) return false
    }
    return bytes <= limits.maxBytes
  }
  return visit(value, 0)
}

/** Anchored literals/classes, fixed repetitions and at most one variable repetition.
 * Groups, choices and backreferences are excluded; wider alternatives use anyOf. */
function checkedPattern(value: unknown): string {
  if (typeof value !== 'string' || value.length < 2 || value.length > 512 || value[0] !== '^' || value.at(-1) !== '$') return fail()
  let variable = 0
  for (let index = 1; index < value.length - 1; index++) {
    const character = value[index]!
    if ('()|^$*+?{}'.includes(character)) return fail()
    if (character === '\\') {
      if (++index >= value.length - 1 || /[1-9k]/u.test(value[index]!)) return fail()
    } else if (character === '[') {
      let closed = false
      for (++index; index < value.length - 1; index++) {
        if (value[index] === '\\') { index++; continue }
        if (value[index] === ']') { closed = true; break }
      }
      if (!closed) return fail()
    }
    const next = value[index + 1]
    if (next === '*' || next === '+' || next === '?') { variable++; index++ }
    else if (next === '{') {
      const match = /^\{(\d+)(?:,(\d*))?\}/u.exec(value.slice(index + 1))
      if (match === null) return fail()
      const minimum = Number(match[1]), maximum = match[2] === undefined ? minimum : match[2] === '' ? 65_536 : Number(match[2])
      if (!Number.isSafeInteger(minimum) || !Number.isSafeInteger(maximum) || minimum > maximum || maximum > 65_536) return fail()
      if (minimum !== maximum) variable++
      index += match[0].length
    }
    if (variable > 1) return fail()
  }
  try { new RegExp(value, 'u') } catch { return fail() }
  return value
}

/** Validate and normalize the language itself before inspecting application values. */
export function checkedInputSchema(value: unknown): ApplicationInputSchema {
  if (!isJson(value, SCHEMA_LIMITS)) return fail()
  let nodes = 0
  const visit = (schema: unknown, depth: number): ApplicationInputSchema => {
    if (++nodes > 256 || depth > 16) return fail()
    if (schema === true) return true
    if (!record(schema)) return fail()
    const keys = new Set(['description']), normalized: Record<string, unknown> = { ...schema }
    const allow = (...names: string[]): void => { for (const name of names) keys.add(name) }
    const bound = (value: unknown, max: number): void => { if (value !== undefined && (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value > max)) fail() }
    if (schema.description !== undefined && (typeof schema.description !== 'string' || schema.description.length > 4096)) return fail()
    if (own(schema, 'anyOf')) {
      allow('anyOf')
      if (!Array.isArray(schema.anyOf) || schema.anyOf.length < 1 || schema.anyOf.length > 16) return fail()
      normalized.anyOf = schema.anyOf.map(option => visit(option, depth + 1))
    } else {
      allow('type')
      switch (schema.type) {
        case 'string':
          allow('minLength', 'maxLength', 'enum', 'pattern'); bound(schema.minLength, JSON_VALUE_LIMITS.maxBytes); bound(schema.maxLength, JSON_VALUE_LIMITS.maxBytes)
          if (Number(schema.minLength ?? 0) > Number(schema.maxLength ?? JSON_VALUE_LIMITS.maxBytes)) return fail()
          if (schema.enum !== undefined && (!Array.isArray(schema.enum) || schema.enum.length === 0 || schema.enum.length > 256 || schema.enum.some(item => typeof item !== 'string'))) return fail()
          if (Array.isArray(schema.enum)) normalized.enum = [...schema.enum as readonly string[]]
          if (schema.pattern !== undefined) normalized.pattern = checkedPattern(schema.pattern)
          break
        case 'number': case 'integer':
          allow('minimum', 'maximum')
          if ([schema.minimum, schema.maximum].some(value => value !== undefined && (typeof value !== 'number' || !Number.isFinite(value))) || Number(schema.minimum ?? -Infinity) > Number(schema.maximum ?? Infinity)) return fail()
          break
        case 'boolean': case 'null': break
        case 'array':
          allow('items', 'minItems', 'maxItems'); bound(schema.minItems, JSON_VALUE_LIMITS.maxNodes); bound(schema.maxItems, JSON_VALUE_LIMITS.maxNodes)
          if (Number(schema.minItems ?? 0) > Number(schema.maxItems ?? JSON_VALUE_LIMITS.maxNodes)) return fail()
          normalized.items = visit(schema.items, depth + 1); break
        case 'object':
          allow('properties', 'required', 'additionalProperties')
          if (!record(schema.properties)) return fail()
          normalized.properties = Object.fromEntries(Object.entries(schema.properties).map(([name, child]) => [name, visit(child, depth + 1)]))
          if (schema.required !== undefined && (!Array.isArray(schema.required) || schema.required.some(name => typeof name !== 'string' || !own(schema.properties as object, name)) || new Set(schema.required).size !== schema.required.length)) return fail()
          if (Array.isArray(schema.required)) normalized.required = [...schema.required as readonly string[]]
          normalized.additionalProperties = schema.additionalProperties === undefined || schema.additionalProperties === false ? false : visit(schema.additionalProperties, depth + 1)
          break
        default: return fail('APPLICATION_SCHEMA_UNSUPPORTED')
      }
    }
    if (Object.keys(schema).some(key => !keys.has(key))) return fail('APPLICATION_SCHEMA_UNSUPPORTED')
    return normalized as ApplicationInputSchema
  }
  return visit(value, 0)
}

/** One bounded validator for tools, native owners, browser owners and pinned programs. */
export function validateInput(schema: unknown, value: unknown, path = '$'): InputValidation {
  let checked: ApplicationInputSchema
  try { checked = checkedInputSchema(schema) } catch { return { ok: false, code: 'schema:invalid', detail: 'Invalid application input schema' } }
  if (!isJson(value)) return { ok: false, code: 'schema:json', detail: path + ' must be bounded canonical JSON' }
  let visits = 0
  const visit = (spec: ApplicationInputSchema, item: Json, path: string): InputValidation => {
    const invalid = (code: string, message: string): InputValidation => ({ ok: false, code: 'schema:' + code, detail: path + ' ' + message })
    if (++visits > JSON_VALUE_LIMITS.maxNodes * 16) return invalid('complexity', 'exceeds the validation work limit')
    if (spec === true) return { ok: true }
    if ('anyOf' in spec) { for (const alternative of spec.anyOf) if (visit(alternative, item, path).ok) return { ok: true }; return invalid('any_of', 'does not match a declared alternative') }
    const actual = item === null ? 'null' : Array.isArray(item) ? 'array' : typeof item
    if (spec.type !== actual && !(spec.type === 'integer' && typeof item === 'number' && Number.isSafeInteger(item))) return invalid('type', 'expected ' + spec.type + ', got ' + actual)
    if (spec.type === 'string') {
      const text = item as string
      let length = 0
      for (let index = 0; index < text.length; index++, length++) if (text.codePointAt(index)! > 0xffff) index++
      if (length < (spec.minLength ?? 0)) return invalid('min_length', 'is too short')
      if (length > (spec.maxLength ?? JSON_VALUE_LIMITS.maxBytes)) return invalid('max_length', 'is too long')
      if (spec.enum !== undefined && !spec.enum.includes(text)) return invalid('enum', 'must be one of enum values')
      if (spec.pattern !== undefined && !new RegExp(spec.pattern, 'u').test(text)) return invalid('pattern', 'does not match pattern')
    } else if (spec.type === 'number' || spec.type === 'integer') {
      if ((item as number) < (spec.minimum ?? -Infinity)) return invalid('minimum', 'is below minimum')
      if ((item as number) > (spec.maximum ?? Infinity)) return invalid('maximum', 'is above maximum')
    } else if (spec.type === 'array') {
      const items = item as readonly Json[]
      if (items.length < (spec.minItems ?? 0)) return invalid('min_items', 'has too few items')
      if (items.length > (spec.maxItems ?? JSON_VALUE_LIMITS.maxNodes)) return invalid('max_items', 'has too many items')
      for (let index = 0; index < items.length; index++) { const result = visit(spec.items, items[index]!, `${path}[${index}]`); if (!result.ok) return result }
    } else if (spec.type === 'object') {
      const object = item as Readonly<Record<string, Json>>
      for (const required of spec.required ?? []) if (!own(object, required)) return invalid('required', required + ' is required')
      for (const [name, child] of Object.entries(object)) {
        const rule = own(spec.properties, name) ? spec.properties[name]! : spec.additionalProperties ?? false
        if (rule === false) return invalid('additional_property', name + ' is not allowed')
        const result = visit(rule, child, `${path}.${name}`); if (!result.ok) return result
      }
    }
    return { ok: true }
  }
  return visit(checked, value, path)
}
