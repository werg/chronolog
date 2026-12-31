// SPDX-License-Identifier: MIT
// Self-documenting introspection over a Chronolog ApplicationDefinition: produces a
// deterministic catalog of declared commands and queries with JSON Schema definitions and
// concrete example payloads so CLIs, MCP servers, and coding agents never guess inputs.

import type { ApplicationCommand, ApplicationDefinition, ApplicationInputSchema, ApplicationQuery } from './definition.js'

export interface ApplicationRouteDoc {
  readonly name: string
  readonly kind: 'command' | 'query'
  readonly access: 'read' | 'write'
  readonly topic: string
  readonly target: string
  readonly description: string
  readonly inputSchema: ApplicationInputSchema
  readonly exampleInput: unknown
}

export interface ApplicationIntrospection {
  readonly id: string
  readonly version: string
  readonly topics: readonly string[]
  readonly commands: readonly ApplicationRouteDoc[]
  readonly queries: readonly ApplicationRouteDoc[]
  readonly routes: readonly ApplicationRouteDoc[]
}

const MAX_EXAMPLE_DEPTH = 6

/**
 * Synthesize a minimal, valid concrete example input from an `ApplicationInputSchema` so
 * `api describe` and agent skill prompts can show a copy-pasteable invocation immediately.
 */
export function exampleFromInputSchema(schema: unknown, depth = 0): unknown {
  if (depth > MAX_EXAMPLE_DEPTH || schema === null || typeof schema !== 'object') return {}
  const s = schema as Record<string, unknown>
  if (Object.prototype.hasOwnProperty.call(s, 'const')) return s.const
  if (Object.prototype.hasOwnProperty.call(s, 'default')) return s.default
  if (Array.isArray(s.enum) && s.enum.length > 0) return s.enum[0]
  if (Array.isArray(s.anyOf) && s.anyOf.length > 0) return exampleFromInputSchema(s.anyOf[0], depth + 1)
  if (Array.isArray(s.oneOf) && s.oneOf.length > 0) return exampleFromInputSchema(s.oneOf[0], depth + 1)

  const kind: unknown = Array.isArray(s.type) ? (s.type as readonly unknown[])[0] : s.type
  if (kind === 'null') return null
  if (kind === 'boolean') return false
  if (kind === 'integer') {
    const min = typeof s.minimum === 'number' && Number.isFinite(s.minimum) ? Math.ceil(s.minimum) : 0
    return Math.max(0, min)
  }
  if (kind === 'number') {
    const min = typeof s.minimum === 'number' && Number.isFinite(s.minimum) ? s.minimum : 0
    return min
  }
  if (kind === 'string') {
    const minLen = typeof s.minLength === 'number' && s.minLength > 0 ? s.minLength : 0
    if (typeof s.pattern === 'string' && s.pattern.includes('[a-z]')) return 'example'
    if (minLen >= 64) return '0'.repeat(minLen)
    return minLen > 0 ? 'example'.padEnd(minLen, 'x').slice(0, Math.max(7, minLen)) : 'example'
  }
  if (kind === 'array') {
    const minItems = typeof s.minItems === 'number' && s.minItems > 0 ? Math.min(s.minItems, 2) : 0
    if (minItems === 0) return []
    const itemExample = exampleFromInputSchema(s.items, depth + 1)
    return Array.from({ length: minItems }, () => itemExample)
  }
  if (kind === 'object' || s.properties) {
    const props = (s.properties && typeof s.properties === 'object' ? s.properties : {}) as Record<string, unknown>
    const required = new Set(Array.isArray(s.required) ? s.required.filter((k): k is string => typeof k === 'string') : [])
    const out: Record<string, unknown> = {}
    const keys = required.size > 0 ? Object.keys(props).filter(k => required.has(k)) : Object.keys(props).slice(0, 4)
    for (const key of keys) {
      out[key] = exampleFromInputSchema(props[key], depth + 1)
    }
    return out
  }
  return {}
}

function describeCommand(name: string, cmd: ApplicationCommand<unknown>): ApplicationRouteDoc {
  return Object.freeze({
    name,
    kind: 'command',
    access: 'write',
    topic: cmd.topic,
    target: cmd.command,
    description: cmd.description,
    inputSchema: cmd.input,
    exampleInput: exampleFromInputSchema(cmd.input),
  })
}

function describeQuery(name: string, query: ApplicationQuery<unknown>): ApplicationRouteDoc {
  return Object.freeze({
    name,
    kind: 'query',
    access: 'read',
    topic: query.topic,
    target: query.query,
    description: query.description,
    inputSchema: query.input,
    exampleInput: exampleFromInputSchema(query.input),
  })
}

/**
 * Produce a sorted, deterministic self-description of a Chronolog `ApplicationDefinition`.
 */
export function introspectApplication(definition: ApplicationDefinition): ApplicationIntrospection {
  const commandNames = Object.keys(definition.commands ?? {}).sort()
  const queryNames = Object.keys(definition.queries ?? {}).sort()
  const commands = commandNames.map(name => describeCommand(name, definition.commands[name]!))
  const queries = queryNames.map(name => describeQuery(name, definition.queries[name]!))
  const topics = [...new Set([...commands.map(c => c.topic), ...queries.map(q => q.topic)])].sort()
  const routes = [...queries, ...commands]
  return Object.freeze({
    id: definition.id,
    version: definition.version,
    topics: Object.freeze(topics),
    commands: Object.freeze(commands),
    queries: Object.freeze(queries),
    routes: Object.freeze(routes),
  })
}

/** Look up a single declared command or query route by name (exact or `command:<name>` / `query:<name>`). */
export function describeApplicationRoute(
  definition: ApplicationDefinition,
  name: string,
): ApplicationRouteDoc | null {
  const trimmed = String(name ?? '').trim()
  if (!trimmed) return null
  if (trimmed.startsWith('command:')) {
    const key = trimmed.slice('command:'.length)
    const cmd = Object.prototype.hasOwnProperty.call(definition.commands ?? {}, key) ? definition.commands[key] : undefined
    return cmd ? describeCommand(key, cmd) : null
  }
  if (trimmed.startsWith('query:')) {
    const key = trimmed.slice('query:'.length)
    const query = Object.prototype.hasOwnProperty.call(definition.queries ?? {}, key) ? definition.queries[key] : undefined
    return query ? describeQuery(key, query) : null
  }
  if (Object.prototype.hasOwnProperty.call(definition.queries ?? {}, trimmed)) {
    return describeQuery(trimmed, definition.queries[trimmed]!)
  }
  if (Object.prototype.hasOwnProperty.call(definition.commands ?? {}, trimmed)) {
    return describeCommand(trimmed, definition.commands[trimmed]!)
  }
  return null
}
