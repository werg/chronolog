/**
 * Observation projections: what a page observation (`@chronolog/peer-session` `page-observation.ts`,
 * docs/PAGE_OBSERVATIONS.md) states about a folded topic, and coverage sets of fact ids.
 */
import { canonicalJson, normalizeJsonValue, type JsonValue } from '@chronolog/protocol'

const HASH = /^[0-9a-f]{64}$/u
const MAX_COVERAGE = 1_000_000
const MAX_PATH = 32

/** A projection has no host callbacks, ambient imports, diagnostics or hidden query state. */
export interface JsonPathObservationProjection {
  readonly kind: 'json-path'
  readonly topic: string
  readonly path: readonly (string | number)[]
}

export interface QueryObservationProjection {
  readonly kind:'query'
  readonly topic:string
  readonly input:JsonValue
}

export type ObservationProjection = JsonPathObservationProjection | QueryObservationProjection

function record(raw: unknown): Record<string, unknown> {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('OBSERVATION_INVALID')
  return raw as Record<string, unknown>
}

function keys(raw: Record<string, unknown>, expected: readonly string[]): void {
  if (Object.keys(raw).length !== expected.length || expected.some(key => !Object.hasOwn(raw, key))) throw new Error('OBSERVATION_INVALID')
}

/** Canonical set encoding; duplicates are rejected at the certificate boundary. */
export function observationCoverage(raw: readonly string[]): readonly string[] {
  if (!Array.isArray(raw) || raw.length > MAX_COVERAGE || raw.some(id => typeof id !== 'string' || !HASH.test(id))) throw new Error('OBSERVATION_COVERAGE_INVALID')
  return [...new Set<string>(raw)].sort()
}

export function observationCoverageRelation(candidate: readonly string[], required: readonly string[]): 'equal' | 'superset' | 'subset' | 'incomparable' {
  const a = new Set(observationCoverage(candidate)), b = new Set(observationCoverage(required))
  const aHasB = [...b].every(id => a.has(id)), bHasA = [...a].every(id => b.has(id))
  return aHasB ? bHasA ? 'equal' : 'superset' : bHasA ? 'subset' : 'incomparable'
}

export function normalizeObservationProjection(raw: unknown): ObservationProjection {
  const p = record(raw)
  if (p.kind === 'query') {
    keys(p,['kind','topic','input'])
    if (typeof p.topic!=='string' || p.topic.length===0 || p.topic.length>256) throw new Error('OBSERVATION_PROJECTION_INVALID')
    const input=normalizeJsonValue(p.input)
    if (canonicalJson(input).length>16384) throw new Error('OBSERVATION_PROJECTION_INVALID')
    return {kind:'query',topic:p.topic,input}
  }
  keys(p, ['kind', 'topic', 'path'])
  if (p.kind !== 'json-path' || typeof p.topic !== 'string' || p.topic.length === 0 || p.topic.length > 256 ||
      !Array.isArray(p.path) || p.path.length > MAX_PATH || p.path.some(key =>
        !(typeof key === 'string' && key.length <= 256) && !(typeof key === 'number' && Number.isSafeInteger(key) && key >= 0))) throw new Error('OBSERVATION_PROJECTION_INVALID')
  return { kind: 'json-path', topic: p.topic, path: [...(p.path as (string | number)[])] }
}

/** Missing and JSON null are different statements. Paths never traverse inherited properties. */
export function projectObservation(topics: Readonly<Record<string, JsonValue>>, projection: ObservationProjection): { readonly present: boolean; readonly value: JsonValue } {
  const p = normalizeObservationProjection(projection)
  if (p.kind === 'query') throw new Error('OBSERVATION_QUERY_REQUIRES_KERNEL')
  if (!Object.hasOwn(topics, p.topic)) return { present: false, value: null }
  let value: JsonValue = topics[p.topic]!
  for (const key of p.path) {
    if (value === null || typeof value !== 'object' ||
        (Array.isArray(value) ? typeof key !== 'number' || key >= value.length : typeof key !== 'string') ||
        !Object.hasOwn(value, key)) return { present: false, value: null }
    value = (value as Record<string | number, JsonValue>)[key]!
  }
  return { present: true, value: structuredClone(value) }
}
