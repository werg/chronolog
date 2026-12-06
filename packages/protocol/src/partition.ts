/**
 * Partition-scoped settlement domains: the one implementation shared by host TypeScript
 * (`@chronolog/authority/settlement`, `@chronolog/protocol`) and the on-log `chronolog/admission`
 * program (`tools/compile-std-programs.mjs`). Import nothing here but `standard-constants.ts`.
 */
import { HASH_HEX } from './standard-constants.js'

/** Partition-scoped settlement domain: whole log, public control, one encrypted key group, or a disjoint public topic set. */
export type Partition =
  | 'public'
  | 'log'
  | { readonly kind: 'group'; readonly group: string }
  | { readonly kind: 'topics'; readonly topics: readonly string[] }

const TOPIC_NAME = /^[A-Za-z0-9_./-]{1,256}$/u

/** Validate and canonically normalize a settlement scope (topics sorted once), or return null. */
export function normalizePartitionOrNull(raw: unknown): Partition | null {
  if (raw === 'public' || raw === 'log') return raw
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const value = raw as Readonly<Record<string, unknown>>
  const keys = Object.keys(value)
  if (value.kind === 'group') {
    if (keys.length !== 2 || !Object.prototype.hasOwnProperty.call(value, 'group')) return null
    if (typeof value.group !== 'string' || (value.group !== 'default' && !HASH_HEX.test(value.group))) return null
    return { kind: 'group', group: value.group }
  }
  if (value.kind === 'topics') {
    if (keys.length !== 2 || !Object.prototype.hasOwnProperty.call(value, 'topics')) return null
    if (!Array.isArray(value.topics) || value.topics.length < 1 || value.topics.length > 16) return null
    const topics: string[] = []
    for (const item of value.topics) {
      if (typeof item !== 'string' || item.startsWith('$') || !TOPIC_NAME.test(item)) return null
      topics.push(item)
    }
    topics.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    for (let i = 1; i < topics.length; i++) if (topics[i] === topics[i - 1]) return null
    return { kind: 'topics', topics }
  }
  return null
}

/** Validate and canonically normalize a settlement scope, throwing on invalid input. */
export function normalizePartition(raw: unknown): Partition {
  if (raw !== 'public' && raw !== 'log' && (raw === null || typeof raw !== 'object' || Array.isArray(raw))) {
    throw new Error('SETTLEMENT_OBJECT_INVALID')
  }
  const normalized = normalizePartitionOrNull(raw)
  if (normalized === null) throw new Error('CONSENSUS_PARTITION_INVALID')
  return normalized
}

/** Canonical map key for an already-normalized settlement scope. */
export function partitionKey(scope: Partition): string {
  if (scope === 'public' || scope === 'log') return scope
  return scope.kind === 'group' ? `group:${scope.group}` : `topics:${scope.topics.join(',')}`
}

/** True when two normalized settlement scopes represent the exact same domain. */
export function partitionsEqual(a: Partition, b: Partition): boolean {
  return partitionKey(a) === partitionKey(b)
}

/** True when two normalized settlement scopes overlap and therefore cannot co-exist in one log. */
export function partitionsOverlap(a: Partition, b: Partition): boolean {
  if (a === 'log' || b === 'log') return true
  if (a === 'public' || b === 'public') return a === b
  if (a.kind !== b.kind) return true
  if (a.kind === 'group' && b.kind === 'group') return a.group === b.group
  if (a.kind === 'topics' && b.kind === 'topics') {
    const set = new Set(a.topics)
    return b.topics.some(topic => set.has(topic))
  }
  return true
}

/** A replay or snapshot's partition: the whole log, or only its public control partition. */
export type ReplayPartition = Extract<Partition, 'log' | 'public'>

/** The claim kind sealing a replay of a partition: `control` for the public control partition, else `state`. */
export function replayClaimKind(partition: ReplayPartition): 'state' | 'control' {
  return partition === 'public' ? 'control' : 'state'
}
