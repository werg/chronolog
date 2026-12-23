/** The reducer runtime manifest and the per-call limits of reducer-hosted programs. */
import { JSON_VALUE_LIMITS } from '@chronolog/canonical'
import type { JsonValue } from './json.js'

/**
 * Control topics: written by public operations only, read in the public context by nested queries.
 * Each is named by a std program: `$reducers` (publications), `$keys` and `$publications` (groups,
 * keybox, publications, source), `$builders` (builders, publications).
 */
export const CONTROL_TOPICS = Object.freeze([
  '$reducers',
  '$keys',
  '$publications',
  '$builders',
] as const)

const CONTROL_TOPIC_SET = new Set<string>(CONTROL_TOPICS)
const HEX32 = /^[0-9a-f]{64}$/u

export interface RuntimeManifest {
  readonly js: string
  readonly builtins: Readonly<Record<string, string>>
}

/** The log's default key group id. Every other key group id is an opaque lowercase 64-hex string. */
export const DEFAULT_KEY_GROUP = 'default'

/** True for `'default'` or an opaque lowercase 64-hex key-group id. */
export function isKeyGroupId(group: unknown): group is string {
  return group === DEFAULT_KEY_GROUP || (typeof group === 'string' && HEX32.test(group))
}

export interface GenesisLimits {
  readonly maxMemoryBytes: number
  readonly maxTopicStateBytes: number
  readonly maxUpdatesPerOp: number
  /**
   * Deterministic fuel budget per reducer call (shared by QuickJS interrupt ticks, metered WASM
   * instructions, SQLite VM steps and host bridges). Part of the signed genesis: every replica
   * enforces the exact same budget, so it has no implementation default.
   */
  readonly maxFuel: number
}

export interface TopicUpdate {
  readonly topic: string
  readonly input: JsonValue
}

export function isControlTopic(topic: string): boolean {
  return CONTROL_TOPIC_SET.has(topic)
}

export const DEFAULT_RUNTIME_MANIFEST: RuntimeManifest = Object.freeze({
  // The suffix versions Chronolog's host bridge and kernel semantics independently of QuickJS.
  js: 'quickjs-ng@0.32.0-chronolog.4',
  builtins: Object.freeze({
    'chronolog:crypto': 'crypto@5',
    'chronolog:cas': 'cas@1',
    // `size` and `read`; the sandbox still serves `blob-stat@1` (`size` only) to bindings that pin it.
    'chronolog:blob': 'blob@2',
    'chronolog:sqlite': 'sqlite-cas@1#sha256-972cd7a37ab329d2fcfd6abfa0db71407b70324b4c79730f69949669420f4e63',
    'chronolog:wasm': 'wasm@1',
    // Pinned like sqlite: the hash of the builtin's normative descriptor (shim, formats, transport,
    // fuel), `PAGES_BUILTIN_ID` / `PROLLY_BUILTIN_ID` in `@chronolog/materializer`'s `pages-bridge.ts`.
    'chronolog:pages': 'pages@1#sha256-0cc8bd0efe7da3b498803ba4bd1500a86ecfba0287a4e5a5959ef20fce5ca622',
    'chronolog:prolly': 'prolly@1#sha256-06b23e8ea98f7524e10d946a598e34829e4e693ee2e7e227801bd7ad5b33d9d5',
  }),
})

/**
 * Generous by design: honest pages must never meet a limit. Measured peaks (jets off): live heap
 * 3.5 MB for std/groups with 100+ hybrid-PQ members, 2.9 MB for a 1.85 MB SQL read, 60 MB for a
 * 12 MB JSON op of 500,000 values (a 16 MiB op, the decode cap, needs ~80 MB); fuel 16,023 for a
 * 12 MB SQL bulk insert. A topic state holds up to 16 MiB, an op updates up to the hard cap of 64
 * topics. `maxFuel` stays at 200,000 ticks (~5 CPU minutes per call): over 12x the heaviest
 * measured op, and its cost falls on every replica, so it also bounds abuse.
 */
export const DEFAULT_GENESIS_LIMITS: GenesisLimits = Object.freeze({
  maxMemoryBytes: 256 * 1024 * 1024,
  maxTopicStateBytes: JSON_VALUE_LIMITS.maxBytes,
  maxUpdatesPerOp: 64,
  maxFuel: 200_000,
})
