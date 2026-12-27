/** The reducer runtime manifest and the per-call limits of reducer-hosted programs. */
import { JSON_VALUE_LIMITS } from '@chronolog/canonical'
import type { JsonValue } from './json.js'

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

export const DEFAULT_RUNTIME_MANIFEST: RuntimeManifest = Object.freeze({
  // The host's side of the interpreter, which stays with a device (`quickjs-interpreter.ts` in `@chronolog/materializer` says what it
  // comprises). QuickJS itself and the prelude are named by the hash of the interpreter's body.
  js: 'quickjs-bridge@1',
  builtins: Object.freeze({
    'chronolog:crypto': 'crypto@6',
    'chronolog:cas': 'cas@1',
    'chronolog:blob': 'blob@2',
    'chronolog:sqlite': 'sqlite-cas@1#sha256-e0ef8e77c18dac39329ea9fc5f80ae37f2a25a4106515ee66cf739398db34b60',
    'chronolog:wasm': 'wasm@1',
    // Pinned like sqlite: the hash of the builtin's normative descriptor (shim, formats, transport,
    // fuel), `PAGES_BUILTIN_ID` / `PROLLY_BUILTIN_ID` in `@chronolog/materializer`'s `pages-bridge.ts`.
    'chronolog:pages': 'pages@1#sha256-0cc8bd0efe7da3b498803ba4bd1500a86ecfba0287a4e5a5959ef20fce5ca622',
    'chronolog:prolly': 'prolly@1#sha256-23dc1a6d7a7906fc31064ec882601414294a6e06d9c032d6411dec839ca752fa',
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
