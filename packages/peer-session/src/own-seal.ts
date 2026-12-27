/**
 * Strict, single-source cryptographic verification of C4 self-sealed batch entries
 * (docs/ENTRY_FORMAT.md, docs/BATCH_PROGRAMS.md, Spec 28 §9 C4).
 *
 * A self-sealed entry carries NO outer `EntrySeal` (`seal === null`); its payload's own signatures
 * stand in its `seal` part (`ownSeal`). Because no outer signature covers the wire envelope,
 * EVERY wire field (`head.by`, `head.at`, `seed`, `request`, `topic`, `command`, `signers`,
 * `content`, and the exact list of `parts`) is bound deterministically to the signed `BatchEntry`
 * returned by the domain's batch program's `bound([{ payload, seal }])`.
 *
 * Both `LogService` (at ingress) and every syncing peer (`EntryLog` / `BatchBinding`) run this
 * exact check so:
 *   1. Junk/forged seals are rejected at ingress and never enter the log or break sync.
 *   2. A valid self-sealed entry cannot be copied and mutated (redated, re-seeded, moved to another
 *      topic, or stuffed with unauthenticated `note/*` / `say/*` / `content` / `signers` parts).
 */
import { bytesToHex, compareBytes, equalBytes, hexToBytes, isTemplate, isTopicName } from '@chronolog/canonical'
import type { Entry, LogEntry, MaybeSealed } from '@chronolog/kernel'
import type { BatchBound, BatchLimits } from '@chronolog/materializer/batch-program'
import type { BatchBindingConfig } from './batch-config.js'
import type { BindRegister } from './datalog-authority.js'
import type { Checks, OuterEntry } from './entry-log.js'
import type { KeyOf } from './log-keys.js'

const PAGE = 65_536
const MODULE_REF = /^cas:sha256-([0-9a-f]{64})$/u

/** What stands before the names that the program gives (`BatchBindingConfig.below`). */
export const batchPrefixOf = (config: unknown): string => {
  const below = (config as Partial<BatchBindingConfig> | null | undefined)?.below
  return typeof below === 'string' ? `${below}/` : ''
}

/** Parse the batch program's config and limits from a `BindRegister`, or `null` if malformed. */
export function parseBatchBindConfig(binding: Pick<BindRegister, 'module' | 'config'>): {
  readonly moduleHash: string
  readonly program: Uint8Array
  readonly limits: BatchLimits
  readonly below: string
} | null {
  const moduleHash = MODULE_REF.exec(binding.module)?.[1]
  if (moduleHash === undefined) return null
  const { program, limits, below } = (binding.config ?? {}) as Partial<BatchBindingConfig>
  if (below !== undefined && (typeof below !== 'string' || !isTopicName(below) || isTemplate(below))) return null
  if (typeof program !== 'string' || !/^(?:[0-9a-f]{2})*$/u.test(program) || limits === null || typeof limits !== 'object') return null
  const { maxGuard, memoryBytes, judgeFuel } = limits
  const whole = (n: unknown, most: number): boolean => Number.isSafeInteger(n) && (n as number) > 0 && (n as number) <= most
  if (!whole(maxGuard, 2 ** 40) || !whole(memoryBytes, 2 ** 32 - PAGE) || memoryBytes % PAGE !== 0 || !whole(judgeFuel, 2 ** 40)) return null
  return { moduleHash, program: hexToBytes(program), limits: { maxGuard, memoryBytes, judgeFuel }, below: below === undefined ? '' : `${below}/` }
}

/** Canonical sorted signer ids expected on the wire for a self-sealed entry (excluding `meta.by`). */
export function ownSealedSigners(bound: BatchBound): readonly Uint8Array[] {
  const by = bound.entry?.by
  return [...bound.signers]
    .filter(id => by === undefined || !equalBytes(id, by))
    .sort(compareBytes)
}

/** Canonical sorted content hashes expected on the wire for a self-sealed entry (from `bound.asks`). */
export function ownSealedContent(bound: BatchBound): readonly string[] {
  if (bound.asks === undefined || bound.asks.length === 0) return []
  return [...new Set(bound.asks.map(a => a.program))].sort()
}

/** Canonical wire metadata derived from a batch program's `bound([{ payload, seal }])` answer. */
export interface OwnSealedMeta {
  readonly id: Uint8Array
  readonly request: Uint8Array
  readonly by: Uint8Array
  readonly datedMs: number
  readonly fromMs?: number
  readonly untilMs?: number
  readonly topic: string
  readonly signers: readonly Uint8Array[]
  readonly content: readonly string[]
  readonly signatures: readonly { readonly by: Uint8Array; readonly message: Uint8Array; readonly signature: Uint8Array }[]
}

/** Extract canonical wire metadata from `{ own, named }`, or `null` if the payload/seal is not a valid self-sealed entry. */
export function ownSealedMetaOf(bound: { readonly own: BatchBound | null; readonly named: BatchBound | null }): OwnSealedMeta | null {
  const { own, named } = bound
  if (own === null || named === null || own.entry === undefined) return null
  const meta = own.entry
  if (meta.signatures.length === 0 || named.uses.length === 0) return null
  if (meta.id.length !== 32 || meta.request.length !== 32 || meta.by.length !== 32) return null
  return {
    id: meta.id,
    request: meta.request,
    by: meta.by,
    datedMs: meta.datedMs,
    ...(meta.fromMs === undefined ? {} : { fromMs: meta.fromMs }),
    ...(meta.untilMs === undefined ? {} : { untilMs: meta.untilMs }),
    topic: named.uses[0]!.name,
    signers: ownSealedSigners(own),
    content: ownSealedContent(own),
    signatures: meta.signatures,
  }
}

/**
 * Verify every wire field of an open self-sealed entry against its batch program's `bound` answer,
 * and return the ML-DSA-65 `SignatureCheck[]` that must hold (or `{ missing }` if a signer key
 * is not yet loaded, or `null` if ANY wire field or structure is invalid).
 */
export function ownSealedChecks(
  outer: OuterEntry,
  parsed: LogEntry,
  bound: { readonly own: BatchBound | null; readonly named: BatchBound | null },
  keyOf: KeyOf,
): Checks {
  if ('sealing' in outer.entry) return null
  const wire: MaybeSealed<Entry> = outer.entry
  if (wire.seal !== null || wire.head.at === null) return null
  if (parsed.wrong !== null || parsed.ownSeal === null || parsed.ownSeal.length === 0) return null
  // Strict wire allowlist: one `entry` command with binary payload, no unauthenticated parts
  if (
    parsed.commands.length !== 1 ||
    parsed.commands[0]!.command !== 'entry' ||
    !(parsed.commands[0]!.input instanceof Uint8Array) ||
    parsed.commands[0]!.fuel !== undefined ||
    parsed.notes.length !== 0 ||
    parsed.says.length !== 0 ||
    parsed.expects.length !== 0 ||
    parsed.shown.length !== 0 ||
    parsed.approved !== false ||
    parsed.askedFrom !== null ||
    parsed.along.length !== 0 ||
    parsed.family !== null ||
    parsed.takes !== null ||
    parsed.vote !== null ||
    parsed.clock !== null ||
    parsed.request === null ||
    'ends' in parsed.request
  ) return null

  const meta = ownSealedMetaOf(bound)
  if (meta === null) return null

  // Every envelope field MUST match the signed payload's deterministic metadata
  if (!equalBytes(wire.seed, meta.id)) return null
  if (wire.head.at !== meta.datedMs) return null
  if (!equalBytes(wire.head.by, meta.by)) return null
  if (meta.fromMs !== undefined && wire.head.at < meta.fromMs) return null
  if (meta.untilMs !== undefined && wire.head.at > meta.untilMs) return null
  if (parsed.request.id !== bytesToHex(meta.request)) return null
  if (parsed.commands[0]!.topic !== meta.topic) return null

  // Canonical signers & content parts (forbids tampering with parts to forge a new entry id)
  if (parsed.signers.length !== meta.signers.length || parsed.signers.some((s, i) => !equalBytes(s, meta.signers[i]!))) return null
  if (parsed.content.length !== meta.content.length || parsed.content.some((c, i) => c !== meta.content[i])) return null

  // Exact wire part count: request + do/0 + seal + optional signers + optional content (no duplicates/extras)
  const expectedParts = 3 + (meta.signers.length > 0 ? 1 : 0) + (meta.content.length > 0 ? 1 : 0)
  if (wire.parts.length !== expectedParts) return null

  // Resolve all keys and return every signature check
  const needed = [meta.by, ...meta.signers, ...meta.signatures.map(s => s.by)]
  const missing = needed.find(by => keyOf(by) === null)
  if (missing !== undefined) return { missing }
  return meta.signatures.map(sig => ({
    publicKey: keyOf(sig.by)!,
    message: sig.message,
    signature: sig.signature,
  }))
}
