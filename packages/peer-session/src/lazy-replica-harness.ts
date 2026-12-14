import { computeFactId } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'
import { overBudget, type SessionCosts } from './log-costs.js'
import type { LogApplicationSession } from './log-application.js'

/**
 * The lazy-against-eager comparison (docs/LAZY_REPLICAS.md#verification, docs/VERIFICATION.md):
 * one log folded by an eager replica, which executes every derivation, and by a lazy one, which
 * trusts claims and observes nothing. The lazy replica must stay within its background budget, and
 * once forced (every claimed answer run here) reach the eager replica's state, outcomes and
 * derivation outputs, before and after both reopen from their stores.
 */
export interface LazyEagerCase {
  /** Open the eager replica on `store` (an `execute` derive policy) and bring it up to date. */
  readonly eager: (store: BytesStore) => Promise<LogApplicationSession>
  /** Open the lazy replica on `store` (a trusting derive policy, nothing observed) and bring it up to date. */
  readonly lazy: (store: BytesStore) => Promise<LogApplicationSession>
  /** The most the lazy replica may pay from open to up to date. */
  readonly budget: Partial<SessionCosts>
  /** The stores to open on (fresh memory stores by default). */
  readonly stores: { readonly eager: BytesStore; readonly lazy: BytesStore }
}

/** What two replicas of one log must agree on. */
export interface ReplicaDigest {
  /** The combined state root of every domain. */
  readonly stateRoot: string
  /** Each domain's exported fold state (topics, bindings, last writes), as canonical JSON. */
  readonly domains: Readonly<Record<string, string>>
  /** Each part outcome (status, reason, fuel) of every fact the eager replica holds, as canonical JSON. */
  readonly outcomes: Readonly<Record<string, string>>
  /** The output of every derivation answer held, by derivation and read set. */
  readonly outputs: Readonly<Record<string, string>>
}

export interface LazyEagerRun {
  /** What the lazy replica paid to come up to date. */
  readonly background: SessionCosts
  /** The budget entries it exceeded, with the actual values (empty when within budget). */
  readonly overBudget: Partial<SessionCosts>
  /** What the lazy replica held before it was forced: how many answers it took from claims. */
  readonly lazyAttestation: ReturnType<LogApplicationSession['attestation']>
  /** Forcing: how many claimed answers it ran, and how many it overturned. */
  readonly forced: { readonly verified: number; readonly overturned: number; readonly fuel: number }
  readonly eager: ReplicaDigest
  readonly lazy: ReplicaDigest
  /** The digests again after each replica reopened from its store and was forced again. */
  readonly reopened: { readonly eager: ReplicaDigest; readonly lazy: ReplicaDigest; readonly lazyBackground: SessionCosts }
  /** The first difference between the digests (`path: eager != lazy`), or null when they agree. */
  readonly mismatch: string | null
}

/** The digest of a replica's current state, outcomes and outputs, for the facts `factIds` names per domain. */
export function digestReplica(app: LogApplicationSession, factIds: Readonly<Record<string, readonly string[]>>): ReplicaDigest {
  const session = app.session
  const domains: Record<string, string> = {}
  const outcomes: Record<string, string> = {}
  for (const spec of session.domains) {
    const engine = session.getEngine(spec.domain)
    const { settledHeight: _height, ...state } = engine.exportState()
    domains[spec.domain] = canonicalJson(JSON.parse(JSON.stringify(state)) as JsonValue)
    for (const factId of factIds[spec.domain] ?? []) {
      const parts: unknown[] = []
      for (let i = 0; ; i++) {
        const outcome = engine.getOutcome(factId, i)
        if (outcome === undefined) break
        const { continuation: _continuation, ...rest } = outcome
        parts.push(rest)
      }
      outcomes[`${spec.domain}/${factId}`] = canonicalJson(JSON.parse(JSON.stringify(parts)) as JsonValue)
    }
  }
  const outputs: Record<string, string> = {}
  for (const o of session.derivationOutputs()) outputs[`${o.drvHash}:${o.readsRoot}`] = o.outputRoot
  return { stateRoot: session.computeStateRoot(), domains, outcomes, outputs }
}

/** The first path at which two digests differ, or null. */
export function digestMismatch(eager: ReplicaDigest, lazy: ReplicaDigest): string | null {
  if (eager.stateRoot !== lazy.stateRoot) return `stateRoot: ${eager.stateRoot} != ${lazy.stateRoot}`
  for (const key of ['domains', 'outcomes', 'outputs'] as const) {
    const a = eager[key], b = lazy[key]
    for (const name of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
      if (a[name] !== b[name]) return `${key}.${name}: ${a[name] ?? '(none)'} != ${b[name] ?? '(none)'}`
    }
  }
  return null
}

/** Every fact the eager replica holds, per domain: the facts whose outcomes both must agree on. */
export function heldFactIds(app: LogApplicationSession): Record<string, readonly string[]> {
  const out: Record<string, string[]> = {}
  for (const spec of app.session.domains) {
    out[spec.domain] = (app.session.heldFacts(spec.domain) ?? []).map(f => computeFactId(f)).sort()
  }
  return out
}

/**
 * Run the comparison. The caller asserts on the result (`overBudget` empty, `mismatch` null, and
 * whatever it expects of `lazyAttestation` and `forced`); both replicas are closed when it returns.
 */
export async function compareLazyEager(c: LazyEagerCase): Promise<LazyEagerRun> {
  const eager = await c.eager(c.stores.eager)
  const lazy = await c.lazy(c.stores.lazy)
  try {
    const background = lazy.costs()
    const lazyAttestation = lazy.attestation()
    const forced = await lazy.session.verify()
    const facts = heldFactIds(eager)
    const eagerDigest = digestReplica(eager, facts)
    const lazyDigest = digestReplica(lazy, facts)
    await eager.close()
    await lazy.close()
    const eager2 = await c.eager(c.stores.eager)
    const lazy2 = await c.lazy(c.stores.lazy)
    try {
      const lazyBackground = lazy2.costs()
      await lazy2.session.verify()
      const reopened = { eager: digestReplica(eager2, facts), lazy: digestReplica(lazy2, facts), lazyBackground }
      return {
        background, overBudget: overBudget(background, c.budget), lazyAttestation, forced,
        eager: eagerDigest, lazy: lazyDigest, reopened,
        mismatch: digestMismatch(eagerDigest, lazyDigest) ?? digestMismatch(eagerDigest, reopened.eager) ?? digestMismatch(eagerDigest, reopened.lazy),
      }
    } finally {
      await eager2.close()
      await lazy2.close()
    }
  } finally {
    await eager.close()
    await lazy.close()
  }
}
