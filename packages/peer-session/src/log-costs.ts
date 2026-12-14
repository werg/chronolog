import type { LogServiceApi } from './log-service-runtime.js'

/**
 * What a session has paid since it opened (docs/LAZY_REPLICAS.md): the network, guest runs and
 * folds its user's demand caused. A lazy replica keeps these near zero for what nobody observes;
 * tests assert budgets on them and pages show them.
 */
export interface SessionCosts {
  /** Content requests sent to the log service. */
  readonly fetches: number
  /** Content nodes received. */
  readonly nodes: number
  /** Bytes of the content nodes received, as sent (possibly compressed). */
  readonly bytes: number
  /** Bytes of checkpoint bundles received to start domains from. */
  readonly checkpointBytes: number
  /** Guest runs started (a WASI process, a machine or a continuation step), retries included. */
  readonly instantiations: number
  /** Derivation answers this replica learned by running them (verification runs included). */
  readonly executedSteps: number
  /** Derivation answers taken from an eligible claim. */
  readonly trustedSteps: number
  /** Derivation answers taken from a process proof. */
  readonly provenSteps: number
  /** Derivations folded unanswered: no claim yet and nobody here needs them. */
  readonly pendingSteps: number
  /** Claimed answers run here to check them. */
  readonly verifiedSteps: number
  /** Claimed answers whose check contradicted them. */
  readonly overturnedSteps: number
  /** Reducer program invocations (fold, query, authorize and the like). */
  readonly reducerCalls: number
  /** Facts folded into a domain with its reducers (refolds count again). */
  readonly foldedFacts: number
  /** Reads of a past moment (`readViewAt`/`snapshotAt`, and a branch's base at one: `branch({ at })`). */
  readonly pastReads: number
  /** Facts a read of the past took already folded (from the live fold or a kept copy), not folding them again. */
  readonly pastReusedFacts: number
  /** Facts a read of the past folded again (they count in `foldedFacts` too). */
  readonly pastFoldedFacts: number
  /**
   * Fuel the guest runs this replica started used (machines and WASI processes, verification runs
   * included), weighed by the default cost schedule.
   */
  readonly fuel: number
  /** Plain bytes idle prefetch stored (docs/LAZY_MEMORY.md#idle-prefetch); also in `fetches`, `nodes` and `bytes`. */
  readonly idleFetchedBytes: number
  /** Idle prefetch jobs stopped because a read or a fold needed the session (`idlePrefetch`). */
  readonly idlePreempted: number
}

export type SessionCostName = keyof SessionCosts

const NAMES: readonly SessionCostName[] = Object.freeze([
  'fetches', 'nodes', 'bytes', 'checkpointBytes', 'instantiations', 'executedSteps', 'trustedSteps',
  'provenSteps', 'pendingSteps', 'verifiedSteps', 'overturnedSteps', 'reducerCalls', 'foldedFacts',
  'pastReads', 'pastReusedFacts', 'pastFoldedFacts',
  'fuel', 'idleFetchedBytes', 'idlePreempted',
])

/** A snapshot of the costs, and the difference from an earlier snapshot. */
export interface SessionCostSnapshot extends SessionCosts {
  since(earlier: SessionCosts): SessionCosts
}

function snapshot(values: SessionCosts): SessionCostSnapshot {
  const since = (earlier: SessionCosts): SessionCosts =>
    Object.freeze(Object.fromEntries(NAMES.map(n => [n, values[n] - earlier[n]])) as unknown as SessionCosts)
  return Object.freeze({ ...values, since })
}

/** A snapshot of counters received as plain values (from another realm). */
export function costSnapshot(values: SessionCosts): SessionCostSnapshot {
  return snapshot(Object.fromEntries(NAMES.map(n => [n, typeof values[n] === 'number' ? values[n] : 0])) as unknown as SessionCosts)
}

/** The counters alone, without `since` (a function, which cannot cross a message port). */
export function plainCosts(s: SessionCosts): SessionCosts {
  return Object.fromEntries(NAMES.map(n => [n, s[n]])) as unknown as SessionCosts
}

/** The counters a session keeps. Only the session adds to them. */
export class CostMeter {
  readonly #values: Record<SessionCostName, number> = Object.fromEntries(NAMES.map(n => [n, 0])) as Record<SessionCostName, number>

  add(name: SessionCostName, n = 1): void {
    this.#values[name] += n
  }

  snapshot(): SessionCostSnapshot {
    return snapshot({ ...this.#values })
  }
}

/** Costs that stay at or under each named limit; the names it exceeds, with the actual values. */
export function overBudget(costs: SessionCosts, budget: Partial<SessionCosts>): Partial<SessionCosts> {
  const over: Partial<Record<SessionCostName, number>> = {}
  for (const [name, limit] of Object.entries(budget) as [SessionCostName, number][]) {
    if (costs[name] > limit) over[name] = costs[name]
  }
  return over
}

/**
 * The log service as the session uses it, counting each content request and what it brought.
 * Every other member is the service's own, called on the service.
 */
export function meteredHost(host: LogServiceApi, meter: CostMeter, demand?: (options: Parameters<LogServiceApi['getContent']>[2]) => (() => void) | undefined): LogServiceApi {
  const getContent: LogServiceApi['getContent'] = async (...args) => {
    meter.add('fetches')
    // A read someone waits on (not idle prefetch's own): idle prefetch steps aside until it ends
    const end = demand?.(args[2])
    try {
      const got = await host.getContent(...args)
      meter.add('nodes', got.nodes.length)
      meter.add('bytes', got.nodes.reduce((n, node) => n + node.encoded.byteLength, 0))
      return got
    } finally {
      end?.()
    }
  }
  return new Proxy(host, {
    get(target, prop) {
      if (prop === 'getContent') return getContent
      const value = Reflect.get(target, prop, target) as unknown
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    },
  })
}

/** A sandbox that reports each invocation before running it on the given sandbox. */
export function meteredSandbox<T extends { invoke(...args: never[]): unknown }>(sandbox: T, onInvoke: () => void): T {
  const invoke = (...args: Parameters<T['invoke']>): unknown => {
    onInvoke()
    return (sandbox.invoke as (...a: Parameters<T['invoke']>) => unknown).apply(sandbox, args)
  }
  return new Proxy(sandbox, {
    get(target, prop) {
      if (prop === 'invoke') return invoke
      const value = Reflect.get(target, prop, target) as unknown
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    },
  })
}
