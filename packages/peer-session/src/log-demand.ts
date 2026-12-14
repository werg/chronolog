/**
 * What this device's user needs now (docs/LAZY_REPLICAS.md, "The demand model"): leases on
 * domains and topics. A lease observes its target (a window is open) and may act on it (the user
 * is interacting). Acting runs the steps behind the target that nobody has claimed yet now, and
 * the ones that fold later as they fold, instead of waiting for a late claim. Leases are local and
 * ephemeral: they never reach the log and never change what a fact folds to, only when this
 * replica does the work.
 */

/** A domain, a topic (its domain is the one it is bound in), or one fact (its result's steps). */
export interface DemandTarget {
  readonly domain?: string
  readonly topic?: string
  readonly factId?: string
}

/** What a Verify ran: the claimed answers it checked, those it overturned, and the fuel it used. */
export interface VerifyResult {
  readonly verified: number
  readonly overturned: number
  readonly fuel: number
}

export interface DemandLease {
  /** The domain and (for a topic lease) the topic it holds. */
  readonly domain: string
  readonly topic: string | undefined
  /** Whether it acts (rather than only observes). */
  readonly acting: boolean
  readonly released: boolean
  /**
   * The user interacts with the target: the steps it rests on that wait for a claim run now, and
   * those that fold later run as they fold. Resolves once the steps pending now are answered.
   */
  act(): Promise<void>
  /** Back to observing: steps that fold from now on wait for a claim or the grace again. */
  observe(): void
  /** The window closed: the target is no longer needed. */
  release(): void
}

/** What the session does when interest changes. */
export interface DemandHooks {
  /** The domain a target names (`DEMAND_UNKNOWN_TARGET` when none). */
  domainOf(target: DemandTarget): string
  /** A lease began to act: answer the steps pending behind it now. */
  acted(domain: string, topic: string | undefined): Promise<void>
  /** Run every claimed answer behind a target now (`LogSession.verify`). */
  verify(target: DemandTarget): Promise<VerifyResult>
  /** Check again every proof behind a target now (`LogSession.checkProofs`). */
  checkProof(target: DemandTarget): Promise<{ readonly checked: number; readonly failed: number }>
}

class Lease implements DemandLease {
  #acting = false
  #released = false
  constructor(readonly domain: string, readonly topic: string | undefined, readonly demand: LogDemand) {}
  get acting(): boolean { return this.#acting && !this.#released }
  get released(): boolean { return this.#released }
  act(): Promise<void> {
    if (this.#released) return Promise.reject(new Error('DEMAND_LEASE_RELEASED'))
    this.#acting = true
    return this.demand.hooks.acted(this.domain, this.topic)
  }
  observe(): void { this.#acting = false }
  release(): void {
    this.#released = true
    this.demand.leases.delete(this)
  }
}

export class LogDemand {
  /** @internal */ readonly leases = new Set<Lease>()
  /** @internal */ readonly hooks: DemandHooks

  constructor(hooks: DemandHooks) {
    this.hooks = hooks
  }

  /** Observe a domain or topic until the lease is released. */
  observe(target: DemandTarget): DemandLease {
    if (target.topic === undefined && target.domain === undefined && target.factId === undefined) throw new Error('DEMAND_TARGET_REQUIRED')
    const lease = new Lease(this.hooks.domainOf(target), target.topic, this)
    this.leases.add(lease)
    return lease
  }

  /** Observe and act on a target: `observe(target)` then `act()`. */
  async act(target: DemandTarget): Promise<DemandLease> {
    const lease = this.observe(target)
    await lease.act()
    return lease
  }

  /**
   * The user's Verify: run every claimed answer behind the target now, whatever the policy. For a
   * fact, the claimed answers its fold used and only those.
   */
  verify(target: DemandTarget = {}): Promise<VerifyResult> {
    return this.hooks.verify(target)
  }

  /** The user's "check the proof": adopt every proof behind the target again with this replica's verifier. */
  checkProof(target: DemandTarget = {}): Promise<{ readonly checked: number; readonly failed: number }> {
    return this.hooks.checkProof(target)
  }

  /** Whether a held lease acts on `domain` as a whole or on one of `topics`. */
  actsOn(domain: string, topics: readonly string[]): boolean {
    for (const l of this.leases) if (l.acting && l.domain === domain && (l.topic === undefined || topics.includes(l.topic))) return true
    return false
  }

  /** Whether a held lease observes (or acts on) `domain` as a whole or `topic` in it. */
  observes(domain: string, topic?: string): boolean {
    for (const l of this.leases) if (l.domain === domain && (l.topic === undefined || topic === undefined || l.topic === topic)) return true
    return false
  }

  /** The leases held now. */
  held(): readonly { readonly domain: string; readonly topic: string | undefined; readonly acting: boolean }[] {
    return [...this.leases].map(l => ({ domain: l.domain, topic: l.topic, acting: l.acting }))
  }
}
