/**
 * Generalized cross-log awareness and follower loop.
 *
 * Strictly separates untrusted delivery hints (or direct polling in Paranoid mode)
 * from cryptographic verification: an external hint NEVER supplies accepted truth,
 * it only wakes up an immediate verified check whose output must advance monotonically.
 */

export type CrossLogWatchMode = 'hint-driven' | 'poll' | 'manual'
export type CrossLogWatchPhase = 'idle' | 'checking' | 'current' | 'update-available' | 'error'

export interface CrossLogHint {
  readonly sourceId: string
  readonly revision?: number | null
  readonly commitSha?: string | null
  readonly treeRoot?: string | null
  readonly observedAtMs?: number
}

export interface CrossLogCheckResult<T = unknown> {
  /** Monotonic ordering rank (e.g. signed publication revision or sequence counter). */
  readonly revision: number
  /** Stable content/head fingerprint (e.g. commit SHA, treeRoot, or observation digest). */
  readonly digest: string
  /** True when the verified remote state is newer than the consumer's current baseline. */
  readonly updateAvailable: boolean
  /** Verified payload returned by the caller's cryptographic check. */
  readonly payload: T
}

export interface CrossLogSourceSpec<T = unknown> {
  readonly sourceId: string
  readonly kind: 'observation' | 'release-head'
  /** Perform cryptographic fetch & verification; MUST NOT trust `hint` as truth. */
  readonly check: (context: { readonly signal: AbortSignal; readonly hint?: CrossLogHint }) => Promise<CrossLogCheckResult<T> | null>
  /** Optional custom monotonic guard; defaults to `next.revision >= prev.revision`. */
  readonly isMonotonic?: (prev: CrossLogCheckResult<T>, next: CrossLogCheckResult<T>) => boolean
}

export interface CrossLogSourceState<T = unknown> {
  readonly sourceId: string
  readonly kind: 'observation' | 'release-head'
  readonly phase: CrossLogWatchPhase
  readonly verified: CrossLogCheckResult<T> | null
  readonly lastCheckedAtMs: number | null
  readonly lastHintAtMs: number | null
  readonly consecutiveErrors: number
  readonly error: string | null
}

export interface CrossLogWatcherOptions<T = unknown> {
  readonly mode: CrossLogWatchMode
  readonly sources: readonly CrossLogSourceSpec<T>[]
  /** Poll interval in milliseconds when `mode === 'poll'` (default: 60_000). */
  readonly pollIntervalMs?: number
  /** Base retry backoff on transient errors (default: 2_000). */
  readonly retryBaseMs?: number
  /** Max retry backoff on transient errors (default: 60_000). */
  readonly retryMaxMs?: number
  /** Check immediately on creation when mode !== 'manual' (default: true). */
  readonly checkOnStart?: boolean
  readonly now?: () => number
}

export interface CrossLogWatcher<T = unknown> {
  /** Snapshot of all watched sources. */
  readonly snapshot: () => Readonly<Record<string, CrossLogSourceState<T>>>
  /** Deliver an untrusted external wake-up hint (ignored in 'poll' / 'manual' modes unless force=true). */
  readonly notifyHint: (hint: CrossLogHint, options?: { readonly force?: boolean }) => void
  /** Trigger an immediate verified check for one or all sources. */
  readonly checkNow: (sourceId?: string) => Promise<void>
  /** Subscribe to state updates; returns an unsubscribe function. */
  readonly subscribe: (listener: (state: Readonly<Record<string, CrossLogSourceState<T>>>) => void) => () => void
  /** Stop timers, abort in-flight checks, and release listeners. */
  readonly stop: () => void
}

interface InternalEntry<T> {
  spec: CrossLogSourceSpec<T>
  state: CrossLogSourceState<T>
  inFlight: Promise<void> | null
  pendingHint: CrossLogHint | undefined
  needsFollowUp: boolean
  retryTimer: ReturnType<typeof setTimeout> | null
}

export function createCrossLogWatcher<T = unknown>(options: CrossLogWatcherOptions<T>): CrossLogWatcher<T> {
  const mode = options.mode
  const pollIntervalMs = Math.max(500, options.pollIntervalMs ?? 60_000)
  const retryBaseMs = Math.max(100, options.retryBaseMs ?? 2_000)
  const retryMaxMs = Math.max(retryBaseMs, options.retryMaxMs ?? 60_000)
  const now = options.now ?? (() => Date.now())
  const listeners = new Set<(state: Readonly<Record<string, CrossLogSourceState<T>>>) => void>()
  const entries = new Map<string, InternalEntry<T>>()
  const controller = new AbortController()
  let stopped = false
  let pollTimer: ReturnType<typeof setInterval> | null = null

  for (const spec of options.sources) {
    entries.set(spec.sourceId, {
      spec,
      state: {
        sourceId: spec.sourceId,
        kind: spec.kind,
        phase: 'idle',
        verified: null,
        lastCheckedAtMs: null,
        lastHintAtMs: null,
        consecutiveErrors: 0,
        error: null,
      },
      inFlight: null,
      pendingHint: undefined,
      needsFollowUp: false,
      retryTimer: null,
    })
  }

  function snapshot(): Readonly<Record<string, CrossLogSourceState<T>>> {
    const out: Record<string, CrossLogSourceState<T>> = {}
    for (const [id, entry] of entries) out[id] = entry.state
    return out
  }

  function emit(): void {
    const snap = snapshot()
    for (const fn of listeners) {
      try { fn(snap) } catch { /* listener errors must not break watcher */ }
    }
  }

  function defaultMonotonic(prev: CrossLogCheckResult<T>, next: CrossLogCheckResult<T>): boolean {
    if (next.revision < prev.revision) return false
    if (next.revision === prev.revision && prev.digest === next.digest && prev.updateAvailable && !next.updateAvailable) {
      // Allow clearing updateAvailable when the consumer's local baseline caught up to the same digest.
      return true
    }
    return true
  }

  function scheduleRetry(entry: InternalEntry<T>): void {
    if (stopped || mode === 'manual') return
    if (entry.retryTimer !== null) clearTimeout(entry.retryTimer)
    const exp = Math.min(6, Math.max(0, entry.state.consecutiveErrors - 1))
    const delay = Math.min(retryMaxMs, retryBaseMs * (2 ** exp))
    entry.retryTimer = setTimeout(() => {
      entry.retryTimer = null
      if (!stopped) void runCheck(entry)
    }, delay)
  }

  async function runCheck(entry: InternalEntry<T>, hint?: CrossLogHint): Promise<void> {
    if (stopped) return
    if (entry.inFlight !== null) {
      entry.needsFollowUp = true
      if (hint) entry.pendingHint = hint
      return entry.inFlight
    }
    if (entry.retryTimer !== null) {
      clearTimeout(entry.retryTimer)
      entry.retryTimer = null
    }
    const run = (async () => {
      let activeHint = hint
      for (;;) {
        if (stopped) return
        entry.needsFollowUp = false
        entry.pendingHint = undefined
        entry.state = { ...entry.state, phase: 'checking', error: null }
        emit()
        try {
          const result = await entry.spec.check(activeHint ? { signal: controller.signal, hint: activeHint } : { signal: controller.signal })
          if (stopped) return
          const checkedAt = now()
          if (result !== null) {
            const prev = entry.state.verified
            const monotonic = prev === null
              ? true
              : (entry.spec.isMonotonic ? entry.spec.isMonotonic(prev, result) : defaultMonotonic(prev, result))
            const nextVerified = monotonic ? result : prev
            entry.state = {
              ...entry.state,
              phase: nextVerified?.updateAvailable ? 'update-available' : 'current',
              verified: nextVerified,
              lastCheckedAtMs: checkedAt,
              consecutiveErrors: 0,
              error: null,
            }
          } else {
            entry.state = {
              ...entry.state,
              phase: entry.state.verified?.updateAvailable ? 'update-available' : 'current',
              lastCheckedAtMs: checkedAt,
              consecutiveErrors: 0,
              error: null,
            }
          }
          emit()
        } catch (err) {
          if (stopped) return
          const message = err instanceof Error ? err.message : String(err)
          entry.state = {
            ...entry.state,
            phase: 'error',
            lastCheckedAtMs: now(),
            consecutiveErrors: entry.state.consecutiveErrors + 1,
            error: message,
          }
          emit()
          scheduleRetry(entry)
          return
        }
        if (!entry.needsFollowUp || stopped) return
        activeHint = entry.pendingHint
      }
    })().finally(() => {
      entry.inFlight = null
    })
    entry.inFlight = run
    return run
  }

  function notifyHint(hint: CrossLogHint, opts?: { readonly force?: boolean }): void {
    if (stopped) return
    // Paranoid / poll and manual modes ignore untrusted external host hints unless explicitly forced.
    if (mode !== 'hint-driven' && !opts?.force) return
    const entry = entries.get(hint.sourceId)
    if (!entry) return
    const prev = entry.state.verified
    // Skip redundant wakeups when the untrusted hint clearly describes an older or already-verified revision.
    if (
      prev !== null &&
      typeof hint.revision === 'number' &&
      hint.revision <= prev.revision &&
      (!hint.commitSha || hint.commitSha === prev.digest)
    ) {
      entry.state = { ...entry.state, lastHintAtMs: hint.observedAtMs ?? now() }
      return
    }
    entry.state = { ...entry.state, lastHintAtMs: hint.observedAtMs ?? now() }
    void runCheck(entry, hint)
  }

  async function checkNow(sourceId?: string): Promise<void> {
    if (stopped) return
    if (sourceId !== undefined) {
      const entry = entries.get(sourceId)
      if (entry) await runCheck(entry)
      return
    }
    await Promise.all([...entries.values()].map(entry => runCheck(entry)))
  }

  function subscribe(listener: (state: Readonly<Record<string, CrossLogSourceState<T>>>) => void): () => void {
    listeners.add(listener)
    return () => { listeners.delete(listener) }
  }

  function stop(): void {
    if (stopped) return
    stopped = true
    controller.abort()
    if (pollTimer !== null) {
      clearInterval(pollTimer)
      pollTimer = null
    }
    for (const entry of entries.values()) {
      if (entry.retryTimer !== null) {
        clearTimeout(entry.retryTimer)
        entry.retryTimer = null
      }
    }
    listeners.clear()
  }

  if (mode === 'poll') {
    pollTimer = setInterval(() => {
      if (!stopped) void checkNow()
    }, pollIntervalMs)
  }
  if (mode !== 'manual' && options.checkOnStart !== false) {
    void checkNow()
  }

  return { snapshot, notifyHint, checkNow, subscribe, stop }
}
