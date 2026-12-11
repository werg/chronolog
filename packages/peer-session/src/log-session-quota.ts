import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { ProgramRejectedError, type DomainProgram } from '@chronolog/kernel'

export interface TokenBucketQuotaState {
  readonly buckets: Readonly<Record<string, { readonly tokens: number; readonly lastMs: number }>>
  readonly usage: Readonly<Record<string, number>>
}

/**
 * Exact `chronolog/quotas` continuous token-bucket fold reducer for `DomainFoldEngine`.
 * Preserves continuous refill, burst rejection (`quota:rate_limited`), variable costs,
 * and bounded bucket retention alongside Datalog tumbling ingress rate windows (§5.1).
 */
export function createTokenBucketQuotaProgram(config?: {
  readonly capacity?: number
  readonly refillPerSec?: number
  readonly maxBuckets?: number
}): DomainProgram {
  const capacity = config?.capacity ?? 60
  const refillPerSec = config?.refillPerSec ?? 1
  const maxBuckets = config?.maxBuckets ?? 2048
  const hash = bytesToHex(
    sha256Sync(utf8(`chronolog/quotas/v1:${capacity}:${refillPerSec}:${maxBuckets}`)),
  )

  return {
    hash,
    reduce(state, command, input, ctx) {
      const cur: TokenBucketQuotaState =
        state !== null && typeof state === 'object' && 'buckets' in (state as Record<string, unknown>)
          ? (state as TokenBucketQuotaState)
          : { buckets: {}, usage: {} }

      if (command !== 'consume') {
        throw new ProgramRejectedError(`quota:unknown_action:${command}`)
      }
      const rec = (input !== null && typeof input === 'object' ? input : {}) as Record<string, unknown>
      const cost = rec['cost'] === undefined ? 1 : Number(rec['cost'])
      if (!Number.isFinite(cost) || cost <= 0) {
        throw new ProgramRejectedError('quota:invalid_cost')
      }

      const actor = ctx.authorHex
      const nowMs = ctx.effectiveTimeMs
      const prev = cur.buckets[actor] ?? { tokens: capacity, lastMs: nowMs }
      const elapsedSec = Math.max(0, (nowMs - prev.lastMs) / 1000)
      const replenished = Math.min(capacity, prev.tokens + elapsedSec * refillPerSec)

      if (replenished < cost) {
        const retryAfterMs = Math.ceil(((cost - replenished) / Math.max(refillPerSec, 0.0001)) * 1000)
        throw new ProgramRejectedError(`quota:rate_limited:retryAfterMs=${retryAfterMs}`)
      }

      const nextTokens = replenished - cost
      const nextBuckets: Record<string, { readonly tokens: number; readonly lastMs: number }> = {
        ...cur.buckets,
        [actor]: { tokens: nextTokens, lastMs: nowMs },
      }
      const keys = Object.keys(nextBuckets)
      if (keys.length > maxBuckets) {
        keys.sort((a, b) => (nextBuckets[a]!.lastMs - nextBuckets[b]!.lastMs) || (a < b ? -1 : a > b ? 1 : 0))
        const drop = keys.length - maxBuckets
        for (let i = 0; i < drop; i++) {
          const k = keys[i]!
          if (k !== actor) delete nextBuckets[k]
        }
      }

      const prevUsage = cur.usage[actor] ?? 0
      const nextUsage: Record<string, number> = {
        ...cur.usage,
        [actor]: prevUsage + cost,
      }
      return {
        state: { buckets: nextBuckets, usage: nextUsage },
      }
    },
  }
}
