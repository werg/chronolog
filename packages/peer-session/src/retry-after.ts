/** `Retry-After` as milliseconds (delta-seconds or an HTTP date), capped at 5 minutes. */
export function retryAfterMs(value: string | null, nowMs = Date.now()): number | undefined {
  if (value === null || value.trim() === '') return undefined
  const seconds = /^\d+$/u.test(value.trim()) ? Number(value.trim()) : (Date.parse(value) - nowMs) / 1000
  if (!Number.isFinite(seconds)) return undefined
  return Math.min(300_000, Math.max(0, Math.round(seconds * 1000)))
}
