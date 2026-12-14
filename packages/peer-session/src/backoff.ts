/**
 * A retry delay that doubles per attempt from `baseMs` up to `maxMs`, drawn from its upper half so
 * that many clients refused or dropped together (a deploy, a restarted object) come back spread out.
 */
export function backoffMs(attempt: number, options: { readonly baseMs: number; readonly maxMs: number }, random: () => number = Math.random): number {
  const ceiling = Math.min(options.maxMs, options.baseMs * 2 ** Math.min(Math.max(0, attempt), 30))
  return Math.round(ceiling / 2 + random() * (ceiling / 2))
}
