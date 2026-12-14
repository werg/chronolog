/**
 * The log stack's one retry delay: `baseMs` doubling per attempt up to `maxMs`, with a `jitter`
 * fraction of it (default a half) taken off at random, so peers that failed together come back
 * apart. A local timer that nothing else shares passes `jitter: 0`.
 */
export function backoffMs(attempt: number, options: { readonly baseMs: number; readonly maxMs: number; readonly jitter?: number }, random: () => number = Math.random): number {
  const ceiling = Math.min(options.maxMs, options.baseMs * 2 ** Math.min(Math.max(0, attempt), 30))
  const jitter = options.jitter ?? 0.5
  return Math.round(ceiling * (1 - jitter + jitter * random()))
}
