import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

/**
 * Benchmarks measure what an app gets, and no app waits for finality: a `whenFinal(` call in a
 * benchmark measures a path no user takes. Every one is listed here with its reason; any other
 * fails `bench-finality-waits.test.ts` (`bench/checks/no-finality-wait.check.ts` covers the flows).
 */
export const BENCH_FINALITY_WAITS: Readonly<Record<string, { readonly calls: number; readonly reason: string }>> = {
  'bench/pagelog.bench.ts': { calls: 1, reason: 'checkpoints are published from the final prefix: setup for the cold readers, not a user path' },
}

/** The `whenFinal(` calls in a source text. */
export function countFinalityWaits(source: string): number {
  return source.match(/\bwhenFinal\(/gu)?.length ?? 0
}

const ROOT = resolve(import.meta.dirname, '../../..')

/** `whenFinal(` calls per file of bench/*.ts and tools/check-bench-regression.ts (files with none left out). */
export function benchFinalityWaits(root: string = ROOT): Record<string, number> {
  const files = [
    ...readdirSync(join(root, 'bench')).filter(name => name.endsWith('.ts')).map(name => `bench/${name}`),
    'tools/check-bench-regression.ts',
  ].sort()
  const found: Record<string, number> = {}
  for (const file of files) {
    const calls = countFinalityWaits(readFileSync(join(root, file), 'utf8'))
    if (calls > 0) found[file] = calls
  }
  return found
}
