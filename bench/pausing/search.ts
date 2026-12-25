/**
 * Compares random programs of the pausing pass with the canonical ones for as long as wanted. The tests take the first few.
 *   npx tsx bench/pausing/search.ts first count [fuels|stops|pages|frames|tight ...]
 */
import { compareFrames, compareFuels, comparePages, compareStops, compareTight } from '../../packages/materializer/src/wasm-pausing-compare.fixture.js'

const COMPARE: Record<string, (seed: number) => unknown> = { fuels: compareFuels, stops: compareStops, pages: comparePages, frames: compareFrames, tight: compareTight }
const [first = '0', count = '1000', ...kinds] = process.argv.slice(2), wanted = kinds.length > 0 ? kinds : Object.keys(COMPARE)
const start = performance.now(), failed: string[] = []
for (let seed = Number(first); seed < Number(first) + Number(count); seed++) for (const kind of wanted) {
  try { COMPARE[kind]!(seed) } catch (error) { failed.push(`${kind} ${seed}`); console.log(`${kind} of program ${seed}:`, error instanceof Error ? error.message.slice(0, 600) : error) }
}
console.log(`programs ${first} to ${Number(first) + Number(count) - 1}, ${wanted.join(', ')}: ${failed.length === 0 ? 'all as the canonical module' : `${failed.length} differ: ${failed.slice(0, 20).join(', ')}`}, ${((performance.now() - start) / 1000).toFixed(0)} s`)
if (failed.length > 0) process.exitCode = 1
