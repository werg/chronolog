import { utf8 } from '@chronolog/canonical'
import { canonicalJson } from '@chronolog/protocol'

/** The most pages one working set names. */
export const HOT_PAGES_MAX = 1024

/**
 * The memory pages (4 KiB indices, first touched first) a step of a resident process read or wrote
 * between going on at `from` and checkpointing to each of `to`. Advice for a later resume from any
 * of those roots, never part of what a step computes: two devices may record different sets and
 * agree on everything else.
 */
export interface WorkingSet {
  readonly from: string | null
  readonly to: readonly string[]
  readonly pages: readonly number[]
}

/**
 * A run's working sets as content (docs/LAZY_MEMORY.md, option D): what a resume from one
 * of its memory roots is likely to read, so a cold replica fetches those pages in one bounded batch
 * per tree level instead of restarting the run once per missing page.
 *
 * The node is advice. A claim names it beside its read set (`context.hotPages`), but no output, read
 * set or claim key commits to it: two replicas that recorded different sets agree on everything
 * else, and a replica that ignores it, or reads a wrong one, folds the same state with the same fuel.
 * It names its roots as bare hashes and links nothing, so fetching it never pulls a memory tree.
 */
export const HOT_PAGES_FORMAT = 'chronolog-hot-pages/v1'

/** Working sets one node carries: one per process a run checkpointed. */
const MAX_SETS = 8
/** Roots one set names as checkpointed. */
const MAX_TO = 16
const HEX64 = /^[0-9a-f]{64}$/u

/** Pages as sorted `[first, count]` runs: a 64 KiB Wasm page is one run of 16. */
function runsOf(pages: readonly number[]): [number, number][] {
  const sorted = [...new Set(pages)].sort((a, b) => a - b)
  const runs: [number, number][] = []
  for (const p of sorted) {
    const last = runs.at(-1)
    if (last !== undefined && last[0] + last[1] === p) last[1]++
    else runs.push([p, 1])
  }
  return runs
}

/** The node's bytes, or `null` when no set names a page. */
export function encodeHotPages(sets: readonly WorkingSet[]): Uint8Array | null {
  const kept = sets
    .filter(s => s.pages.length > 0 && (s.from !== null || s.to.length > 0))
    .slice(0, MAX_SETS)
    .map(s => ({ from: s.from, to: s.to.slice(-MAX_TO), pages: runsOf(s.pages.slice(0, HOT_PAGES_MAX)) }))
  if (kept.length === 0) return null
  return utf8(canonicalJson({ format: HOT_PAGES_FORMAT, pageSize: 4096, sets: kept }))
}

/** The working sets a node carries; `null` for anything malformed or past the bounds. */
export function parseHotPages(bytes: Uint8Array): WorkingSet[] | null {
  let raw: unknown
  try { raw = JSON.parse(new TextDecoder().decode(bytes)) } catch { return null }
  if (raw === null || typeof raw !== 'object') return null
  const node = raw as { readonly format?: unknown; readonly pageSize?: unknown; readonly sets?: unknown }
  if (node.format !== HOT_PAGES_FORMAT || node.pageSize !== 4096 || !Array.isArray(node.sets) || node.sets.length > MAX_SETS) return null
  const out: WorkingSet[] = []
  for (const s of node.sets as unknown[]) {
    if (s === null || typeof s !== 'object') return null
    const { from, to, pages } = s as { readonly from?: unknown; readonly to?: unknown; readonly pages?: unknown }
    if (from !== null && (typeof from !== 'string' || !HEX64.test(from))) return null
    if (!Array.isArray(to) || to.length > MAX_TO || !to.every(t => typeof t === 'string' && HEX64.test(t))) return null
    if (!Array.isArray(pages)) return null
    const list: number[] = []
    for (const run of pages as unknown[]) {
      if (!Array.isArray(run) || run.length !== 2) return null
      const [first, count] = run as unknown[]
      if (!Number.isSafeInteger(first) || !Number.isSafeInteger(count) || (first as number) < 0 || (count as number) < 1) return null
      if (list.length + (count as number) > HOT_PAGES_MAX) return null
      for (let i = 0; i < (count as number); i++) list.push((first as number) + i)
    }
    out.push({ from, to: to as string[], pages: list })
  }
  return out
}
