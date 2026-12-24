/**
 * Gate for the Wasm residency check (docs/LAZY_MEMORY.md, B and D): one notebook-like cell, run
 * with and without the check. `pnpm tsx bench/wasm-lazy-memory.bench.ts`
 *
 * The cell is a resident process whose first quantum builds a heap over the whole image, as an
 * interpreter does when it imports its modules, then waits for input. The measured quantum is the
 * cell: an interpreter loop over a bytecode region, a dispatch table and a hash table, with a
 * scattered read of the heap every `--scatter` steps and one bulk copy; then it prints and exits.
 *
 * For each build it reports:
 * - the compiled code size and compile time;
 * - the cell's warm run time (every node held; the minimum over `--rounds`);
 * - a cold resume on a replica that holds nothing: the requests and nodes it fetches and their
 *   bytes, its run time without the network, and that time plus `requests × --rtt` ms.
 *
 * Builds: `plain` (no check; a cold replica fetches the whole image, one request per tree level, as
 * the fold's fault on the memory root does), `fuel` and `io` (the check under each poll policy; a
 * cold replica resumes lazily and fetches each missed 64 KiB block) and `fuel+advice` (the check,
 * and the pages the origin's run recorded prefetched first, one request per tree level). The
 * `fuel+fill` row is the idle fill after the blind `fuel` resume: the rest of the image, level by
 * level in answers of up to 1 MiB (its cold columns count the fill); a later cell then fetches
 * nothing. Every
 * build must print the same stdout and charge the cell the same fuel, and each cold resume must
 * charge what its warm one did, the cumulative count included; the script fails otherwise.
 *
 * `--wasm <file>` adds a compile-only comparison for a real program, such as CPython's
 * `python3.wasm`: code size and compile time with and without the check.
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.mjs'
import { readFileSync } from 'node:fs'
import { performance } from 'node:perf_hooks'
import binaryen from 'binaryen'
import { ContentAddressedStore, MemoryBytesStore, prefetchMerklePages } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import type { UsageVector } from '@chronolog/kernel'
import { compileWasmContinuation } from '../packages/materializer/src/wasm-continuation-compiler.js'
import { putWasmContinuationProgram, WASM_MERKLE_CHECKPOINT_FORMAT } from '../packages/materializer/src/wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../packages/materializer/src/wasi-proc-v3.js'
import { MissingDependencyError } from '../packages/materializer/src/sandbox-errors.js'

const arg = (name: string): string | undefined => { const i = process.argv.indexOf(`--${name}`); return i >= 0 ? process.argv[i + 1] : undefined }
const num = (name: string, fallback: number): number => { const v = Number(arg(name)); return Number.isFinite(v) && v > 0 ? v : fallback }
const IMAGE_MIB = num('image-mib', 64)
const STEPS = num('steps', 2_000_000)
const SCATTER = num('scatter', 4096)
const ROUNDS = num('rounds', 3)
const RTT = num('rtt', 50)
const WASM = arg('wasm')

const PAGE = 4096
const IMAGE_PAGES = IMAGE_MIB * 256
const WASM_PAGES = IMAGE_PAGES / 16
const MAX_MEMORY = IMAGE_PAGES * PAGE * 2
// Layout: bytecode in pages 1-15, a dispatch table in 16-31, a 1 MiB hash table in 32-287, and
// the heap the first quantum builds from page 288 to the end of the image.
const CODE = 1 * PAGE
const TABLE = 16 * PAGE
const HASH = 32 * PAGE
const HEAP = 288 * PAGE
const END = IMAGE_PAGES * PAGE

const WAT = `(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
  (memory (export "memory") ${WASM_PAGES} ${WASM_PAGES * 2})
  (func $pause (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0))))))
  (func $hex (param $at i32) (param $v i32) (local $i i32)
    (loop $d
      (i32.store8 (i32.add (local.get $at) (i32.sub (i32.const 7) (local.get $i)))
        (i32.load8_u offset=${TABLE} (i32.and (i32.shr_u (local.get $v) (i32.shl (local.get $i) (i32.const 2))) (i32.const 15))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $d (i32.lt_u (local.get $i) (i32.const 8)))))
  (func (export "_start") (local $p i32) (local $pc i32) (local $acc i32) (local $x i32) (local $n i32) (local $slot i32)
    ;; Imports: a header on every heap page, bytecode, a dispatch table and a hash table
    (local.set $p (i32.const ${HEAP}))
    (loop $heap
      (i64.store (local.get $p) (i64.extend_i32_u (local.get $p)))
      (local.set $p (i32.add (local.get $p) (i32.const ${PAGE})))
      (br_if $heap (i32.lt_u (local.get $p) (i32.const ${END}))))
    (local.set $p (i32.const 0))
    (loop $code
      (i32.store8 offset=${CODE} (local.get $p) (i32.and (i32.mul (local.get $p) (i32.const 2654435761)) (i32.const 255)))
      (local.set $p (i32.add (local.get $p) (i32.const 1)))
      (br_if $code (i32.lt_u (local.get $p) (i32.const ${15 * PAGE}))))
    (local.set $p (i32.const 0))
    (loop $table
      (i32.store offset=${TABLE + 64} (i32.shl (local.get $p) (i32.const 2)) (i32.add (i32.mul (local.get $p) (i32.const 40503)) (i32.const 1)))
      (local.set $p (i32.add (local.get $p) (i32.const 1)))
      (br_if $table (i32.lt_u (local.get $p) (i32.const 256))))
    (local.set $p (i32.const 0))
    (loop $digits
      (i32.store8 offset=${TABLE} (local.get $p)
        (i32.add (i32.add (i32.const 48) (local.get $p)) (i32.mul (i32.gt_u (local.get $p) (i32.const 9)) (i32.const 39))))
      (local.set $p (i32.add (local.get $p) (i32.const 1)))
      (br_if $digits (i32.lt_u (local.get $p) (i32.const 16))))
    (call $pause)
    ;; The cell: an interpreter loop
    (local.set $x (i32.const 1))
    (loop $step
      (local.set $pc (i32.rem_u (i32.add (local.get $pc) (i32.const 1)) (i32.const ${15 * PAGE})))
      (local.set $x (i32.add (i32.mul (local.get $x) (i32.const 1664525)) (i32.const 1013904223)))
      (local.set $acc (i32.add (local.get $acc)
        (i32.load offset=${TABLE + 64} (i32.shl (i32.load8_u offset=${CODE} (local.get $pc)) (i32.const 2)))))
      (local.set $slot (i32.shl (i32.and (i32.shr_u (local.get $x) (i32.const 8)) (i32.const ${(256 * PAGE) / 8 - 1})) (i32.const 3)))
      (i64.store offset=${HASH} (local.get $slot)
        (i64.add (i64.load offset=${HASH} (local.get $slot)) (i64.extend_i32_u (local.get $acc))))
      (if (i32.eqz (i32.rem_u (local.get $n) (i32.const ${SCATTER})))
        (then (local.set $acc (i32.xor (local.get $acc) (i32.wrap_i64 (i64.load
          (i32.add (i32.const ${HEAP}) (i32.shl (i32.rem_u (i32.shr_u (local.get $x) (i32.const 4)) (i32.const ${IMAGE_PAGES - 288})) (i32.const 12)))))))))
      (local.set $n (i32.add (local.get $n) (i32.const 1)))
      (br_if $step (i32.lt_u (local.get $n) (i32.const ${STEPS}))))
    (memory.copy (i32.const ${HEAP + Math.floor((IMAGE_PAGES - 288 - 64) / 2) * PAGE}) (i32.const ${HASH}) (i32.const ${64 * PAGE}))
    (call $hex (i32.const 64) (local.get $acc))
    (i32.store8 (i32.const 72) (i32.const 10))
    (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 9))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`

function wasm(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

type Build = 'plain' | 'fuel' | 'io'
interface Cell { readonly status: string; readonly stdout?: string; readonly usage: UsageVector; readonly quantumFuelUsed: unknown; readonly cumulativeFuelUsed: unknown }
/** What the cell was charged: identical for every build and every resume. */
const charged = (cell: Cell): string => JSON.stringify([cell.usage, cell.quantumFuelUsed])
const BUILDS: readonly Build[] = ['plain', 'fuel', 'io']
const ms = (t: number) => `${t.toFixed(1)} ms`

async function compile(source: Uint8Array, build: Build, maxMemoryBytes: number) {
  const start = performance.now()
  const compiled = await compileWasmContinuation(source, {
    allowWasi: true, maxMemoryBytes, polls: build === 'io' ? 'io' : 'io+fuel', residency: build !== 'plain',
  })
  return { compiled, compileMs: performance.now() - start }
}

if (WASM !== undefined) {
  const source = new Uint8Array(readFileSync(WASM))
  console.log(`# ${WASM}: ${source.byteLength} bytes`)
  for (const build of BUILDS) {
    const { compiled, compileMs } = await compile(source, build, 4 * 1024 * 1024 * 1024 - 65536)
    console.log(`${build.padEnd(6)} code ${compiled.bytes.byteLength} bytes, compile ${ms(compileMs)}`)
  }
}

console.log(`# notebook-like cell: ${IMAGE_MIB} MiB image, ${STEPS} steps, a heap read every ${SCATTER}, rtt ${RTT} ms`)
const source = wasm(WAT)
const results: Record<string, unknown>[] = []
let reference: { stdout: string; usage: string } | undefined
let workingSet: readonly number[] = []

type Run = Awaited<ReturnType<typeof executeWasiProcV3>>
interface Built {
  readonly build: Build
  readonly origin: ContentAddressedStore
  readonly codeBytes: number
  readonly compileMs: number
  readonly checkpoint: string
  readonly run: (cas: ContentAddressedStore, checkpointRoot?: string, options?: { fetchNodes?: (hashes: readonly string[]) => Promise<void>; memory?: 'lazy' | 'eager' }) => Promise<Run>
}
const built: Built[] = []
for (const build of BUILDS) {
  const origin = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const { compiled, compileMs } = await compile(source, build, MAX_MEMORY)
  const program = await putWasmContinuationProgram(origin, compiled, 'public')
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: MAX_MEMORY, maxFuel: 4_000_000_000 }
  const quantum = (checkpointRoot?: string) => ({
    quantum: {
      entry: '_start', quantumFuel: 2_000_000_000,
      ...(checkpointRoot !== undefined ? { checkpointRoot, deliveries: [{ kind: 'stdin', data: 'run' }] } : {}),
    },
  }) as unknown as JsonValue
  const run: Built['run'] = (cas, checkpointRoot, options = {}) =>
    executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: quantum(checkpointRoot), ...options })
  const imports = await run(origin)
  built.push({ build, origin, codeBytes: compiled.bytes.byteLength, compileMs, checkpoint: (imports.output as { checkpointRoot: string }).checkpointRoot, run })
}

// Warm: every node held. Rounds interleave the variants, each round starting at the next one, so
// neither order nor the engine's warm-up favours any; each figure is the minimum over the rounds.
// `fuel/eager` is the resident build resumed from the whole image: against `plain` it is the cost
// of the check itself, against `fuel` the saving of a resume that reads only what it touches.
const warmVariants = [
  { label: 'plain', of: built[0]!, memory: undefined },
  { label: 'fuel', of: built[1]!, memory: 'lazy' as const },
  { label: 'fuel/eager', of: built[1]!, memory: 'eager' as const },
  { label: 'io', of: built[2]!, memory: 'lazy' as const },
]
const warm = new Map<string, number>(warmVariants.map(v => [v.label, Infinity]))
const cells = new Map<string, Cell>()
for (let round = 0; round < ROUNDS; round++) {
  for (let i = 0; i < warmVariants.length; i++) {
    const variant = warmVariants[(round + i) % warmVariants.length]!
    const start = performance.now()
    const cell = await variant.of.run(variant.of.origin, variant.of.checkpoint, variant.memory === undefined ? {} : { memory: variant.memory })
    warm.set(variant.label, Math.min(warm.get(variant.label)!, performance.now() - start))
    const out = cell.output as unknown as Cell
    if (out.status !== 'exited') throw new Error(`${variant.label}: the cell ended ${JSON.stringify(cell.output).slice(0, 400)}`)
    const usage = charged(out)
    reference ??= { stdout: out.stdout ?? '', usage }
    if (out.stdout !== reference.stdout || usage !== reference.usage) {
      throw new Error(`${variant.label}: the cell printed ${JSON.stringify(out.stdout)} with usage ${usage}, not ${JSON.stringify(reference.stdout)} with ${reference.usage}`)
    }
    cells.set(variant.label, out)
    if (variant.label === 'fuel') workingSet = cell.workingSet?.pages ?? []
  }
}

// Cold: a replica that holds nothing fetches every node from the origin
const coldVariants: { label: string; of: Built; advice: readonly number[] | 'all' | null }[] = [
  { label: 'plain', of: built[0]!, advice: 'all' },
  { label: 'fuel', of: built[1]!, advice: null },
  { label: 'fuel+advice', of: built[1]!, advice: workingSet },
  { label: 'io', of: built[2]!, advice: null },
]
const coldStores = new Map<string, ContentAddressedStore>()
for (const variant of coldVariants) {
  const { origin, checkpoint, run } = variant.of
  const cold = new ContentAddressedStore({ store: new MemoryBytesStore() })
  coldStores.set(variant.label, cold)
  const counts = { requests: 0, nodes: 0, bytes: 0 }
  const fetch = async (hashes: readonly string[]): Promise<void> => {
    counts.requests++
    for (const hash of hashes) {
      const node = await origin.get(hash, 'public')
      if (node === null) continue
      counts.nodes++
      counts.bytes += node.bytes.byteLength
      await cold.put(node.bytes, node.links, 'public')
    }
  }
  const start = performance.now()
  if (variant.advice !== null) {
    // The checkpoint node names the memory root; the advice (or, for an eager resume, every page)
    // is fetched under it one tree level a request
    const hash = checkpoint.slice('cas:sha256-'.length)
    await fetch([hash])
    const node = (await cold.get(hash, 'public'))!
    const parsed = JSON.parse(new TextDecoder().decode(node.bytes)) as { format: string; memoryRoot: string; memoryBytes: number }
    if (parsed.format !== WASM_MERKLE_CHECKPOINT_FORMAT) throw new Error('unexpected checkpoint format')
    const pages = variant.advice === 'all' ? Array.from({ length: Math.ceil(parsed.memoryBytes / PAGE) }, (_, i) => i) : variant.advice
    if (variant.advice !== 'all') counts.requests++ // the advice node
    await prefetchMerklePages(cold, parsed.memoryRoot.slice('cas:sha256-'.length), pages, { partition: 'public', fetch })
  }
  let result: Run | undefined
  for (let fault = 0; result === undefined; fault++) {
    if (fault > 100_000) throw new Error(`${variant.label}: too many faults`)
    try {
      result = await run(cold, checkpoint, { fetchNodes: fetch })
    } catch (err) {
      if (!(err instanceof MissingDependencyError)) throw err
      await fetch([err.hash])
    }
  }
  const coldMs = performance.now() - start
  // The whole charge, the first quantum's included (whose polls differ under `io`), as the warm resume of this build
  const got = result.output as unknown as Cell
  const warmCell = cells.get(variant.of.build)!
  if (got.stdout !== reference!.stdout || charged(got) !== reference!.usage || got.cumulativeFuelUsed !== warmCell.cumulativeFuelUsed) {
    throw new Error(`${variant.label}: a cold resume reached another output or usage than a warm one`)
  }
  results.push({
    build: variant.label, codeBytes: variant.of.codeBytes, compileMs: Math.round(variant.of.compileMs),
    warmMs: Math.round(warm.get(variant.label) ?? warm.get(variant.of.build)!),
    coldRequests: counts.requests, coldNodes: counts.nodes, coldKiB: Math.round(counts.bytes / 1024),
    coldMs: Math.round(coldMs), coldWithRttMs: Math.round(coldMs + counts.requests * RTT),
  })
}
// Idle fill (docs/LAZY_MEMORY.md#idle-prefetch): after the blind cold resume, the rest of the image
// comes in the background, level by level, in answers of up to 1 MiB (as closure answers carry it);
// a later cell, whatever pages it touches, then fetches nothing
{
  const { origin, checkpoint, run } = built[1]!
  const cold = coldStores.get('fuel')!
  const fill = { requests: 0, nodes: 0, bytes: 0 }
  const start = performance.now()
  const parsed = JSON.parse(new TextDecoder().decode((await cold.get(checkpoint.slice('cas:sha256-'.length), 'public'))!.bytes)) as { memoryRoot: string }
  let level = [parsed.memoryRoot.slice('cas:sha256-'.length)]
  while (level.length > 0) {
    const next: string[] = []
    const missing: string[] = []
    for (const hash of level) {
      const held = await cold.get(hash, 'public')
      if (held === null) missing.push(hash)
      else next.push(...held.links)
    }
    for (let i = 0; i < missing.length; i += 256) {
      fill.requests++
      for (const hash of missing.slice(i, i + 256)) {
        const node = (await origin.get(hash, 'public'))!
        fill.nodes++
        fill.bytes += node.bytes.byteLength
        await cold.put(node.bytes, node.links, 'public')
        next.push(...node.links)
      }
    }
    level = [...new Set(next)]
  }
  const fillMs = performance.now() - start
  let later = 0
  const again = await run(cold, checkpoint, { fetchNodes: async () => { later++ } })
  if (later > 0 || charged(again.output as unknown as Cell) !== reference!.usage) throw new Error('fuel+fill: a later cell fetched or charged differently')
  results.push({
    build: 'fuel+fill', codeBytes: built[1]!.codeBytes, compileMs: Math.round(built[1]!.compileMs), warmMs: Math.round(warm.get('fuel')!),
    coldRequests: fill.requests, coldNodes: fill.nodes, coldKiB: Math.round(fill.bytes / 1024),
    coldMs: Math.round(fillMs), coldWithRttMs: Math.round(fillMs + fill.requests * RTT),
  })
}
results.push({ build: 'fuel/eager', codeBytes: built[1]!.codeBytes, compileMs: Math.round(built[1]!.compileMs), warmMs: Math.round(warm.get('fuel/eager')!) })
console.table(results)
console.log(`stdout ${JSON.stringify(reference!.stdout)}, usage ${reference!.usage}`)
