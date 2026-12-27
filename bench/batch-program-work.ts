/** What `bench/batch-program.mjs` measures, in Node and in browsers. The program is the one of the tests (rust/batch-fixture): a payment reads and writes two rows. */
import { batchCounters, resetBatchCounters, type BatchAdopted, type BatchFact, type BatchProgram } from '../packages/materializer/src/batch-program.js'
import { begin, calls, facts, get, give, key, load, onto, over, pay, people, PUBLIC, random, rows as plainRows, run, settle, spin, topicOf, walk, type Options, type Store, type World } from '../packages/materializer/src/batch-program.test-support.js'

const MiB = 1024 * 1024
const round = (n: number, digits = 3): number => Number(n.toPrecision(digits))

/** In ms: the time this thread has worked, where the engine tells (Node), so that other work on the machine does not count; else the time that passed. */
const cpu = (globalThis as { process?: { threadCpuUsage?: () => { user: number; system: number } } }).process?.threadCpuUsage
const now = cpu === undefined ? (): number => performance.now() : (): number => { const { user, system } = cpu(); return (user + system) / 1_000 }

/** The time spent in calls of modules, with the words they say: the rest is what the host does around them. */
const inside = { ms: 0 }
const timed = (call: unknown) => (...args: number[]): unknown => {
  const start = now()
  try { return (call as (...args: number[]) => unknown)(...args) } finally { inside.ms += now() - start }
}
function timeModules(): void {
  const { Instance } = WebAssembly
  // An instance answers `exports` itself, so what is handed out is a copy of them
  WebAssembly.Instance = function (module: WebAssembly.Module, imports?: WebAssembly.Imports) {
    const { exports } = new Instance(module, imports)
    return { exports: { ...exports, call: timed(exports['call']), alloc: timed(exports['alloc']) } }
  } as unknown as typeof WebAssembly.Instance
}

export interface Row {
  readonly what: string
  /** The best of the rounds: the others have waited for something else. */
  readonly usPerEntry: number
  /** Of that, what the host took outside of the calls: messages, new nodes, hashes. */
  readonly hostUsPerEntry: number
  /** What the program did itself, in `bound` and `run`. */
  readonly instructionsPerEntry: number
  /** What it was charged besides, for words and bytes: a price, and no work of this device. */
  readonly chargedPerEntry: number
  /** Without those that only asked for the bound. A session asks for that once for each payload (`BatchBinding`). */
  readonly runsPerEntry: number
  readonly boundsPerEntry: number
  readonly newNodesPerEntry: number
  readonly moduleMiB: number
}

/** `spread`: also with a topic for each person, or nearly so, as accounts of a ledger are. */
export async function entries(wasm: Uint8Array, rounds: number, sizes: readonly number[], spread: boolean): Promise<Row[]> {
  timeModules()
  const program = await load(wasm, { memoryBytes: 128 * MiB })
  const rows: Row[] = []
  for (const size of sizes) {
    for (const setting of spread ? [PUBLIC, over(size)] : [PUBLIC]) {
      const { store, world } = begin(program, people(size, 1_000_000), setting)
      const where = `${size} rows in ${world.size === 1 ? 'one topic' : `${world.size} topics`}`
      const next = random(1)
      const one = (): string => `p${next(size)}`
      const report = (what: string, count: number, ms: number, host: number, nodes: number): void => {
        const c = batchCounters
        rows.push({
          what: `${what}, ${where}`, usPerEntry: round(ms * 1_000 / count), hostUsPerEntry: round(host * 1_000 / count), instructionsPerEntry: Math.round((c.instructions - c.charged) / count), chargedPerEntry: Math.round(c.charged / count),
          runsPerEntry: round((c.calls - c.bounds) / count), boundsPerEntry: round(c.bounds / count), newNodesPerEntry: round(nodes / count), moduleMiB: round(c.memoryBytes / MiB),
        })
      }
      /** `bound` and `run`, as whoever folds calls them. */
      const measure = (what: string, count: number, cut: number, fresh: boolean, make: () => Uint8Array, more: Partial<Options> = {}): void => {
        let best = Infinity
        let host = 0
        let nodes = 0
        const options = { ...setting, ...more }
        for (let r = 0; r < rounds; r++) {
          const batches: BatchFact[][] = []
          for (let at = 0; at < count; at += cut) batches.push(facts(Array.from({ length: Math.min(cut, count - at) }, make), r * count + at))
          let held = world
          program.forget()
          // A warm instance has seen the state
          if (!fresh) held = settle(program, held, facts(Array.from({ length: 2_000 }, make), 10_000_000 + r * 2_000), store, setting).world
          resetBatchCounters()
          nodes = 0
          inside.ms = 0
          let ms = 0
          for (const batch of batches) {
            if (fresh) program.forget()
            const start = now()
            const { names, result } = calls(program, held, batch, store, options)
            ms += now() - start
            if (result.outcomes.length !== batch.length) throw new Error('an entry has no outcome')
            nodes += result.nodes.length
            store.keep(result.nodes, [])
            held = onto(held, names, result).world
          }
          if (ms < best) { best = ms; host = ms - inside.ms }
        }
        report(what, count, best, host, nodes)
      }
      const payment = (): Uint8Array => pay(one(), one(), 1)
      measure('10,000 payments at once', 10_000, 10_000, false, payment)
      measure('payments by 1,000', 5_000, 1_000, false, payment)
      measure('payments by 1,000, with the states after each', 5_000, 1_000, false, payment, { each: true })
      measure('payments by 100', 2_000, 100, false, payment)
      measure('payments one by one', 200, 1, false, payment)
      measure('payments by 16, each time a fresh instance', 320, 16, true, payment)
      measure('10,000 payments to one person, whose state is not there', 10_000, 10_000, false, () => give(one(), 'p0', 1), { unseen: world.size > 1 })
      measure('reading one row, 10,000 at once', 10_000, 10_000, false, () => get(key('p1')))
      const plain = begin(program, plainRows(size), setting)
      resetBatchCounters()
      inside.ms = 0
      const [ms, nodes] = convert(program, plain.world, plain.store, setting)
      report('taking over from another program, for each row', size, ms, ms - inside.ms, nodes)
    }
  }
  return rows
}

/** Every topic, each row of it written anew. */
function convert(program: BatchProgram, world: World, store: Store, setting: Options): [ms: number, nodes: number] {
  let [ms, nodes] = [0, 0]
  for (const name of world.keys()) {
    const topic = topicOf(setting, world, name)
    let so: BatchAdopted | undefined
    do {
      const start = now()
      const next = program.adopt(setting, { module: '22'.repeat(32), config: key('!') }, topic, store, so)
      ms += now() - start
      if ('refused' in next) throw new Error(next.refused)
      nodes += next.nodes.length
      store.keep(next.nodes, [])
      so = next
    } while (so.next !== undefined)
  }
  return [ms, nodes]
}

/** Nanoseconds an instruction takes: of plain arithmetic, and of a walk through 64 MiB in which each step waits for memory. */
export async function speed(wasm: Uint8Array, rounds: number, scale = 1): Promise<{ readonly plain: number; readonly walk: number }> {
  const program = await load(wasm, { memoryBytes: 128 * MiB, maxGuard: 2 ** 40 })
  const { store, world } = begin(program, people(10))
  let n = 0
  const time = (payload: Uint8Array): { readonly ms: number; readonly instructions: number } => {
    resetBatchCounters()
    const start = now()
    const { outcomes } = run(program, world, facts([payload], n++), store)
    if (outcomes[0]!.code !== 'accepted') throw new Error(outcomes[0]!.code)
    return { ms: now() - start, instructions: batchCounters.instructions }
  }
  /** What more work adds, so that nothing around it counts. The best of each first: a slow round of the smaller would make the difference too small. */
  const each = (make: (units: number) => Uint8Array, units: number): number => {
    const best = (payload: Uint8Array): { readonly ms: number; readonly instructions: number } =>
      Array.from({ length: rounds + 1 }, () => time(payload)).reduce((a, b) => b.ms < a.ms ? b : a)
    const some = best(make(units)), more = best(make(3 * units))
    return round((more.ms - some.ms) * 1e6 / (more.instructions - some.instructions))
  }
  const says = 1_000_000_000
  return { plain: each(units => spin(says, units), 300_000 * scale), walk: each(steps => walk(says, steps), 5_000_000 * scale) }
}
