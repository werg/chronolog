// The prover and checker in JavaScript, the same file in Node, a worker and a page. The module wants a few calls of WASI; it gets random bytes and no files.

interface ShownWasmExports {
  readonly memory: WebAssembly.Memory
  readonly _initialize?: () => void
  readonly shown_room: (size: number) => number
  readonly shown_at: () => number
  readonly shown_prove: () => number
  readonly shown_check: () => number
  readonly shown_sample: (kind: number, depth: number, isPrivate: number) => number
  readonly shown_bulk: (count: number, what: number) => number
}

export interface ShownRuntime {
  readonly STATEMENT: number
  prove(statement: Uint8Array, secret: Uint8Array): Uint8Array
  check(statement: Uint8Array, proof: Uint8Array): boolean
  sample(kind: number, depth: number, isPrivate: boolean): Uint8Array
  bulk(count: number, what: number): number
  memory(): number
}

export interface TimingStats {
  readonly first: number
  readonly median: number
  readonly min: number
  readonly max: number
}

export interface MeasureResult {
  readonly kind: string
  readonly depth: number
  readonly private: boolean
  readonly runs: number
  readonly bytes: number
  readonly prove: TimingStats
  readonly check: TimingStats
  readonly memoryMB: number
}

export interface BulkResult {
  readonly seats: number
  readonly what: string
  readonly ms: number
}

const refuse = (): number => 52 // "not supported"

export async function load(source: WebAssembly.Module | BufferSource): Promise<ShownRuntime> {
  let memory: WebAssembly.Memory | undefined = undefined
  const mem = (): WebAssembly.Memory => {
    if (!memory) throw new Error('SHOWN_MEMORY_UNINITIALIZED')
    return memory
  }
  const view = (): DataView => new DataView(mem().buffer)
  const wasi: Record<string, (...args: number[]) => number> = {
    random_get(at: number, size: number) {
      const m = mem()
      for (let i = 0; i < size; i += 65536) {
        crypto.getRandomValues(new Uint8Array(m.buffer, at + i, Math.min(65536, size - i)))
      }
      return 0
    },
    environ_sizes_get(count: number, size: number) {
      view().setUint32(count, 0, true)
      view().setUint32(size, 0, true)
      return 0
    },
    environ_get: () => 0,
    clock_time_get(_id: number, _precision: number, at: number) {
      view().setBigUint64(at, BigInt(Math.round(performance.now() * 1e6)), true)
      return 0
    },
    fd_write(_fd: number, vectors: number, count: number, written: number) {
      let size = 0
      let text = ''
      const m = mem()
      for (let i = 0; i < count; i++) {
        const at = view().getUint32(vectors + 8 * i, true)
        const length = view().getUint32(vectors + 8 * i + 4, true)
        text += new TextDecoder().decode(new Uint8Array(m.buffer, at, length).slice())
        size += length
      }
      console.error(text)
      view().setUint32(written, size, true)
      return 0
    },
    proc_exit(code: number): never {
      throw new Error(`the prover ended with ${code}`)
    },
  }
  const module = source instanceof WebAssembly.Module ? source : await WebAssembly.compile(source)
  const imports: Record<string, Record<string, WebAssembly.ImportValue>> = {}
  for (const { module: from, name } of WebAssembly.Module.imports(module)) {
    const ns = (imports[from] ??= {})
    ns[name] = wasi[name] ?? refuse
  }
  const instance = await WebAssembly.instantiate(module, imports)
  const exports = instance.exports as unknown as ShownWasmExports
  memory = exports.memory
  exports._initialize?.()
  const put = (...parts: Uint8Array[]): void => {
    const at = exports.shown_room(parts.reduce((n, p) => n + p.length, 0))
    let to = at
    const m = mem()
    for (const p of parts) {
      new Uint8Array(m.buffer, to, p.length).set(p)
      to += p.length
    }
  }
  const out = (size: number): Uint8Array => new Uint8Array(mem().buffer, exports.shown_at(), size).slice()
  return {
    STATEMENT: 171,
    prove(statement, secret) {
      put(statement, secret)
      const size = exports.shown_prove()
      if (size === 0) throw new Error('SHOWN_INPUT: no statement of this kind')
      return out(size)
    },
    check(statement, proof) {
      put(statement, proof)
      return exports.shown_check() === 1
    },
    sample(kind, depth, isPrivate) {
      return out(exports.shown_sample(kind, depth, isPrivate ? 1 : 0))
    },
    bulk(count, what) {
      return exports.shown_bulk(count, what)
    },
    memory: () => mem().buffer.byteLength,
  }
}

/** The same bit of plain work everywhere, in ms: how fast this place is just now. */
export function work(): number {
  const t = performance.now()
  let x = 1
  for (let i = 0; i < 2e8; i++) x = (Math.imul(x, 1103515245) + 12345) | 0
  return x === 0 ? 0 : Math.round(performance.now() - t)
}

export function measure(shown: ShownRuntime, kind: number, depth: number, isPrivate: boolean, runs: number): MeasureResult {
  const input = shown.sample(kind, depth, isPrivate)
  const statement = input.slice(0, shown.STATEMENT)
  const secret = input.slice(shown.STATEMENT)
  const prove: number[] = []
  const check: number[] = []
  let bytes = 0
  for (let i = 0; i < runs; i++) {
    let t = performance.now()
    const proof = shown.prove(statement, secret)
    prove.push(performance.now() - t)
    t = performance.now()
    if (!shown.check(statement, proof)) throw new Error('an honest proof is refused')
    check.push(performance.now() - t)
    bytes = proof.length
  }
  const of = (list: number[]): TimingStats => {
    const s = list.slice().sort((a, b) => a - b)
    return {
      first: Math.round(list[0] ?? 0),
      median: +(s[s.length >> 1] ?? 0).toFixed(1),
      min: +(s[0] ?? 0).toFixed(1),
      max: +(s.at(-1) ?? 0).toFixed(1),
    }
  }
  const kindNames = ['seat', 'message', 'total', 'lasting'] as const
  return {
    kind: kindNames[kind] ?? String(kind),
    depth,
    private: isPrivate,
    runs,
    bytes,
    prove: of(prove),
    check: of(check),
    memoryMB: Math.round(shown.memory() / 1e6),
  }
}

/** Writing so many seats at once, in ms: only the half without a name, 4 slots anew, 8 slots anew. The median of three. */
export const bulk = (shown: ShownRuntime): BulkResult[] => {
  const labels = ['only the unnamed half', '4 slots anew', '8 slots anew'] as const
  return [1000, 10_000, 100_000].flatMap(seats =>
    [0, 1, 2].map(what => ({
      seats,
      what: labels[what] ?? String(what),
      ms: Math.round([0, 1, 2].map(() => shown.bulk(seats, what)).sort((a, b) => a - b)[1] ?? 0),
    })),
  )
}
