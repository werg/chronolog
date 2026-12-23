// @ts-nocheck: a prototype whose types are not written down; what becomes of it in packages/ is TypeScript
/* global TextDecoder, WebAssembly, console, crypto, performance */
// The prover and checker in JavaScript, the same file in Node, a worker and a page. The module wants a few calls of WASI; it gets random bytes and no files.
const refuse = () => 52 // "not supported"
export async function load(source) {
  let memory
  const view = () => new DataView(memory.buffer)
  const wasi = {
    random_get(at, size) {
      for (let i = 0; i < size; i += 65536) crypto.getRandomValues(new Uint8Array(memory.buffer, at + i, Math.min(65536, size - i)))
      return 0
    },
    environ_sizes_get(count, size) { view().setUint32(count, 0, true); view().setUint32(size, 0, true); return 0 },
    environ_get: () => 0,
    clock_time_get(_id, _precision, at) { view().setBigUint64(at, BigInt(Math.round(performance.now() * 1e6)), true); return 0 },
    fd_write(_fd, vectors, count, written) {
      let size = 0, text = ''
      for (let i = 0; i < count; i++) {
        const at = view().getUint32(vectors + 8 * i, true), length = view().getUint32(vectors + 8 * i + 4, true)
        text += new TextDecoder().decode(new Uint8Array(memory.buffer, at, length).slice())
        size += length
      }
      console.error(text)
      view().setUint32(written, size, true)
      return 0
    },
    proc_exit(code) { throw new Error(`the prover ended with ${code}`) },
  }
  const module = source instanceof WebAssembly.Module ? source : await WebAssembly.compile(source)
  const imports = {}
  for (const { module: from, name } of WebAssembly.Module.imports(module)) (imports[from] ??= {})[name] = wasi[name] ?? refuse
  const { exports } = await WebAssembly.instantiate(module, imports)
  memory = exports.memory
  exports._initialize?.()
  const put = (...parts) => {
    const at = exports.shown_room(parts.reduce((n, p) => n + p.length, 0))
    let to = at
    for (const p of parts) { new Uint8Array(memory.buffer, to, p.length).set(p); to += p.length }
  }
  const out = (size) => new Uint8Array(memory.buffer, exports.shown_at(), size).slice()
  return {
    STATEMENT: 171,
    prove(statement, secret) {
      put(statement, secret)
      const size = exports.shown_prove()
      if (size === 0) throw new Error('SHOWN_INPUT: no statement of this kind')
      return out(size)
    },
    check(statement, proof) { put(statement, proof); return exports.shown_check() === 1 },
    sample(kind, depth, isPrivate) { return out(exports.shown_sample(kind, depth, isPrivate ? 1 : 0)) },
    bulk(count, what) { return exports.shown_bulk(count, what) },
    memory: () => memory.buffer.byteLength,
  }
}
/** The same bit of plain work everywhere, in ms: how fast this place is just now. */
export function work() {
  const t = performance.now()
  let x = 1
  for (let i = 0; i < 2e8; i++) x = Math.imul(x, 1103515245) + 12345 | 0
  return x === 0 ? 0 : Math.round(performance.now() - t)
}
export function measure(shown, kind, depth, isPrivate, runs) {
  const input = shown.sample(kind, depth, isPrivate)
  const statement = input.slice(0, shown.STATEMENT), secret = input.slice(shown.STATEMENT)
  const prove = [], check = []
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
  const of = (list) => { const s = list.slice().sort((a, b) => a - b); return { first: Math.round(list[0]), median: +s[s.length >> 1].toFixed(1), min: +s[0].toFixed(1), max: +s.at(-1).toFixed(1) } }
  return { kind: ['seat', 'message', 'total', 'lasting'][kind], depth, private: isPrivate, runs, bytes, prove: of(prove), check: of(check), memoryMB: Math.round(shown.memory() / 1e6) }
}
/** Writing so many seats at once, in ms: only the half without a name, 4 slots anew, 8 slots anew. The median of three. */
export const bulk = (shown) => [1000, 10_000, 100_000].flatMap((seats) => [0, 1, 2].map((what) => ({ seats, what: ['only the unnamed half', '4 slots anew', '8 slots anew'][what],
  ms: Math.round([0, 1, 2].map(() => shown.bulk(seats, what)).sort((a, b) => a - b)[1]) })))
