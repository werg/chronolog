import { installProcessProofVerifier, processProofVerifier, type ProvedRun } from '../../packages/materializer/src/process-proof-verifier.js'
import { FuelMeter } from '../../packages/materializer/src/wasm-sandbox.js'

/** The proofs in proofs/wasm-native/fixtures under the pinned verifier: the same answers and fuel in Node, Chromium and workerd. Bytes in Base64. */
export interface ProbeInput {
  /** `module`: the program. `image`: what a hidden program is known by. `list`: what a proof for many runs is for, which are of no one run. */
  proofs: { name: string; proof: string; run: string; image?: string; module?: string; list?: string
    /** With `module`: the check goes by its root, which is made here, for a run beside the system (2), a slice of a job (3) or a folded run beside the system (4). */
    beside?: 2 | 3 | 4
    /** The other modules of a folded run, in their order. */
    others?: string[]
    /** A proof that is right and of no run, as that of a job's last slice is: it is refused as one. */
    noRun?: true }[]
}

export interface ProbeResult { fuel: Record<string, number>; refused: number; ms: number }

function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message) }
const changed = (bytes: Uint8Array, at: number) => bytes.map((b, i) => i === at ? b ^ 1 : b)
const decoded = (text: string): Uint8Array => Uint8Array.from(globalThis.atob(text), c => c.charCodeAt(0))

export async function probe(input: ProbeInput, compiled?: WebAssembly.Module): Promise<ProbeResult> {
  const started = performance.now()
  // A runtime that compiles nothing is given the metered module
  if (compiled !== undefined) installProcessProofVerifier(compiled)
  const verifier = await processProofVerifier(), fuel: Record<string, number> = {}
  let refused = 0
  const refuses = (what: string, run: () => void) => {
    let took = true
    try { run() } catch { took = false }
    assert(!took, `taken: ${what}`)
    refused++
  }
  /** What a check takes, which is the same each time and not less. */
  const takes = (name: string, check: (fuel: FuelMeter) => void) => {
    const first = new FuelMeter(4_000_000), again = new FuelMeter(4_000_000)
    check(first)
    check(again)
    assert(first.used === again.used, `${name}: another fuel the second time`)
    fuel[name] = first.used
    refuses(`${name} on too little fuel`, () => { check(new FuelMeter(first.used - 1)) })
  }
  const all = input.proofs.map(p => {
    const { name, noRun = false } = p, proof = decoded(p.proof), run = decoded(p.run), list = p.list === undefined ? undefined : decoded(p.list)
    const by = p.image !== undefined ? { image: decoded(p.image) } : p.module === undefined ? {} : p.beside === undefined ? { module: decoded(p.module) }
      : { roots: Uint8Array.from([p.module, ...p.others ?? []].flatMap(module => [...verifier.root({ module: decoded(module), beside: p.beside! })])) }
    return { name, noRun, list, proved: { proof, run, ...by } satisfies ProvedRun }
  })
  for (const { name, noRun, list, proved } of all) {
    const { proof, run, image, module, roots } = proved, last = proof.length - 1
    if (list !== undefined) {
      takes(name, meter => { verifier.verifyBatch(proof, list, meter) })
      refuses(`${name} with a changed proof`, () => { verifier.verifyBatch(changed(proof, last), list) })
      refuses(`${name} for another list`, () => { verifier.verifyBatch(proof, changed(list, list.length - 1)) })
      refuses(`${name} for a shorter list`, () => { verifier.verifyBatch(proof, list.slice(65)) })
      continue
    }
    if (noRun) { refuses(`${name} as a run`, () => { verifier.verify(proved) }); continue }
    takes(name, meter => { verifier.verify(proved, meter) })
    const other = all.find(q => q.proved.run.length === run.length && q.proved.run.some((b, i) => b !== run[i]))!.proved
    refuses(`${name} with a changed proof`, () => { verifier.verify({ ...proved, proof: changed(proof, last) }) })
    refuses(`${name} cut short`, () => { verifier.verify({ ...proved, proof: proof.slice(0, 40) }) })
    refuses(`${name} of a changed run`, () => { verifier.verify({ ...proved, run: changed(run, run.length - 2) }) })
    refuses(`${name} of a longer name`, () => { verifier.verify({ ...proved, run: Uint8Array.from([...run, 32]) }) })
    refuses(`${name} of another run`, () => { verifier.verify({ ...proved, run: other.run }) })
    refuses(`${name} by another hidden program`, () => { verifier.verify({ proof, run, image: image === undefined ? new Uint8Array(32).fill(1) : changed(image, 0) }) })
    refuses(`${name} by no program`, () => { verifier.verify({ proof, run }) })
    // A program with one more section that does nothing
    if (module !== undefined) refuses(`${name} by another program`, () => { verifier.verify({ proof, run, module: Uint8Array.from([...module, 0, 2, 1, 120]) }) })
    if (roots !== undefined) {
      refuses(`${name} by another root`, () => { verifier.verify({ proof, run, roots: changed(roots, roots.length - 1) }) })
      refuses(`${name} by one root too many`, () => { verifier.verify({ proof, run, roots: Uint8Array.from([...roots, ...roots]) }) })
    }
  }
  return { fuel, refused, ms: Math.round(performance.now() - started) }
}
