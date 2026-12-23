import { createReceiptVerifier, type ReceiptProof } from '../../packages/materializer/src/receipt-runtime.js'
import { RECEIPT_VERIFIER_METERED_SHA256 } from '../../packages/materializer/src/receipt-verifier-artifact.js'
import { FuelMeter } from '../../packages/materializer/src/wasm-sandbox.js'

/** The committed process receipts (proofs/wasi/fixtures/proofs) under the pinned checker: the same answers and fuel in Node, Chromium and workerd. */
export interface ProbeInput {
  wasm: number[]
  /** `image`: a jet's, 32 bytes. Without it the receipt is one of the reference image. */
  proofs: { name: string; receipt: number[]; journal: number[]; image?: number[] }[]
}

export interface ProbeResult { fuel: Record<string, number>; refused: number; ms: number }

function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message) }
const changed = (bytes: Uint8Array, at: number) => bytes.map((b, i) => i === at ? b ^ 1 : b)

export async function probe(input: ProbeInput, staticModule?: WebAssembly.Module): Promise<ProbeResult> {
  const started = performance.now(), wasm = Uint8Array.from(input.wasm)
  // A runtime that compiles nothing is given the metered module, which counts only under its pinned hash
  const verifier = staticModule === undefined ? await createReceiptVerifier(wasm)
    : await createReceiptVerifier(undefined, { precompiledModules: { [RECEIPT_VERIFIER_METERED_SHA256]: staticModule } })
  const fuel: Record<string, number> = {}
  let refused = 0
  const refuses = (what: string, run: () => void) => {
    let took = true
    try { run() } catch { took = false }
    assert(!took, `taken: ${what}`)
    refused++
  }
  const proofs = input.proofs.map(p => ({ name: p.name, proof: {
    receipt: Uint8Array.from(p.receipt), journal: Uint8Array.from(p.journal), ...(p.image === undefined ? {} : { image: Uint8Array.from(p.image) }),
  } satisfies ReceiptProof }))
  for (const [i, { name, proof }] of proofs.entries()) {
    const first = new FuelMeter(4_000_000), again = new FuelMeter(4_000_000)
    verifier.verify(proof, { fuel: first })
    verifier.verify(proof, { fuel: again })
    assert(first.used === again.used, `${name}: another fuel the second time`)
    fuel[name] = first.used
    const { receipt, journal, image } = proof, other = proofs[(i + 1) % proofs.length]!.proof
    refuses(`${name} with a changed receipt`, () => verifier.verify({ ...proof, receipt: changed(receipt, receipt.length - 1) }))
    refuses(`${name} cut short`, () => verifier.verify({ ...proof, receipt: receipt.slice(0, 40) }))
    refuses(`${name} with a changed journal`, () => verifier.verify({ ...proof, journal: changed(journal, journal.length - 2) }))
    refuses(`${name} with a longer journal`, () => verifier.verify({ ...proof, journal: Uint8Array.from([...journal, 32]) }))
    refuses(`${name} with another run's journal`, () => verifier.verify({ ...proof, journal: other.journal }))
    refuses(`${name} for another image`, () => verifier.verify({ receipt, journal, image: image === undefined ? new Uint8Array(32).fill(1) : changed(image, 0) }))
    if (image !== undefined) refuses(`${name} as the reference image's`, () => verifier.verify({ receipt, journal }))
    refuses(`${name} on too little fuel`, () => verifier.verify(proof, { fuel: new FuelMeter(first.used - 1) }))
  }
  if (staticModule === undefined) {
    let took = true
    try { await createReceiptVerifier(changed(wasm, wasm.length - 1)) } catch { took = false }
    assert(!took, 'taken: another checker')
    refused++
  }
  return { fuel, refused, ms: Math.round(performance.now() - started) }
}
