import type { ReceiptProof } from '../../packages/materializer/src/receipt-runtime.js'
import {
  installReceiptVerifierModule, wasiProcessReceiptVerifier, WASI_PROCESS_MAX_RECEIPT_BYTES,
  type WasiProcessProofProfile,
} from '../../packages/materializer/src/wasi-process-verifier.js'
import { FuelMeter } from '../../packages/materializer/src/wasm-sandbox.js'

/** The committed process receipts (`proofs/wasi/fixtures/proofs` + `proofs-sp1`, `proofs/wasm-native/fixtures`) under the pinned checkers: the same answers and fuel in Node, Chromium and workerd. */
export interface ProbeInput {
  /** `module`: the program of a Wasm-native proof. `image`: a jet's, an SP1 VK's or what a hidden program is known by, 32 bytes. Without them the receipt is one of the RISC Zero reference image. Byte fields accept base64 strings or byte arrays. */
  proofs: { name: string; profile?: WasiProcessProofProfile; receipt: string | number[]; journal: string | number[]; image?: string | number[]; module?: string | number[]
    /** With `module`: the check goes by its root, which is made here, for a run beside the system (2), a slice of a job (3) or a folded run beside the system (4). */
    beside?: 2 | 3 | 4
    /** The other modules of a folded run, in their order. */
    others?: (string | number[])[]
    /** A proof that is right and of no run, as that of a job's last slice is: every checker refuses it as one. */
    noRun?: true }[]
}

export interface ProbeResult { fuel: Record<string, number>; refused: number; ms: number }

function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message) }
const changed = (bytes: Uint8Array, at: number) => bytes.map((b, i) => i === at ? b ^ 1 : b)
function decodeBytes(raw: string | number[]): Uint8Array {
  if (typeof raw !== 'string') return Uint8Array.from(raw)
  const bin = globalThis.atob(raw)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

async function rootsOf(profile: WasiProcessProofProfile, modules: (string | number[])[], beside: 2 | 3 | 4): Promise<Uint8Array> {
  const checker = await wasiProcessReceiptVerifier(profile)
  return Uint8Array.from(modules.flatMap(module => [...checker.root({ module: decodeBytes(module), beside })]))
}

export async function probe(
  input: ProbeInput,
  staticModule?: WebAssembly.Module,
  staticSp1Module?: WebAssembly.Module,
  staticWasmNativeModule?: WebAssembly.Module,
): Promise<ProbeResult> {
  const started = performance.now()
  // A runtime that compiles nothing is given the metered modules
  if (staticModule !== undefined) installReceiptVerifierModule(staticModule, 'risc0-wasi/v1')
  if (staticSp1Module !== undefined) installReceiptVerifierModule(staticSp1Module, 'sp1-rv64-wasi/v1')
  if (staticWasmNativeModule !== undefined) installReceiptVerifierModule(staticWasmNativeModule, 'wasm-native/v1')
  const fuel: Record<string, number> = {}
  let refused = 0
  const refuses = (what: string, run: () => void) => {
    let took = true
    try { run() } catch { took = false }
    assert(!took, `taken: ${what}`)
    refused++
  }
  const proofs = await Promise.all(input.proofs.map(async p => ({
    name: p.name,
    noRun: p.noRun === true,
    profile: p.profile ?? 'risc0-wasi/v1',
    proof: {
      receipt: decodeBytes(p.receipt), journal: decodeBytes(p.journal), ...(p.image === undefined ? {} : { image: decodeBytes(p.image) }), ...(p.module === undefined ? {} : p.beside === undefined ? { module: decodeBytes(p.module) }
        : { roots: await rootsOf(p.profile ?? 'risc0-wasi/v1', [p.module, ...p.others ?? []], p.beside) }),
    } satisfies ReceiptProof,
  })))
  for (const { name, noRun, profile, proof } of proofs) {
    const verifier = await wasiProcessReceiptVerifier(profile)
    const maxReceiptBytes = WASI_PROCESS_MAX_RECEIPT_BYTES[profile]
    if (noRun) { refuses(`${name} as a run`, () => verifier.verify(proof, { maxReceiptBytes })); continue }
    const first = new FuelMeter(4_000_000), again = new FuelMeter(4_000_000)
    verifier.verify(proof, { fuel: first, maxReceiptBytes })
    verifier.verify(proof, { fuel: again, maxReceiptBytes })
    assert(first.used === again.used, `${name}: another fuel the second time`)
    fuel[name] = first.used
    const { receipt, journal, image, module, roots } = proof as ReceiptProof
    const other = proofs.find(q => q.proof.journal.length !== journal.length || q.proof.journal.some((b, idx) => b !== journal[idx]))!.proof
    refuses(`${name} with a changed receipt`, () => verifier.verify({ ...proof, receipt: changed(receipt, receipt.length - 1) }, { maxReceiptBytes }))
    refuses(`${name} cut short`, () => verifier.verify({ ...proof, receipt: receipt.slice(0, 40) }, { maxReceiptBytes }))
    refuses(`${name} with a changed journal`, () => verifier.verify({ ...proof, journal: changed(journal, journal.length - 2) }, { maxReceiptBytes }))
    refuses(`${name} with a longer journal`, () => verifier.verify({ ...proof, journal: Uint8Array.from([...journal, 32]) }, { maxReceiptBytes }))
    refuses(`${name} with another run's journal`, () => verifier.verify({ ...proof, journal: other.journal }, { maxReceiptBytes }))
    refuses(`${name} for another image`, () => verifier.verify({ receipt, journal, image: image === undefined ? new Uint8Array(32).fill(1) : changed(image, 0) }, { maxReceiptBytes }))
    // A program with one more section that does nothing
    if (module !== undefined) refuses(`${name} for another program`, () => verifier.verify({ receipt, journal, module: Uint8Array.from([...module, 0, 2, 1, 120]) }, { maxReceiptBytes }))
    if (roots !== undefined) {
      refuses(`${name} by another root`, () => verifier.verify({ receipt, journal, roots: changed(roots, roots.length - 1) }, { maxReceiptBytes }))
      refuses(`${name} by one root too many`, () => verifier.verify({ receipt, journal, roots: Uint8Array.from([...roots, ...roots]) }, { maxReceiptBytes }))
    }
    if (image !== undefined || module !== undefined || roots !== undefined) refuses(`${name} as the reference image's`, () => verifier.verify({ receipt, journal }, { maxReceiptBytes }))
    refuses(`${name} on too little fuel`, () => verifier.verify(proof, { fuel: new FuelMeter(first.used - 1), maxReceiptBytes }))
  }
  return { fuel, refused, ms: Math.round(performance.now() - started) }
}
