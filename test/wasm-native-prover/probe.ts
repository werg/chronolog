import { proveWasmNative } from '../../packages/materializer/src/wasm-native-prover.js'
import { processProofVerifier } from '../../packages/materializer/src/process-proof-verifier.js'

/** Bytes in Base64. `asked`: `wasmNativeAsk` of a run of `module`, whose name is `run`. */
export interface Asked { readonly mostWords?: number; readonly name: string; readonly asked: string; readonly module: string; readonly run: string }
export interface Made { readonly name: string; readonly bytes: number; readonly proveMs: number; readonly checkMs: number; readonly mebibytes: number }

const decoded = (text: string): Uint8Array => Uint8Array.from(globalThis.atob(text), c => c.charCodeAt(0))

/** Makes the proof on this thread and checks it, as another device would. */
export async function make({ name, asked, module, run, mostWords }: Asked): Promise<Made> {
  // How much memory the prover took, which only grows
  const instances: WebAssembly.Instance[] = [], { Instance } = WebAssembly
  WebAssembly.Instance = new Proxy(Instance, { construct: (of, args: [WebAssembly.Module, WebAssembly.Imports?]) => { const made = new of(...args); instances.push(made); return made } })
  let started = performance.now()
  const proved = await proveWasmNative(decoded(asked), mostWords).finally(() => { WebAssembly.Instance = Instance }), proveMs = Math.round(performance.now() - started)
  const mebibytes = Math.max(...instances.map(({ exports }) => (exports.memory as WebAssembly.Memory).buffer.byteLength)) / 2 ** 20
  if (globalThis.btoa(String.fromCharCode(...proved.run)) !== run) throw new Error(`${name}: the proof is of another run`)
  const verifier = await processProofVerifier()
  started = performance.now()
  try { verifier.verify({ proof: proved.proof, run: proved.run, module: decoded(module) }) }
  catch (error) { throw new Error(`${name}: a proof of ${proved.proof.length} bytes, made in ${proveMs} ms with ${mebibytes} MiB, is not taken`, { cause: error }) }
  return { name, bytes: proved.proof.length, proveMs, checkMs: Math.round(performance.now() - started), mebibytes }
}

// In a browser this is a worker of its own, so that its memory goes with it
if ('WorkerGlobalScope' in globalThis) {
  addEventListener('message', ({ data }: MessageEvent<Asked>) => { make(data).then(made => { postMessage({ made }) }, (error: unknown) => { postMessage({ error: String(error) }) }) })
}
