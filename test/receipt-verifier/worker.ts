// workerd compiles no wasm at run time: it gets the metered checkers with its own code, never from who sends a proof.
// @ts-expect-error The Worker loader supplies the static WASM module type.
import verifierModule from './verifier.wasm'
// @ts-expect-error The Worker loader supplies the static WASM module type.
import sp1VerifierModule from './sp1-verifier.wasm'
// @ts-expect-error The Worker loader supplies the static WASM module type.
import wasmNativeModule from './wasm-native.wasm'
import { probe, type ProbeInput } from './probe.js'

export default {
  async fetch(request: Request): Promise<Response> {
    try { return Response.json(await probe(await request.json() as ProbeInput, verifierModule, sp1VerifierModule, wasmNativeModule)) }
    catch (error) { return Response.json({ error: String(error) }, { status: 500 }) }
  },
}
