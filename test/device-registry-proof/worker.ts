// This module is supplied as a real build-time WebAssembly module by workerd.
// @ts-expect-error Workerd's static WASM module type is provided by its loader.
import verifierModule from './verifier.wasm'
import { runProofPlatformProbe, type ProofPlatformInput } from './probe.js'

export default {
  async fetch(request: Request): Promise<Response> {
    try { return Response.json(await runProofPlatformProbe(await request.json() as ProofPlatformInput, 'static', verifierModule)) }
    catch (error) { return Response.json({ error: String(error instanceof Error ? error.stack : error) }, { status: 500 }) }
  },
}
