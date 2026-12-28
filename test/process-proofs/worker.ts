// workerd compiles no wasm at run time: it gets the metered verifier with its own code, never from who sends a proof.
// @ts-expect-error The Worker loader supplies the static WASM module type.
import verifierModule from './verifier.wasm'
import { probe, type ProbeInput } from './probe.js'

export default {
  async fetch(request: Request): Promise<Response> {
    try { return Response.json(await probe(await request.json() as ProbeInput, verifierModule)) }
    catch (error) { return Response.json({ error: String(error) }, { status: 500 }) }
  },
}
