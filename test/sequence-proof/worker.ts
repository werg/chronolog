// Workerd supplies this static module; it is never received from a proof publisher.
// @ts-expect-error The Worker loader supplies the static WASM module type.
import verifierModule from './verifier.wasm'
// @ts-expect-error The Worker loader supplies the static WASM module type.
import mldsa65 from './mldsa65.wasm'
import { installMLDSA65Module } from '@chronolog/protocol'
import { probe, type ProbeInput } from './probe.js'

// workerd compiles no Wasm at run time: a host installs the signature module once, as this one does
installMLDSA65Module(mldsa65)

export default {
  async fetch(request: Request): Promise<Response> {
    try { return Response.json(await probe(await request.json() as ProbeInput, verifierModule)) }
    catch (error) { return Response.json({ error: String(error) }, { status: 500 }) }
  },
}
