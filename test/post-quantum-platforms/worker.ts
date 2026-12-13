import { installMLDSA65Module } from '@chronolog/protocol'
// workerd compiles no wasm at run time: the ML-DSA-65 module is a static import (a `CompiledWasm` module)
// @ts-expect-error The Worker loader supplies the static WASM module type.
import mldsa65 from '@chronolog/protocol/mldsa65.wasm'
import { runPlatformProbe, type PlatformFixture } from './probe.js'

installMLDSA65Module(mldsa65 as WebAssembly.Module)

export default {
  async fetch(request: Request): Promise<Response> {
    if (request.method !== 'POST') return new Response('POST required', { status: 405 })
    try { return Response.json(await runPlatformProbe(await request.json() as PlatformFixture, 'workerd')) }
    catch (error) { return Response.json({ error: error instanceof Error ? error.message : String(error) }, { status: 500 }) }
  },
}
