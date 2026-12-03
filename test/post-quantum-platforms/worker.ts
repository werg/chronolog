import { runPlatformProbe, type PlatformFixture } from './probe.js'

export default {
  async fetch(request: Request): Promise<Response> {
    if (request.method !== 'POST') return new Response('POST required', { status: 405 })
    try { return Response.json(await runPlatformProbe(await request.json() as PlatformFixture, 'workerd')) }
    catch (error) { return Response.json({ error: error instanceof Error ? error.message : String(error) }, { status: 500 }) }
  },
}
