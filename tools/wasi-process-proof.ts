/**
 * Run a `proofs/wasi` request through the ordinary `wasi-proc-v3` runtime and print the
 * statement a process proof of that run must commit.
 *
 *   node --import tsx tools/wasi-process-proof.ts run <request.json>
 *
 * The request format is the one `chronolog-wasi-prover` reads (see proofs/wasi/README.md).
 */
import { readFile } from 'node:fs/promises'
import { dirname, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor } from '../packages/materializer/src/wasi-proc-v3.js'
import { runWasiProcessForProof, wasiProcessSaltFromHex } from '../packages/materializer/src/wasi-process-proof.js'

export async function runRequest(path: string) {
  const request = JSON.parse(await readFile(path, 'utf8')) as Record<string, JsonValue>
  const module = new Uint8Array(await readFile(resolve(dirname(path), request.module as string)))
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const { hash } = await putBlobDag(cas, module, 'public')
  const descriptor: WasiProcV3Descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(hash),
    maxMemoryBytes: Number(request.maxMemoryBytes), maxFuel: Number(request.maxFuel),
  }
  const inputs: Record<string, JsonValue> = {}
  for (const key of ['args', 'env', 'cwd', 'stdinBase64', 'stdin', 'timeMs', 'intentId'] as const) {
    if (request[key] !== undefined) inputs[key] = request[key]!
  }
  return runWasiProcessForProof({
    cas, descriptor, inputs, context: {}, partition: 'public',
    ...(typeof request.saltHex === 'string' ? { salt: wasiProcessSaltFromHex(request.saltHex) } : {}),
  })
}

if (process.argv[2] === 'run' && process.argv[3] !== undefined) {
  const run = await runRequest(process.argv[3])
  console.log(JSON.stringify({ journal: run.journal, output: run.output }))
} else if (import.meta.url === `file://${process.argv[1]}`) {
  console.error('usage: wasi-process-proof.ts run <request.json>')
  process.exitCode = 2
}
