import { appendFile, readFile, writeFile } from 'node:fs/promises'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { casRef, computeCasHash } from '@chronolog/records'
import { instrumentWasmModule } from '../packages/materializer/src/wasm-sandbox.js'

// The metered verifier the TypeScript runtime runs, and the reference certificates name.
const raw = await readFile(new URL('../proofs/wasi/artifacts/wasi-process-verifier.wasm', import.meta.url))
const result = instrumentWasmModule(raw)
await writeFile(new URL('../proofs/wasi/artifacts/wasi-process-verifier-metered.wasm', import.meta.url), result.bytes)
const artifact = new URL('../packages/materializer/src/wasi-process-proof-artifact.ts', import.meta.url)
await appendFile(artifact, `export const WASI_PROCESS_METERED_VERIFIER_SHA256 = '${bytesToHex(sha256Sync(result.bytes))}'\n`)
await appendFile(artifact, `export const WASI_PROCESS_VERIFIER_CAS_REF = '${casRef(computeCasHash(raw))}'\n`)
