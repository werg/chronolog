import { casRef, computeCasHash } from '@chronolog/records'
import { readFile, writeFile, appendFile } from 'node:fs/promises'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { instrumentWasmModule } from '../packages/materializer/src/wasm-sandbox.js'
const raw = await readFile(new URL('../proofs/sequence/artifacts/sequence-verifier.wasm', import.meta.url))
const result = instrumentWasmModule(raw)
await writeFile(new URL('../proofs/sequence/artifacts/sequence-verifier-metered.wasm', import.meta.url), result.bytes)
await appendFile(new URL('../packages/materializer/src/sequence-proof-artifact.ts', import.meta.url), `export const SEQUENCE_METERED_VERIFIER_SHA256 = '${bytesToHex(sha256Sync(result.bytes))}'\n`)
await appendFile(new URL('../packages/materializer/src/sequence-proof-artifact.ts', import.meta.url), `export const SEQUENCE_VERIFIER_CAS_REF = '${casRef(computeCasHash(raw))}'\n`)
