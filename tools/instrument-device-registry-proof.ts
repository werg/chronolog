import { readFile, writeFile, appendFile } from 'node:fs/promises'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { casRef, computeCasHash } from '@chronolog/records'
import { instrumentWasmModule } from '../packages/materializer/src/wasm-sandbox.js'

const raw = await readFile(new URL('../proofs/device-registry/artifacts/device-registry-verifier.wasm', import.meta.url))
const result = instrumentWasmModule(raw)
const hash = bytesToHex(sha256Sync(result.bytes))
await writeFile(new URL('../proofs/device-registry/artifacts/device-registry-verifier-metered.wasm', import.meta.url), result.bytes)
const descriptor = new URL('../packages/materializer/src/device-registry-proof-artifact.ts', import.meta.url)
const text = (await readFile(descriptor, 'utf8')).replace(/^export const DEVICE_REGISTRY_(?:METERED_VERIFIER_SHA256|VERIFIER_CAS_REF).*\n/gm, '')
await writeFile(descriptor, text)
await appendFile(descriptor, `export const DEVICE_REGISTRY_METERED_VERIFIER_SHA256 = '${hash}'\nexport const DEVICE_REGISTRY_VERIFIER_CAS_REF = '${casRef(computeCasHash(raw))}'\n`)
console.log(`Built experimental instrumented verifier (profile remains disabled): ${result.bytes.length} bytes, sha256 ${hash}`)
