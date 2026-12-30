/**
 * The committed verifier of process proofs is the build of its sources. Building needs a pinned toolchain and runs only in its workflow, so a source changed without a rebuild fails here first.
 * Repair: `node tools/build-wasm-native-checker.ts`.
 */
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { expect, it } from 'vitest'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { casRef, computeCasHash } from '@chronolog/records'
import { instrumentWasmModule } from '../../materializer/src/wasm-instrumentation.js'
import {
  WASI_PROCESS_ZK_COMMAND_SHA256, WASM_NATIVE_CHECKER_CAS_REF, WASM_NATIVE_CHECKER_METERED_SHA256, WASM_NATIVE_CHECKER_SHA256, WASM_NATIVE_CHECKER_SOURCES_SHA256,
} from '../../materializer/src/wasm-native-checker-artifact.js'
import { packedMatches } from '../../../tools/lib/packed-wasm.ts'
import { embeddedWasmNativeCheckerBefore, wasmNativeCheckerSources } from '../../../tools/lib/wasm-native-checker-inputs.js'

const root = fileURLToPath(new URL('../../../', import.meta.url))
const asset = (name: string) => readFile(`${root}packages/materializer/assets/${name}`)

const REPAIR = 'stale Wasm-native checker: run node tools/build-wasm-native-checker.ts'

it('the pinned Wasm-native checker was built from its sources as they are', () => {
  expect(wasmNativeCheckerSources(root), REPAIR).toBe(WASM_NATIVE_CHECKER_SOURCES_SHA256)
})

it('the shipped Wasm-native checker is the pinned build and its metered form', async () => {
  const raw = await asset('wasm-native-checker.wasm')
  expect(bytesToHex(sha256Sync(raw)), REPAIR).toBe(WASM_NATIVE_CHECKER_SHA256)
  expect(casRef(computeCasHash(raw))).toBe(WASM_NATIVE_CHECKER_CAS_REF)
  const metered = await asset('wasm-native-checker-metered.wasm')
  expect(bytesToHex(sha256Sync(metered)), REPAIR).toBe(WASM_NATIVE_CHECKER_METERED_SHA256)
  expect(packedMatches(await readFile(`${root}packages/materializer/src/wasm-native-checker-wasm.ts`, 'utf8'), embeddedWasmNativeCheckerBefore, metered), REPAIR).toBe(true)
  expect(bytesToHex(sha256Sync(instrumentWasmModule(raw).bytes)), REPAIR).toBe(WASM_NATIVE_CHECKER_METERED_SHA256)
  expect(bytesToHex(sha256Sync(await asset('wasi-process-zk.wasm'))), REPAIR).toBe(WASI_PROCESS_ZK_COMMAND_SHA256)
})
