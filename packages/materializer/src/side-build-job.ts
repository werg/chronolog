import { perfCount } from '@chronolog/canonical'
import { parseCasRef, readBlobDag, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import type { ProcessWorkers } from './process-workers.js'
import { sideBuildKey, WASM_CONTINUATION_BUILD_FORMAT, type WasiProgramBuilds } from './program-builds.js'
import { descriptorPins, type WasiProcV3Descriptor } from './wasi-proc-v3.js'
import { putWasmContinuationProgram, readContinuationProgram } from './wasi-proc-v3-quantum.js'
import { compileWasmContinuationSide } from './wasm-continuation-compiler.js'
import { isDynamicMain, isModuleRefusal, parseSideModule, type SideModule } from './wasm-dynamic-linking.js'

/**
 * Make the build a process of `descriptor` takes when it loads the library `file` (`cas:sha256-…`),
 * before one does (`BuildsAhead`): kept under the same key and rules as one made inside a `dlopen`.
 * Answers whether it compiled. A file that is no side module, or a program that loads none, needs none.
 */
export async function buildSideModuleAhead(
  cas: ContentAddressedStore, descriptor: WasiProcV3Descriptor, file: string, partition: CasPartition, builds: WasiProgramBuilds, workers?: Pick<ProcessWorkers, 'emit'>,
): Promise<boolean> {
  const readPart = partition === 'public' ? 'public' : 'any'
  const main = await readContinuationProgram(cas, descriptor.program, readPart)
  if (!isDynamicMain(main.bytes)) return false
  const bytes = await readBlobDag(cas, parseCasRef(file), readPart)
  if (bytes === null) return false
  let side: SideModule
  try { side = parseSideModule(bytes) } catch { return false } // the `dlopen` says why
  const key = sideBuildKey(main, side.hash)
  if (await builds.find(key, (await descriptorPins(cas, descriptor, readPart)).get(key)) !== undefined) return false
  try {
    perfCount('side-build.ahead')
    const built = workers === undefined ? compileWasmContinuationSide(main, side.bytes) : await compileWasmContinuationSide(main, side.bytes, works => workers.emit(works))
    await builds.built(key, await putWasmContinuationProgram(cas, built, partition), WASM_CONTINUATION_BUILD_FORMAT)
    return true
  } catch (error) {
    if (isModuleRefusal(error)) return false
    throw error
  }
}
