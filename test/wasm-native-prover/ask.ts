import { bytesToBase64, hexToBytes } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../packages/materializer/src/wasi-proc-v3.js'
import type { Case } from '../../packages/materializer/src/wasi-process-proof-fixture.js'
import { runWasiProcessForProof } from '../../packages/materializer/src/wasi-process-run.js'
import { wasmNativeAsk } from '../../packages/materializer/src/wasm-native-prover.js'
import type { Asked } from './probe.js'

/** What the prover is asked for the hidden run of a case in proofs/system/cases.json, which `module` is the program of. */
export async function ask({ name, scenario }: Case, module: Uint8Array): Promise<Asked> {
  const { args, stdinBase64 = '', timeMs, intentId, maxFuel, maxMemoryBytes, saltHex = '', placeHex = '' } = scenario, cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const run = await runWasiProcessForProof({
    cas, partition: 'public', context: {}, salt: hexToBytes(saltHex), place: hexToBytes(placeHex), inputs: { args: [...args], stdinBase64, timeMs, intentId },
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, module, 'public')).hash), maxFuel, maxMemoryBytes },
  })
  return { name, asked: bytesToBase64(wasmNativeAsk(run, module)), module: bytesToBase64(module), run: bytesToBase64(run.stated.run) }
}
