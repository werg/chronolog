import { decodeUtf8, equalBytes, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  casRef, contentResourceHashes, parseCasRef, putDerivationNode,
  type CasPartition, type ChronologDerivationNode, type ContentAddressedStore,
} from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'
import { executeWasiProcV3, fitsWasiProcV3Output, readWasiProcV3Descriptor, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import type { WasiProcessVerifierSource } from './wasi-process-verifier.js'

/** One complete `wasi-proc-v3` run: what a reducer passes to `derive`, and nothing else that it depends on. */
export interface WasiProcV3Run {
  /** The descriptor's reference (`putWasiProcV3Descriptor`). One that queries the log cannot be run without it. */
  readonly fn: string
  readonly inputs: JsonValue
  /** The drive the run sees and its accounts, if it sees any. */
  readonly context?: JsonValue
}

const readPartition = (partition: CasPartition): CasPartition | 'any' => partition === 'public' ? 'public' : 'any'

/** Store a run as a `chronolog-drv/v2` node: `evaluateDerivation` runs it, and `verifyDerivationOutput` checks what somebody says came of it. */
export async function putWasiProcV3Derivation(cas: ContentAddressedStore, run: WasiProcV3Run, partition: CasPartition = 'public') {
  const { maxMemoryBytes, maxFuel } = await readWasiProcV3Descriptor(cas, run.fn, readPartition(partition))
  // Each value links the content it names, so whoever has the node can fetch all that the run needs
  const put = async (value: JsonValue) => casRef(await cas.put(utf8(canonicalJson(value)), contentResourceHashes([value]), partition))
  return putDerivationNode(cas, {
    format: 'chronolog-drv/v2', profile: WASI_PROC_V3_PROFILE, fn: run.fn,
    inputs: [
      ...(run.context === undefined ? [] : [{ name: 'context', ref: await put(run.context) }]),
      { name: 'inputs', ref: await put(run.inputs) },
    ],
    params: {}, limits: { maxMemoryBytes, maxFuel }, verifiable: true,
  }, partition)
}

/**
 * Run a stored `wasi-proc-v3` derivation, always on the canonical engine. The answer is the one a log records for the same
 * request, byte for byte: `outputRef` names it, and `rejected` says that the run was refused.
 */
export async function runWasiProcV3Derivation(
  drv: ChronologDerivationNode, inputs: Readonly<Record<string, string>>, cas: ContentAddressedStore, partition: CasPartition,
  zkVerifier?: WasiProcessVerifierSource | (() => Promise<WasiProcessVerifierSource>),
): Promise<{ readonly outputRef: string; readonly rejected?: string }> {
  const from = readPartition(partition)
  const descriptor = await readWasiProcV3Descriptor(cas, drv.fn, from)
  if (descriptor.queriesLog === true) throw new Error('DERIVATION_NEEDS_LOG')
  if (inputs.inputs === undefined || Object.keys(inputs).some(name => name !== 'inputs' && name !== 'context') || Object.keys(drv.params).length !== 0 ||
      drv.limits.maxFuel !== descriptor.maxFuel || drv.limits.maxMemoryBytes !== descriptor.maxMemoryBytes) throw new Error('DERIVATION_WASI_RUN_INVALID')
  const read = async (ref: string): Promise<JsonValue> => {
    const node = await cas.get(parseCasRef(ref), from)
    if (node === null) throw new MissingDependencyError(parseCasRef(ref), 'cas')
    const value = JSON.parse(decodeUtf8(node.bytes)) as JsonValue
    if (!equalBytes(node.bytes, utf8(canonicalJson(value)))) throw new Error('DERIVATION_WASI_RUN_INVALID')
    return value
  }
  const { output } = await executeWasiProcV3({
    cas, descriptor, partition, inputs: await read(inputs.inputs), context: inputs.context === undefined ? null : await read(inputs.context),
    ...(zkVerifier === undefined ? {} : { zkVerifier }),
  })
  const answer: JsonValue = fitsWasiProcV3Output(output) ? output : { rejected: 'wasi:output_too_large' }
  const outputRef = casRef(await cas.put(utf8(canonicalJson(answer)), contentResourceHashes([answer]), partition))
  const { rejected } = answer as { readonly rejected?: string }
  return { outputRef, ...(rejected === undefined ? {} : { rejected }) }
}
