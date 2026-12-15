import { moduleRejection } from './wasm-compile-budget.js'
import { canonicalJson, ProtocolError, type JsonValue } from '@chronolog/protocol'
import { CanonicalError, compareEntryKeys, utf8 } from '@chronolog/canonical'
import { CasMissingNodeError, casRef, putDerivationNode, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { evaluateDerivation, type DerivationRunner } from './derivation.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { WasiProcessInputMissingError, WasiProcessRejectedError } from './wasi-process-errors.js'
import { createWasiProcessRunner, processParams, readWasiProcessResultNode, type WasiProcessResultNode } from './wasi-process-runner.js'
import { WASI_PROCESS_PROFILE, type WasiProcessDescriptor } from './wasi-process-derivation.js'
import { FuelExhaustedError, WasmModuleRejectedError, WasmStackExhaustedError } from './wasm-sandbox.js'

const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u
const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

const reducerOutput = (result: WasiProcessResultNode, derivationRef: string, resultRef: string): JsonValue =>
  ({ ...result, derivationRef, resultRef }) as unknown as JsonValue

/** Loaded only by an executing replica: passive session imports and claims-only reads stay light. */
export function createWasiProcessDescriptorRunner() {
  // Both refs have fixed-width ASCII encodings. Count the complete answer under the same
  // canonical JSON limits as the table and QuickJS bridge while artifacts are still staged.
  const ref = casRef('0'.repeat(64))
  const runner = createWasiProcessRunner({ validateResult: result => {
    try { canonicalJson(reducerOutput(result, ref, ref)) }
    catch (error) {
      if (error instanceof ProtocolError && error.code === 'SCHEMA_INVALID') {
        throw new WasiProcessRejectedError('wasi:output_limit', 'WASI_PROCESS_REDUCER_RESULT_LIMIT', { cause: error })
      }
      throw error
    }
  } })
  return (cas: ContentAddressedStore, descriptor: WasiProcessDescriptor, input: JsonValue, partition: CasPartition): Promise<JsonValue> =>
    executeWasiProcessDescriptor(cas, descriptor, input, runner, partition)
}

/** Internal profile adapter: the ordinary evaluator and canonical runner remain the sole executor. */
async function executeWasiProcessDescriptor(
  cas: ContentAddressedStore, d: WasiProcessDescriptor, input: JsonValue,
  runner: DerivationRunner, partition: CasPartition,
): Promise<JsonValue> {
  try {
    // The reducer captures the complete invocation. Limits and program cannot be overridden by it.
    if (!isRecord(input) || Object.keys(input).length !== 2 || !Object.hasOwn(input, 'inputs') || !Object.hasOwn(input, 'params') ||
        !isRecord(input.inputs) || !isRecord(input.params)) {
      throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_INVOCATION_INVALID')
    }
    const entries = Object.entries(input.inputs)
    if (entries.length > 256 || entries.some(([name, ref]) => name.length === 0 || name.length > 256 || typeof ref !== 'string' || !CAS_REF.test(ref))) {
      throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_INVOCATION_INVALID')
    }
    const params = processParams(input.params)
    const environment = Object.entries(params.env)
    // JSON can carry isolated surrogates as escapes. Check the actual CBOR text before
    // ordering keys or touching storage, where an encoding error could be a backend fault.
    try {
      for (const [name] of entries) utf8(name)
      for (const arg of params.args) utf8(arg)
      for (const [key, value] of environment) { utf8(key); utf8(value) }
      for (const name of params.pageRoots) if (name !== null) utf8(name)
      utf8(params.intentId)
    } catch (error) {
      if (error instanceof CanonicalError && error.code === 'INVALID_UTF8') {
        throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_TEXT_INVALID', { cause: error })
      }
      throw error
    }
    environment.sort(compareEntryKeys)
    const invocation = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2', profile: WASI_PROCESS_PROFILE, fn: d.program,
      inputs: entries.map(([name, ref]) => ({ name, ref: ref as string })),
      // Preserve ordinary environment parameter encoding within this profile. Only the
      // ambiguous singleton float-marker shape needs the lossless pair representation.
      params: { ...params, env: environment.length === 1 && environment[0]![0] === '$f' ? environment : params.env },
      limits: { maxMemoryBytes: d.maxMemoryBytes, maxFuel: d.maxFuel }, verifiable: true,
    }, partition)
    const evaluated = await evaluateDerivation({
      cas, drvRefOrHash: invocation.ref, partition,
      runners: { [WASI_PROCESS_PROFILE]: { '*': runner } },
    })
    const result = await readWasiProcessResultNode(cas, evaluated.outputRef, partition)
    return reducerOutput(result, invocation.ref, evaluated.outputRef)
  } catch (error) {
    if (error instanceof WasiProcessInputMissingError || error instanceof CasMissingNodeError) throw new MissingDependencyError(error.hash, 'cas')
    if (error instanceof WasiProcessRejectedError) return { rejected: error.rejection }
    if (error instanceof FuelExhaustedError) return { rejected: 'wasi:fuel_exhausted' }
    if (error instanceof WasmStackExhaustedError) return { rejected: 'wasi:stack_exhausted' }
    if (error instanceof WasmModuleRejectedError) return { rejected: moduleRejection(error) }
    // Storage failures, unavailable runtimes and arbitrary host exceptions interrupt the fold.
    throw error
  }
}
