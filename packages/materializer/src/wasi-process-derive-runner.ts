import type { JsonValue } from '@chronolog/protocol'
import { CasMissingNodeError, putDerivationNode, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { evaluateDerivation, type DerivationRunner } from './derivation.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { WasiProcessInputMissingError, WasiProcessRejectedError } from './wasi-process-errors.js'
import { createWasiProcessRunner, readWasiProcessResultNode } from './wasi-process-runner.js'
import { WASI_PROCESS_PROFILE, type WasiProcessDescriptor } from './wasi-process-derivation.js'
import { FuelExhaustedError, WasmModuleRejectedError, WasmStackExhaustedError } from './wasm-sandbox.js'

const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u
const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

/** Loaded only by an executing replica: passive session imports and claims-only reads stay light. */
export function createWasiProcessDescriptorRunner() {
  const runner = createWasiProcessRunner()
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
    const invocation = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2', profile: WASI_PROCESS_PROFILE, fn: d.program,
      inputs: entries.map(([name, ref]) => ({ name, ref: ref as string })), params: input.params,
      limits: { maxMemoryBytes: d.maxMemoryBytes, maxFuel: d.maxFuel }, verifiable: true,
    }, partition)
    const evaluated = await evaluateDerivation({
      cas, drvRefOrHash: invocation.ref, partition,
      runners: { [WASI_PROCESS_PROFILE]: { '*': runner } },
    })
    const result = await readWasiProcessResultNode(cas, evaluated.outputRef, partition)
    return { ...result, derivationRef: invocation.ref, resultRef: evaluated.outputRef } as unknown as JsonValue
  } catch (error) {
    if (error instanceof WasiProcessInputMissingError || error instanceof CasMissingNodeError) throw new MissingDependencyError(error.hash, 'cas')
    if (error instanceof WasiProcessRejectedError) return { rejected: error.rejection }
    if (error instanceof FuelExhaustedError) return { rejected: 'wasi:fuel_exhausted' }
    if (error instanceof WasmStackExhaustedError) return { rejected: 'wasi:stack_exhausted' }
    if (error instanceof WasmModuleRejectedError) return { rejected: 'wasi:module_rejected' }
    // Storage failures, unavailable runtimes and arbitrary host exceptions interrupt the fold.
    throw error
  }
}
