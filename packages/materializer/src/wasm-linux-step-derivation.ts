import { equalBytes, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  CasMissingNodeError, casRef, parseCasRef, putDerivationNode, tryParseCasRef,
  type ContentAddressedStore,
} from '@chronolog/records'
import type { DerivationRunner } from './derivation.js'
import type { DeriveRequest } from './derive-bridge.js'
import { MissingDependencyError } from './sandbox-errors.js'

export const WASM_LINUX_STEP_DESCRIPTOR_FORMAT = 'chronolog-wasm-linux-step-descriptor/v1'
export const WASM_LINUX_STEP_PROFILE = 'wasm-linux-step-experimental-v1'

/** A local runner is granted one exact descriptor, including its program and limits. */
export type WasmLinuxStepRunners = Readonly<Record<string, DerivationRunner>>

export interface WasmLinuxStepDescriptor {
  readonly format: typeof WASM_LINUX_STEP_DESCRIPTOR_FORMAT
  readonly profile: typeof WASM_LINUX_STEP_PROFILE
  /** The root of the pinned machine definition, including code, boot data and execution policy. */
  readonly program: string
  readonly maxMemoryBytes: number
  readonly maxFuel: number
}

const PAGE = 65_536
const MAX_MEMORY = (64 + 160) * 1024 * 1024 // guest images plus continuation stacks
const MAX_FUEL = 1_000_000_000

export function validateWasmLinuxStepDescriptor(value: unknown): WasmLinuxStepDescriptor {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('LINUX_STEP_DESCRIPTOR_INVALID')
  const d = value as Partial<WasmLinuxStepDescriptor>
  const fields = ['format', 'profile', 'program', 'maxMemoryBytes', 'maxFuel']
  if (Object.keys(d).length !== fields.length || !fields.every(key => Object.hasOwn(d, key)) ||
      d.format !== WASM_LINUX_STEP_DESCRIPTOR_FORMAT ||
      d.profile !== WASM_LINUX_STEP_PROFILE || typeof d.program !== 'string' || tryParseCasRef(d.program) === null ||
      typeof d.maxMemoryBytes !== 'number' || !Number.isSafeInteger(d.maxMemoryBytes) ||
      d.maxMemoryBytes < PAGE || d.maxMemoryBytes > MAX_MEMORY || d.maxMemoryBytes % PAGE !== 0 ||
      typeof d.maxFuel !== 'number' || !Number.isSafeInteger(d.maxFuel) || d.maxFuel < 1 || d.maxFuel > MAX_FUEL) {
    throw new Error('LINUX_STEP_DESCRIPTOR_INVALID')
  }
  return { format: d.format, profile: d.profile, program: d.program, maxMemoryBytes: d.maxMemoryBytes, maxFuel: d.maxFuel }
}

const encode = (d: WasmLinuxStepDescriptor) => utf8(canonicalJson({ ...d }))

export async function putWasmLinuxStepDescriptor(
  cas: ContentAddressedStore, descriptor: WasmLinuxStepDescriptor, partition: 'public' = 'public',
): Promise<string> {
  if (partition !== 'public') throw new Error('LINUX_STEP_PUBLIC_ONLY')
  const d = validateWasmLinuxStepDescriptor(descriptor)
  return casRef(await cas.put(encode(d), [parseCasRef(d.program)], partition))
}

export async function readWasmLinuxStepDescriptor(cas: ContentAddressedStore, ref: string): Promise<WasmLinuxStepDescriptor> {
  const hash = parseCasRef(ref)
  const node = await cas.get(hash, 'public')
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  const d = validateWasmLinuxStepDescriptor(JSON.parse(new TextDecoder().decode(node.bytes)))
  if (!equalBytes(node.bytes, encode(d)) || node.links.length !== 1 || node.links[0] !== parseCasRef(d.program)) {
    throw new Error('LINUX_STEP_DESCRIPTOR_NONCANONICAL')
  }
  return d
}

/** The runner owns machine-specific admission and metering. Only small references cross QuickJS. */
export async function runWasmLinuxStep(
  cas: ContentAddressedStore, d: WasmLinuxStepDescriptor, request: DeriveRequest, runner: DerivationRunner,
): Promise<JsonValue> {
  const { fn, inputs, context } = request
  if (context !== null || inputs === null || typeof inputs !== 'object' || Array.isArray(inputs) ||
      Object.keys(inputs).length !== 1 || !('state' in inputs) || !Object.hasOwn(inputs, 'state') ||
      typeof inputs.state !== 'string' || tryParseCasRef(inputs.state) === null) {
    return { rejected: 'linux:invalid_input' }
  }
  const state = inputs.state
  try {
    for (const ref of [d.program, state]) {
      const hash = parseCasRef(ref)
      if (!(await cas.ensureLoaded(hash, 'public'))) throw new MissingDependencyError(hash, 'cas')
    }
    const invocation = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2', profile: d.profile, fn,
      inputs: [{ name: 'state', ref: state }], params: {},
      limits: { maxMemoryBytes: d.maxMemoryBytes, maxFuel: d.maxFuel }, verifiable: true,
    }, 'public')
    const { evaluateDerivation } = await import('./derivation.js')
    const result = await evaluateDerivation({
      cas, drvRefOrHash: invocation.ref, partition: 'public', runners: { [d.profile]: { [fn]: runner } },
    })
    return { derivationRef: invocation.ref, resultRef: result.outputRef }
  } catch (error) {
    if (error instanceof CasMissingNodeError) throw new MissingDependencyError(error.hash, 'cas')
    throw error
  }
}
