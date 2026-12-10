/**
 * The one shape rule of a `chronolog-drv/v2` node, dependency-free so the host
 * (`assertValidDerivationNode`) and the in-consensus reader bundled into `chronolog/builders` and
 * `chronolog/publications` (`std/programs/shared/drv-node.mjs`) validate identically.
 */
export const DERIVATION_PROFILES = Object.freeze(['quickjs-inline', 'wasi-cas-v1', 'wasi-proc-v1', 'wasi-proc-v2', 'wasi-proc-v3', 'wasm-linux-step-experimental-v1', 'chronolog-replay-v1', 'external'] as const)
export const MAX_DERIVATION_INPUTS = 256
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u
const HASH = /^[0-9a-f]{64}$/u
const SEALED = /^[0-9a-f]{96}$/u
const GROUP = /^(?:default|[0-9a-f]{64})$/u

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

/**
 * Why `node` is not a canonical `chronolog-drv/v2` node (an error code), or null when it is.
 * Inputs must be strictly ascending by name; each is exactly `{ name, ref }` or
 * `{ name, salted, sealed, group, epoch }`. Extra top-level fields are the caller's concern.
 */
export function derivationNodeShapeError(node: unknown): string | null {
  if (!isRecord(node) || node.format !== 'chronolog-drv/v2') return 'DRV_FORMAT_INVALID'
  if (typeof node.profile !== 'string' || !(DERIVATION_PROFILES as readonly string[]).includes(node.profile)) return `DRV_PROFILE_INVALID:${String(node.profile)}`
  if (typeof node.fn !== 'string' || !CAS_REF.test(node.fn)) return `CAS_REF_INVALID:${String(node.fn)}`
  const inputs = node.inputs
  if (!Array.isArray(inputs) || inputs.length > MAX_DERIVATION_INPUTS) return 'DRV_INPUTS_INVALID'
  let previous: string | null = null
  for (const input of inputs as readonly unknown[]) {
    if (!isRecord(input) || typeof input.name !== 'string' || input.name.length === 0 || input.name.length > 256 ||
        (previous !== null && !(previous < input.name))) {
      return `DRV_INPUT_KEY_INVALID:${String(isRecord(input) ? input.name : input)}`
    }
    previous = input.name
    if ('salted' in input) {
      if (Object.keys(input).length !== 5 || typeof input.salted !== 'string' || !HASH.test(input.salted) ||
          typeof input.sealed !== 'string' || !SEALED.test(input.sealed) || typeof input.group !== 'string' || !GROUP.test(input.group) ||
          !Number.isSafeInteger(input.epoch) || (input.epoch as number) < 0) return `DRV_INPUT_SALT_INVALID:${input.name}`
    } else if (Object.keys(input).length !== 2 || typeof input.ref !== 'string' || !CAS_REF.test(input.ref)) {
      return `DRV_INPUT_INVALID:${input.name}`
    }
  }
  if (!isRecord(node.params)) return 'DRV_PARAMS_INVALID'
  const limits = node.limits
  if (!isRecord(limits) || !Number.isSafeInteger(limits.maxMemoryBytes) || (limits.maxMemoryBytes as number) <= 0 ||
      !Number.isSafeInteger(limits.maxFuel) || (limits.maxFuel as number) <= 0) return 'DRV_LIMITS_INVALID'
  if (typeof node.verifiable !== 'boolean' || (node.profile === 'external' && node.verifiable)) return 'DRV_VERIFIABLE_INVALID'
  return null
}
