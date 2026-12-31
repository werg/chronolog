import { DEFAULT_RUNTIME_MANIFEST, type RuntimeManifest } from './reducers.js'

/**
 * Outer-shell SemVer of this Chronolog release.
 *
 * It says nothing about whether two builds understand each other: `CHRONOLOG_PROTOCOL` does.
 */
export const CHRONOLOG_VERSION = '0.21.3'

/**
 * The one number of everything two builds have to agree on: what goes over the wire between devices, services, tabs and workers, what a log's
 * entries fold to, and what is stored. Any change to one of them raises it (`protocol-number.test.ts`). A build reads and speaks its own only.
 */
export const CHRONOLOG_PROTOCOL = 10

/** The WebSocket close code of a service that speaks another protocol. Whoever gets it does not connect again. */
export const PROTOCOL_MISMATCH_CLOSE = 4009

/** Why what says `value` cannot be read here, or null when it is this build's `CHRONOLOG_PROTOCOL`. */
export function protocolMismatch(value: string | null): (Error & { readonly code: 'PROTOCOL_MISMATCH' }) | null {
  if (value === String(CHRONOLOG_PROTOCOL)) return null
  return Object.assign(new Error(`PROTOCOL_MISMATCH: this build speaks protocol ${CHRONOLOG_PROTOCOL} and no other`), { code: 'PROTOCOL_MISMATCH' as const })
}

export interface ChronologRuntimeInfo {
  readonly version: string
  readonly protocol: number
  readonly runtime: RuntimeManifest
}

/**
 * Authoritative runtime capability descriptor of this Chronolog build:
 * - `version`: outer-shell SemVer (`CHRONOLOG_VERSION`)
 * - `protocol`: the number of wire, state and storage formats (`CHRONOLOG_PROTOCOL`)
 * - `runtime`: exact deterministic reducer execution manifest (`DEFAULT_RUNTIME_MANIFEST`)
 */
export const CHRONOLOG_RUNTIME_INFO: ChronologRuntimeInfo = Object.freeze({
  version: CHRONOLOG_VERSION,
  protocol: CHRONOLOG_PROTOCOL,
  runtime: DEFAULT_RUNTIME_MANIFEST,
})

const MAX_SEMVER_LENGTH = 64
const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/u
const NUMERIC_ID_RE = /^\d+$/u

export interface ParsedSemver {
  readonly major: number | bigint
  readonly minor: number | bigint
  readonly patch: number | bigint
  readonly prerelease: readonly (number | bigint | string)[]
  readonly build: string | null
}

/** Strict SemVer 2.0.0 validation (length-bounded). */
export function isValidSemver(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_SEMVER_LENGTH && SEMVER_RE.test(value)
}

function parseNumericIdentifier(value: string): number | bigint {
  const parsed = Number(value)
  return Number.isSafeInteger(parsed) ? parsed : BigInt(value)
}

/** Parse a strict SemVer 2.0.0 string, or return null if invalid. */
export function parseSemver(value: string): ParsedSemver | null {
  if (value.length === 0 || value.length > MAX_SEMVER_LENGTH) return null
  const m = SEMVER_RE.exec(value)
  if (m === null) return null
  const prerelease = m[4] === undefined
    ? []
    : m[4].split('.').map(id => NUMERIC_ID_RE.test(id) ? parseNumericIdentifier(id) : id)
  return {
    major: parseNumericIdentifier(m[1]!),
    minor: parseNumericIdentifier(m[2]!),
    patch: parseNumericIdentifier(m[3]!),
    prerelease,
    build: m[5] ?? null,
  }
}

/**
 * Compare two SemVer 2.0.0 strings according to SemVer 2.0.0 §11 precedence rules.
 * Build metadata is ignored. Throws if either string is not valid SemVer.
 */
export function compareSemver(a: string, b: string): -1 | 0 | 1 {
  const pa = parseSemver(a)
  const pb = parseSemver(b)
  if (pa === null) throw new Error(`INVALID_SEMVER:${a}`)
  if (pb === null) throw new Error(`INVALID_SEMVER:${b}`)
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1
  const aPre = pa.prerelease
  const bPre = pb.prerelease
  if (aPre.length === 0 && bPre.length === 0) return 0
  if (aPre.length === 0) return 1
  if (bPre.length === 0) return -1
  const len = Math.min(aPre.length, bPre.length)
  for (let i = 0; i < len; i++) {
    const ai = aPre[i]!
    const bi = bPre[i]!
    if (ai === bi) continue
    if (typeof ai !== 'string' && typeof bi === 'string') return -1
    if (typeof ai === 'string' && typeof bi !== 'string') return 1
    return ai < bi ? -1 : 1
  }
  if (aPre.length === bPre.length) return 0
  return aPre.length < bPre.length ? -1 : 1
}

export type RuntimeCompatibilityResult =
  | { readonly ok: true }
  | {
      readonly ok: false
      readonly reason: string
      readonly required: RuntimeManifest
      readonly supported: RuntimeManifest
    }

/**
 * Check whether this build's deterministic reducer runtime (`supported`, defaulting to
 * `DEFAULT_RUNTIME_MANIFEST`) can execute a log's declared `$reducers.runtime` (`required`).
 *
 * `required.builtins` may be a subset of `supported.builtins`, but every declared builtin version
 * and the JS engine identifier must match exactly so replicas never silently diverge.
 */
export function checkRuntimeManifestCompatibility(
  required: RuntimeManifest,
  supported: RuntimeManifest = DEFAULT_RUNTIME_MANIFEST,
): RuntimeCompatibilityResult {
  if (required.js !== supported.js) {
    return {
      ok: false,
      reason: `Unsupported JS runtime '${required.js}' (this client supports '${supported.js}')`,
      required,
      supported,
    }
  }
  for (const [name, version] of Object.entries(required.builtins)) {
    if (!Object.hasOwn(supported.builtins, name)) {
      return {
        ok: false,
        reason: `Unsupported builtin '${name}@${version}' (not provided by this client)`,
        required,
        supported,
      }
    }
    const localVersion = supported.builtins[name]
    if (localVersion !== version) {
      return {
        ok: false,
        reason: `Unsupported builtin '${name}' version '${version}' (this client provides '${localVersion}')`,
        required,
        supported,
      }
    }
  }
  return { ok: true }
}
