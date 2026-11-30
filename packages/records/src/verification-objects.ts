import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { CasPartition, ContentAddressedStore } from './cas.js'
import { casRef, parseCasRef } from './cas-objects.js'

const CAS_REF_RE = /^cas:sha256-([0-9a-f]{64})$/u
const SALTED_REF_RE = /^salted:sha256-([0-9a-f]{64})$/u
const BINDING_ID_RE = /^V:[0-9a-f]{64}$/u
const HEX32 = /^[0-9a-f]{64}$/u

export type VerifyEvidenceKind =
  | 'prop-suite'
  | 'tla-check'
  | 'tla-prove'
  | 'tla-trace'
  | 'lean-cert'
  | 'external-audit'

export type VerifyVerdict = 'proved' | 'passed-bounded' | 'refuted' | 'inconclusive'

export type VerifyObligationStatus = 'proved' | 'passed-bounded' | 'failed' | 'inconclusive'

const ALLOWED_VERIFY_KINDS = new Set<string>([
  'prop-suite',
  'tla-check',
  'tla-prove',
  'tla-trace',
  'lean-cert',
  'external-audit',
])

const ALLOWED_VERDICTS = new Set<string>(['proved', 'passed-bounded', 'refuted', 'inconclusive'])
const ALLOWED_OBLIGATION_STATUSES = new Set<string>(['proved', 'passed-bounded', 'failed', 'inconclusive'])

export interface VerifyEngineDescriptor {
  readonly format: 'chronolog-verify-engine/v1'
  readonly tool: string
  readonly version: string
  readonly protocol: 'chronolog-verify/v1'
  readonly files: Readonly<Record<string, string>>
}

export interface VerifyObligationResult {
  readonly name: string
  readonly status: VerifyObligationStatus
}

/**
 * Canonical JSON CAS node produced by every deterministic verification derivation.
 * Stored as canonical JSON so QuickJS control reducers (`$builders`, `attestedReducers`)
 * can decode and inspect it directly without CBOR overhead.
 *
 * Privacy invariant: when `targetRef` or `specRef` is a `salted:sha256-<hex>` commitment
 * (private derivation inputs), `counterexampleRef` MUST be `null` in public CAS so private
 * payload bytes or traces are never exposed.
 */
export interface VerifyResultNode {
  readonly format: 'chronolog-verify-result/v1'
  readonly engineRef: string
  readonly kind: VerifyEvidenceKind
  readonly verdict: VerifyVerdict
  readonly reason: string | null
  readonly bindingIdentity: string | null
  readonly targetRef: string
  readonly specRef: string
  readonly scope: Readonly<Record<string, JsonValue>>
  readonly obligations: readonly VerifyObligationResult[]
  readonly counterexampleRef: string | null
}

export interface TraceStepNode {
  readonly seq: number
  readonly action: string
  readonly args: Readonly<Record<string, JsonValue>>
  readonly state: Readonly<Record<string, JsonValue>>
}

export interface ChronologTraceNode {
  readonly format: 'chronolog-trace/v1'
  readonly schema: string
  readonly init: Readonly<Record<string, JsonValue>>
  readonly steps: readonly TraceStepNode[]
}

export interface ChronologProofCertNode {
  readonly format: 'chronolog-proof-cert/v1'
  readonly translatorRef: string
  readonly srcRef: string
  readonly exportName: string
  readonly contractHash: string
  readonly bodyLeanRef: string
  readonly leanExportRef: string
  readonly axioms: readonly string[]
  readonly theorems: readonly string[]
}

function isCasOrSaltedRef(value: unknown): value is string {
  return typeof value === 'string' && (CAS_REF_RE.test(value) || SALTED_REF_RE.test(value))
}

export function isSaltedCommitmentRef(value: string): boolean {
  return SALTED_REF_RE.test(value)
}

export function encodeVerifyEngineDescriptor(desc: VerifyEngineDescriptor): Uint8Array {
  if (
    desc.format !== 'chronolog-verify-engine/v1' ||
    typeof desc.tool !== 'string' || desc.tool.length === 0 || desc.tool.length > 128 ||
    typeof desc.version !== 'string' || desc.version.length === 0 || desc.version.length > 64 ||
    desc.protocol !== 'chronolog-verify/v1' ||
    desc.files === null || typeof desc.files !== 'object' || Array.isArray(desc.files)
  ) {
    throw new Error('VERIFY_ENGINE_INVALID')
  }
  const files: Record<string, string> = {}
  for (const [k, v] of Object.entries(desc.files).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) {
    if (k.length === 0 || k.length > 256 || !HEX32.test(v)) throw new Error('VERIFY_ENGINE_INVALID_FILE_HASH')
    files[k] = v
  }
  return utf8(canonicalJson({
    format: desc.format,
    tool: desc.tool,
    version: desc.version,
    protocol: desc.protocol,
    files,
  }))
}

export function assertValidVerifyResultNode(raw: unknown): VerifyResultNode {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('VERIFY_RESULT_INVALID')
  const obj = raw as Record<string, unknown>
  const allowedKeys = new Set([
    'format', 'engineRef', 'kind', 'verdict', 'reason', 'bindingIdentity',
    'targetRef', 'specRef', 'scope', 'obligations', 'counterexampleRef',
  ])
  for (const k of Object.keys(obj)) {
    if (!allowedKeys.has(k)) throw new Error(`VERIFY_RESULT_UNKNOWN_KEY:${k}`)
  }
  if (obj.format !== 'chronolog-verify-result/v1') throw new Error('VERIFY_RESULT_FORMAT_INVALID')
  if (typeof obj.engineRef !== 'string' || !CAS_REF_RE.test(obj.engineRef)) throw new Error('VERIFY_RESULT_ENGINE_INVALID')
  if (typeof obj.kind !== 'string' || !ALLOWED_VERIFY_KINDS.has(obj.kind)) throw new Error('VERIFY_RESULT_KIND_INVALID')
  if (typeof obj.verdict !== 'string' || !ALLOWED_VERDICTS.has(obj.verdict)) throw new Error('VERIFY_RESULT_VERDICT_INVALID')
  if (obj.reason !== null && (typeof obj.reason !== 'string' || obj.reason.length > 1024)) throw new Error('VERIFY_RESULT_REASON_INVALID')
  if (obj.bindingIdentity !== null && (typeof obj.bindingIdentity !== 'string' || !BINDING_ID_RE.test(obj.bindingIdentity))) {
    throw new Error('VERIFY_RESULT_BINDING_INVALID')
  }
  if (!isCasOrSaltedRef(obj.targetRef)) throw new Error('VERIFY_RESULT_TARGET_INVALID')
  if (!isCasOrSaltedRef(obj.specRef)) throw new Error('VERIFY_RESULT_SPEC_INVALID')
  if (obj.scope === null || typeof obj.scope !== 'object' || Array.isArray(obj.scope)) throw new Error('VERIFY_RESULT_SCOPE_INVALID')
  if (!Array.isArray(obj.obligations) || obj.obligations.length > 1024) throw new Error('VERIFY_RESULT_OBLIGATIONS_INVALID')
  const obligations: VerifyObligationResult[] = []
  const seenNames = new Set<string>()
  for (const item of obj.obligations) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) throw new Error('VERIFY_RESULT_OBLIGATION_INVALID')
    const rec = item as Record<string, unknown>
    if (
      Object.keys(rec).some(k => k !== 'name' && k !== 'status') ||
      typeof rec.name !== 'string' || rec.name.length === 0 || rec.name.length > 256 ||
      typeof rec.status !== 'string' || !ALLOWED_OBLIGATION_STATUSES.has(rec.status) ||
      seenNames.has(rec.name)
    ) {
      throw new Error('VERIFY_RESULT_OBLIGATION_INVALID')
    }
    seenNames.add(rec.name)
    obligations.push({ name: rec.name, status: rec.status as VerifyObligationStatus })
  }
  if (obj.counterexampleRef !== null && (typeof obj.counterexampleRef !== 'string' || !CAS_REF_RE.test(obj.counterexampleRef))) {
    throw new Error('VERIFY_RESULT_COUNTEREXAMPLE_INVALID')
  }
  // Salted-input privacy invariant: never link a public counterexample when private inputs are salted.
  if ((isSaltedCommitmentRef(obj.targetRef) || isSaltedCommitmentRef(obj.specRef)) && obj.counterexampleRef !== null) {
    throw new Error('VERIFY_RESULT_SALTED_COUNTEREXAMPLE_FORBIDDEN')
  }
  // Verdict consistency: prop-suite cannot claim exhaustive 'proved'; tla-check/tla-prove/lean-cert cannot claim 'passed-bounded'.
  if (obj.kind === 'prop-suite' && obj.verdict === 'proved') {
    throw new Error('VERIFY_RESULT_VERDICT_KIND_MISMATCH')
  }
  if ((obj.kind === 'tla-check' || obj.kind === 'tla-prove' || obj.kind === 'lean-cert') && obj.verdict === 'passed-bounded') {
    throw new Error('VERIFY_RESULT_VERDICT_KIND_MISMATCH')
  }
  return {
    format: 'chronolog-verify-result/v1',
    engineRef: obj.engineRef,
    kind: obj.kind as VerifyEvidenceKind,
    verdict: obj.verdict as VerifyVerdict,
    reason: obj.reason,
    bindingIdentity: obj.bindingIdentity,
    targetRef: obj.targetRef,
    specRef: obj.specRef,
    scope: obj.scope as Readonly<Record<string, JsonValue>>,
    obligations: obligations.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0),
    counterexampleRef: obj.counterexampleRef,
  }
}

export function encodeVerifyResultNode(node: VerifyResultNode): Uint8Array {
  const valid = assertValidVerifyResultNode(node)
  return utf8(canonicalJson(valid as unknown as JsonValue))
}

export function decodeVerifyResultNode(bytes: Uint8Array): VerifyResultNode {
  const text = new TextDecoder().decode(bytes)
  const parsed: unknown = JSON.parse(text)
  return assertValidVerifyResultNode(parsed)
}

export async function putVerifyResultNode(
  cas: ContentAddressedStore,
  node: VerifyResultNode,
  partition: CasPartition = 'public',
): Promise<{ readonly hash: string; readonly ref: string }> {
  const valid = assertValidVerifyResultNode(node)
  const bytes = encodeVerifyResultNode(valid)
  const links: string[] = []
  if (valid.counterexampleRef !== null) links.push(parseCasRef(valid.counterexampleRef))
  const hash = await cas.put(bytes, links, partition)
  return { hash, ref: casRef(hash) }
}

export function encodeTraceNode(node: ChronologTraceNode): Uint8Array {
  if (
    node.format !== 'chronolog-trace/v1' ||
    typeof node.schema !== 'string' || node.schema.length === 0 || node.schema.length > 128 ||
    node.init === null || typeof node.init !== 'object' || Array.isArray(node.init) ||
    !Array.isArray(node.steps)
  ) {
    throw new Error('TRACE_NODE_INVALID')
  }
  for (let i = 0; i < node.steps.length; i++) {
    const rawStep: unknown = node.steps[i]
    if (rawStep === null || typeof rawStep !== 'object' || Array.isArray(rawStep)) {
      throw new Error(`TRACE_STEP_INVALID:${String(i)}`)
    }
    const s = rawStep as Readonly<Record<string, unknown>>
    if (
      typeof s.seq !== 'number' || !Number.isSafeInteger(s.seq) || s.seq !== i ||
      typeof s.action !== 'string' || s.action.length === 0 || s.action.length > 128 ||
      s.args === null || typeof s.args !== 'object' || Array.isArray(s.args) ||
      s.state === null || typeof s.state !== 'object' || Array.isArray(s.state)
    ) {
      throw new Error(`TRACE_STEP_INVALID:${String(i)}`)
    }
  }
  return utf8(canonicalJson(node as unknown as JsonValue, { maxBytes: 16 * 1024 * 1024, maxNodes: 500_000, maxDepth: 32 }))
}

export function decodeTraceNode(bytes: Uint8Array): ChronologTraceNode {
  const parsed = JSON.parse(new TextDecoder().decode(bytes)) as ChronologTraceNode
  encodeTraceNode(parsed)
  return parsed
}

export async function putTraceNode(
  cas: ContentAddressedStore,
  node: ChronologTraceNode,
  partition: CasPartition = 'public',
): Promise<{ readonly hash: string; readonly ref: string }> {
  const bytes = encodeTraceNode(node)
  const hash = await cas.put(bytes, [], partition)
  return { hash, ref: casRef(hash) }
}

export function assertValidProofCertNode(raw: unknown): ChronologProofCertNode {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('PROOF_CERT_INVALID')
  const obj = raw as Record<string, unknown>
  const allowed = new Set([
    'format', 'translatorRef', 'srcRef', 'exportName', 'contractHash',
    'bodyLeanRef', 'leanExportRef', 'axioms', 'theorems',
  ])
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) throw new Error(`PROOF_CERT_UNKNOWN_KEY:${k}`)
  }
  if (
    obj.format !== 'chronolog-proof-cert/v1' ||
    typeof obj.translatorRef !== 'string' || !CAS_REF_RE.test(obj.translatorRef) ||
    !isCasOrSaltedRef(obj.srcRef) ||
    typeof obj.exportName !== 'string' || obj.exportName.length === 0 || obj.exportName.length > 128 ||
    typeof obj.contractHash !== 'string' || !HEX32.test(obj.contractHash) ||
    typeof obj.bodyLeanRef !== 'string' || !CAS_REF_RE.test(obj.bodyLeanRef) ||
    typeof obj.leanExportRef !== 'string' || !CAS_REF_RE.test(obj.leanExportRef) ||
    !Array.isArray(obj.axioms) || !obj.axioms.every(a => typeof a === 'string' && a.length > 0 && a.length <= 128) ||
    !Array.isArray(obj.theorems) || obj.theorems.length === 0 || !obj.theorems.every(t => typeof t === 'string' && t.length > 0 && t.length <= 256)
  ) {
    throw new Error('PROOF_CERT_INVALID')
  }
  return {
    format: 'chronolog-proof-cert/v1',
    translatorRef: obj.translatorRef,
    srcRef: obj.srcRef,
    exportName: obj.exportName,
    contractHash: obj.contractHash,
    bodyLeanRef: obj.bodyLeanRef,
    leanExportRef: obj.leanExportRef,
    axioms: [...new Set(obj.axioms as string[])].sort(),
    theorems: [...new Set(obj.theorems as string[])].sort(),
  }
}

export function encodeProofCertNode(node: ChronologProofCertNode): Uint8Array {
  const valid = assertValidProofCertNode(node)
  return utf8(canonicalJson(valid as unknown as JsonValue))
}

export function decodeProofCertNode(bytes: Uint8Array): ChronologProofCertNode {
  return assertValidProofCertNode(JSON.parse(new TextDecoder().decode(bytes)))
}

export async function putProofCertNode(
  cas: ContentAddressedStore,
  node: ChronologProofCertNode,
  partition: CasPartition = 'public',
): Promise<{ readonly hash: string; readonly ref: string }> {
  const valid = assertValidProofCertNode(node)
  const links = [
    parseCasRef(valid.bodyLeanRef),
    parseCasRef(valid.leanExportRef),
  ]
  if (CAS_REF_RE.test(valid.srcRef)) links.push(parseCasRef(valid.srcRef))
  const hash = await cas.put(encodeProofCertNode(valid), links, partition)
  return { hash, ref: casRef(hash) }
}
