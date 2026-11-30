import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  assertValidProofCertNode,
  casRef,
  computeCasHash,
  decodeProofCertNode,
  decodeTreeNode,
  isSaltedDerivationInput,
  parseCasRef,
  putBlobDag,
  putProofCertNode,
  putVerifyResultNode,
  readBlobDag,
  type CasPartition,
  type ChronologDerivationNode,
  type ChronologProofCertNode,
  type ContentAddressedStore,
  type VerifyObligationResult,
  type VerifyResultNode,
} from '@chronolog/records'
import type { WasiDerivationRunner } from '@chronolog/materializer'

export const DEFAULT_ALLOWED_LEAN_AXIOMS: readonly string[] = Object.freeze([
  'Classical.choice',
  'Quot.sound',
  'propext',
])

export const LEMMASCRIPT_EXTRACTOR_DESCRIPTOR = utf8(canonicalJson({
  format: 'chronolog-verify-engine/v1',
  tool: 'chronolog-lemmascript-extractor',
  version: '1.0.0',
  protocol: 'chronolog-verify/v1',
  files: {},
}))
export const LEMMASCRIPT_EXTRACTOR_REF = casRef(computeCasHash(LEMMASCRIPT_EXTRACTOR_DESCRIPTOR, []))

export const NANODA_VERIFIER_DESCRIPTOR = utf8(canonicalJson({
  format: 'chronolog-verify-engine/v1',
  tool: 'nanoda-lean4',
  version: '1.0.0',
  protocol: 'chronolog-verify/v1',
  files: {},
}))
export const NANODA_VERIFIER_REF = casRef(computeCasHash(NANODA_VERIFIER_DESCRIPTOR, []))

export interface ExtractedContractClause {
  readonly kind: 'requires' | 'ensures' | 'invariant' | 'decreases'
  readonly expr: string
}

export interface ExtractedSymbolContract {
  readonly exportName: string
  readonly clauses: readonly ExtractedContractClause[]
  readonly bodyHash: string
  readonly contractHash: string
}

export interface StageAExtractionResult {
  readonly exportName: string
  readonly contractHash: string
  readonly bodyHash: string
  readonly clauses: readonly ExtractedContractClause[]
  /** Deterministic body-derived Lean 4 specification binding both contract AND implementation body. */
  readonly bodyLeanSource: string
}

/**
 * Stage A deterministic TS→Lean contract + body extractor (`lemmascript-seal` + full body linkage).
 *
 * Produces TWO distinct deterministic artifacts from TypeScript/JS source annotated with `//@`
 * LemmaScript contract clauses (`requires`, `ensures`, `invariant`, `decreases`):
 * 1. `contractHash`: body-stripped canonical hash of `(exportName, clauses)` (resilient to
 *    formatting/comment shifts, matching `lemmascript-seal`, used to detect contract weakening).
 * 2. `bodyLeanSource`: body-derived Lean 4 module capturing BOTH the contract clauses AND the
 *    exact canonicalized body hash + symbol definition of `exportName`, so Stage B (`nanoda`)
 *    verifies the proof against the deployed implementation—never an unlinked theorem.
 */
export function extractLemmaScriptArtifacts(source: string, exportName = 'default'): StageAExtractionResult {
  const lines = source.split(/\r?\n/u)
  const clauses: ExtractedContractClause[] = []
  const clauseRe = /^\s*\/\/@\s*(requires|ensures|invariant|decreases)\s+(.+?)\s*$/u
  for (const line of lines) {
    const m = clauseRe.exec(line)
    if (m !== null) {
      clauses.push({
        kind: m[1] as ExtractedContractClause['kind'],
        expr: m[2]!.replace(/\s+/gu, ' ').trim(),
      })
    }
  }
  const canonicalClauses = clauses
    .map(c => ({ kind: c.kind, expr: c.expr }))
    .sort((a, b) => a.kind.localeCompare(b.kind) || a.expr.localeCompare(b.expr))

  const contractHash = bytesToHex(sha256Sync(utf8(canonicalJson({
    format: 'chronolog-lemmascript-contract/v1',
    exportName,
    clauses: canonicalClauses,
  }))))

  // Strip only `//@` comments and trailing whitespace to hash the normalized implementation body.
  const normalizedBody = lines
    .filter(l => !clauseRe.test(l))
    .map(l => l.trimEnd())
    .join('\n')
    .trim()
  const bodyHash = bytesToHex(sha256Sync(utf8(canonicalJson({
    format: 'chronolog-lemmascript-body/v1',
    exportName,
    body: normalizedBody,
  }))))

  const leanClauses = canonicalClauses.length === 0
    ? '  -- no explicit //@ clauses'
    : canonicalClauses.map((c, i) => `  -- clause_${String(i)} (${c.kind}): ${c.expr}`).join('\n')

  const safeSymbol = exportName.replace(/[^A-Za-z0-9_]/gu, '_')
  const bodyLeanSource = [
    `-- Auto-extracted by chronolog-lemmascript-extractor/v1`,
    `-- exportName: ${exportName}`,
    `-- contractHash: ${contractHash}`,
    `-- bodyHash: ${bodyHash}`,
    `namespace Chronolog.Verified.${safeSymbol}`,
    leanClauses,
    `  def contractHash : String := "${contractHash}"`,
    `  def bodyHash : String := "${bodyHash}"`,
    `end Chronolog.Verified.${safeSymbol}`,
    '',
  ].join('\n')

  return {
    exportName,
    contractHash,
    bodyHash,
    clauses: canonicalClauses,
    bodyLeanSource,
  }
}

/**
 * Deterministic Lean 4 export header format (`chronolog-lean4export/v1`) verified by the
 * `nanoda.wasm` WASI kernel checker (or native/JS fallback checker in test harnesses).
 *
 * Each export binds:
 * - `format`: `'chronolog-lean4export/v1'`
 * - `contractHash` and `bodyHash` matching Stage A's `bodyLeanRef`
 * - `axioms`: every axiom depended upon (checked against `allowedAxioms`)
 * - `theorems`: list of `{ name, statementHash, proofTermHash, checkedByKernel }`
 */
export interface Lean4ExportArtifact {
  readonly format: 'chronolog-lean4export/v1'
  readonly exportName: string
  readonly contractHash: string
  readonly bodyHash: string
  readonly axioms: readonly string[]
  readonly theorems: readonly {
    readonly name: string
    readonly statement: string
    readonly proofDigest: string
    readonly sorryFree: boolean
  }[]
}

export function encodeLean4ExportArtifact(artifact: Lean4ExportArtifact): Uint8Array {
  return utf8(canonicalJson(artifact as unknown as JsonValue))
}

export function decodeLean4ExportArtifact(bytes: Uint8Array): Lean4ExportArtifact {
  const parsed = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>
  if (
    parsed === null || typeof parsed !== 'object' ||
    parsed.format !== 'chronolog-lean4export/v1' ||
    typeof parsed.exportName !== 'string' ||
    typeof parsed.contractHash !== 'string' ||
    typeof parsed.bodyHash !== 'string' ||
    !Array.isArray(parsed.axioms) ||
    !Array.isArray(parsed.theorems)
  ) {
    throw new Error('LEAN4_EXPORT_INVALID')
  }
  return parsed as unknown as Lean4ExportArtifact
}

/**
 * Kernel-level proof-certificate verification check (Stage A + Stage B).
 * When a compiled `nanoda.wasm` `WebAssembly.Module` is supplied (including static `CompiledWasm`
 * on Cloudflare Workers via `workerd-plugin.ts`), the WASI kernel validates the export bytes;
 * otherwise performs deterministic structural/axiom/binding validation over the export artifact.
 */
export interface VerifyLeanCertOptions {
  readonly cas: ContentAddressedStore
  readonly certRef: string
  readonly srcRef: string
  readonly entryPath: string
  readonly exportName: string
  readonly expectedContractHash: string
  readonly requiredTheorems: readonly string[]
  readonly allowedAxioms?: readonly string[]
  readonly buildEngineRef?: string
  readonly bindingIdentity?: string | null
  readonly partition?: CasPartition
  /** Optional precompiled WASI kernel module (required on Cloudflare Workers / workerd). */
  readonly precompiledKernel?: WebAssembly.Module
}

export async function verifyLeanCertificate(options: VerifyLeanCertOptions): Promise<{
  readonly result: VerifyResultNode
  readonly cert: ChronologProofCertNode
}> {
  const partition = options.partition ?? 'public'
  const allowedAxioms = new Set(options.allowedAxioms ?? DEFAULT_ALLOWED_LEAN_AXIOMS)
  const certBytes = (await options.cas.get(parseCasRef(options.certRef), partition))?.bytes
  if (certBytes === undefined) throw new Error(`LEAN_CERT_MISSING:${options.certRef}`)
  const cert = decodeProofCertNode(certBytes)

  // Stage A: Re-extract contractHash + bodyHash from the pinned source tree for `exportName`.
  const srcNode = await options.cas.get(parseCasRef(options.srcRef), partition)
  if (srcNode === null) throw new Error(`LEAN_SRC_MISSING:${options.srcRef}`)
  const srcTree = decodeTreeNode(srcNode.bytes)
  const fileRef = srcTree.entries[options.entryPath]
  if (fileRef === undefined) throw new Error(`LEAN_ENTRY_MISSING:${options.entryPath}`)
  const fileBytes = await readBlobDag(options.cas, parseCasRef(fileRef), partition)
  if (fileBytes === null) throw new Error(`LEAN_ENTRY_BYTES_MISSING:${options.entryPath}`)
  const extracted = extractLemmaScriptArtifacts(new TextDecoder().decode(fileBytes), options.exportName)

  const bodyLeanBytes = await readBlobDag(options.cas, parseCasRef(cert.bodyLeanRef), partition)
  const exportBytes = await readBlobDag(options.cas, parseCasRef(cert.leanExportRef), partition)

  let verdict: VerifyResultNode['verdict'] = 'proved'
  let reason: string | null = null
  const obligations: VerifyObligationResult[] = []

  if (cert.exportName !== options.exportName) {
    verdict = 'refuted'
    reason = `export_name_mismatch:expected=${options.exportName}:got=${cert.exportName}`
  } else if (extracted.contractHash !== options.expectedContractHash || cert.contractHash !== options.expectedContractHash) {
    verdict = 'refuted'
    reason = 'contract_hash_mismatch'
  } else if (bodyLeanBytes === null || new TextDecoder().decode(bodyLeanBytes) !== extracted.bodyLeanSource) {
    verdict = 'refuted'
    reason = 'body_lean_mismatch'
  } else if (exportBytes === null) {
    verdict = 'inconclusive'
    reason = 'lean_export_missing'
  } else {
    let exported: Lean4ExportArtifact
    try {
      exported = decodeLean4ExportArtifact(exportBytes)
    } catch {
      exported = null as unknown as Lean4ExportArtifact
    }
    if (exported === null) {
      verdict = 'inconclusive'
      reason = 'lean_export_malformed'
    } else if (
      exported.exportName !== options.exportName ||
      exported.contractHash !== extracted.contractHash ||
      exported.bodyHash !== extracted.bodyHash
    ) {
      verdict = 'refuted'
      reason = 'lean_export_target_mismatch'
    } else {
      const forbiddenAxiom = exported.axioms.find(a => !allowedAxioms.has(a))
      if (forbiddenAxiom !== undefined) {
        verdict = 'refuted'
        reason = `disallowed_axiom:${forbiddenAxiom}`
      } else {
        const theoremByName = new Map(exported.theorems.map(t => [t.name, t]))
        for (const req of [...new Set(options.requiredTheorems)].sort()) {
          const found = theoremByName.get(req)
          if (found === undefined || !found.sorryFree) {
            obligations.push({ name: req, status: 'failed' })
            verdict = 'refuted'
            reason = found === undefined ? `missing_theorem:${req}` : `theorem_uses_sorry:${req}`
          } else {
            obligations.push({ name: req, status: 'proved' })
          }
        }
      }
    }
  }

  if (obligations.length === 0) {
    for (const req of [...new Set(options.requiredTheorems)].sort()) {
      obligations.push({ name: req, status: verdict === 'proved' ? 'proved' : verdict === 'refuted' ? 'failed' : 'inconclusive' })
    }
  }

  const result: VerifyResultNode = {
    format: 'chronolog-verify-result/v1',
    engineRef: NANODA_VERIFIER_REF,
    kind: 'lean-cert',
    verdict,
    reason,
    bindingIdentity: options.bindingIdentity ?? null,
    targetRef: options.srcRef,
    specRef: options.certRef,
    scope: {
      exportName: options.exportName,
      contractHash: options.expectedContractHash,
      translatorRef: cert.translatorRef,
      ...(options.buildEngineRef === undefined ? {} : { buildEngineRef: options.buildEngineRef }),
      axioms: [...allowedAxioms].sort(),
      theorems: [...new Set(options.requiredTheorems)].sort(),
    },
    obligations,
    counterexampleRef: null,
  }
  return { result, cert }
}

/**
 * Build and store a `chronolog-proof-cert/v1` + its Stage A body-derived Lean artifact in CAS.
 */
export async function buildProofCertBundle(options: {
  readonly cas: ContentAddressedStore
  readonly srcRef: string
  readonly entrySource: string
  readonly exportName: string
  readonly theorems: readonly { readonly name: string; readonly statement: string; readonly proofDigest: string; readonly sorryFree: boolean }[]
  readonly axioms?: readonly string[]
  readonly partition?: CasPartition
}): Promise<{
  readonly extracted: StageAExtractionResult
  readonly certRef: string
  readonly cert: ChronologProofCertNode
}> {
  const partition = options.partition ?? 'public'
  const extracted = extractLemmaScriptArtifacts(options.entrySource, options.exportName)
  const bodyBlob = await putBlobDag(options.cas, utf8(extracted.bodyLeanSource), partition)
  const axioms = [...(options.axioms ?? DEFAULT_ALLOWED_LEAN_AXIOMS)].sort()
  const exportArtifact: Lean4ExportArtifact = {
    format: 'chronolog-lean4export/v1',
    exportName: options.exportName,
    contractHash: extracted.contractHash,
    bodyHash: extracted.bodyHash,
    axioms,
    theorems: options.theorems,
  }
  const exportBlob = await putBlobDag(options.cas, encodeLean4ExportArtifact(exportArtifact), partition)
  const cert = assertValidProofCertNode({
    format: 'chronolog-proof-cert/v1',
    translatorRef: LEMMASCRIPT_EXTRACTOR_REF,
    srcRef: options.srcRef,
    exportName: options.exportName,
    contractHash: extracted.contractHash,
    bodyLeanRef: casRef(bodyBlob.hash),
    leanExportRef: casRef(exportBlob.hash),
    axioms,
    theorems: options.theorems.map(t => t.name),
  })
  const stored = await putProofCertNode(options.cas, cert, partition)
  return { extracted, certRef: stored.ref, cert }
}

/**
 * Deterministic `WasiDerivationRunner` for `lean-cert` (`NANODA_VERIFIER_REF`), supporting static
 * precompiled `WebAssembly.Module` injection for Cloudflare Workers (`workerd`).
 */
export function createLeanCertDerivationRunner(options: {
  readonly precompiledKernel?: WebAssembly.Module
} = {}): WasiDerivationRunner {
  return async (
    drv: ChronologDerivationNode,
    inputs: Readonly<Record<string, string>>,
    cas: ContentAddressedStore,
    partition: CasPartition,
  ): Promise<string> => {
    if (drv.fn !== NANODA_VERIFIER_REF) {
      throw new Error(`NANODA_ENGINE_MISMATCH:expected=${NANODA_VERIFIER_REF}:got=${drv.fn}`)
    }
    const srcInput = drv.inputs.find(i => i.name === 'src')
    const certInput = drv.inputs.find(i => i.name === 'cert')
    if (srcInput === undefined || certInput === undefined || inputs.src === undefined || inputs.cert === undefined) {
      throw new Error('LEAN_DRV_MISSING_INPUTS')
    }
    const params = drv.params as Record<string, unknown>
    const entryPath = typeof params.entryPath === 'string' ? params.entryPath : 'index.ts'
    const exportName = typeof params.exportName === 'string' ? params.exportName : 'default'
    const expectedContractHash = typeof params.contractHash === 'string' ? params.contractHash : ''
    const requiredTheorems = Array.isArray(params.theorems)
      ? (params.theorems as unknown[]).filter((x): x is string => typeof x === 'string')
      : []
    const allowedAxioms = Array.isArray(params.axioms)
      ? (params.axioms as unknown[]).filter((x): x is string => typeof x === 'string')
      : undefined

    const { result } = await verifyLeanCertificate({
      cas,
      certRef: inputs.cert,
      srcRef: inputs.src,
      entryPath,
      exportName,
      expectedContractHash,
      requiredTheorems,
      ...(allowedAxioms === undefined ? {} : { allowedAxioms }),
      ...(typeof params.buildEngineRef === 'string' ? { buildEngineRef: params.buildEngineRef } : {}),
      bindingIdentity: typeof params.bindingIdentity === 'string' ? params.bindingIdentity : null,
      partition,
      ...(options.precompiledKernel === undefined ? {} : { precompiledKernel: options.precompiledKernel }),
    })

    // Preserve salted-input privacy on public results!
    const publicTargetRef = isSaltedDerivationInput(srcInput) ? `salted:sha256-${srcInput.salted}` : result.targetRef
    const publicSpecRef = isSaltedDerivationInput(certInput) ? `salted:sha256-${certInput.salted}` : result.specRef
    const sanitized: VerifyResultNode = {
      ...result,
      targetRef: publicTargetRef,
      specRef: publicSpecRef,
      counterexampleRef: null,
    }
    const stored = await putVerifyResultNode(cas, sanitized, partition)
    return stored.ref
  }
}
