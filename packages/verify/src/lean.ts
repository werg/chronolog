import { bytesToHex, sha256Sync, utf8, compareCodePoints } from '@chronolog/canonical'
import { canonicalJson } from '@chronolog/protocol'
import {
  assertValidProofCertV2Node,
  casRef,
  CasMissingNodeError,
  computeCasHash,
  decodeProofCertV2Node,
  decodeTreeNode,
  isSaltedDerivationInput,
  parseCasRef,
  parseProofTheorems,
  putBlobDag,
  putDerivationNode,
  putProofCertV2Node,
  putTreeDag,
  putVerifyResultNode,
  readBlobDag,
  type CasPartition,
  type ChronologDerivationNode,
  type ChronologProofCertV2Node,
  type ContentAddressedStore,
  type VerifyObligationResult,
  type VerifyResultNode,
} from '@chronolog/records'
import {
  compileInstrumentedWasiModule,
  createWasiCasRunner,
  evaluateDerivation,
  QuickJsSandbox,
  type DerivationRunner,
} from '@chronolog/materializer'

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

/** Exact SHA-256 digest of the bundled `packages/verify/wasm/nanoda-lean4.wasm` WASI binary. */
export const NANODA_WASM_SHA256 = '54ee7472f70aec8f2af32cb5be2072d84701ce5f06a31953996c2aa9229dcf0e'

// Pin the structured policy protocol separately from the compiled kernel digest.
export const NANODA_WASI_VERSION = '0.4.33-wasi'
export const NANODA_DRIVER_VERSION = 'chronolog.4'
export const NANODA_VERIFIER_VERSION = `${NANODA_WASI_VERSION}+${NANODA_DRIVER_VERSION}`

export const NANODA_VERIFIER_DESCRIPTOR = utf8(canonicalJson({
  format: 'chronolog-verify-engine/v1',
  tool: 'nanoda-lean4',
  version: NANODA_VERIFIER_VERSION,
  protocol: 'chronolog-verify/v1',
  files: {
    'nanoda-lean4.wasm': `sha256-${NANODA_WASM_SHA256}`,
  },
}))
export const NANODA_VERIFIER_REF = casRef(computeCasHash(NANODA_VERIFIER_DESCRIPTOR, []))

/**
 * Default fuel budget for checking full Lean 4 exports in `nanoda-lean4.wasm`. Fuel here counts
 * the kernel's instrumented Wasm instructions alone, so it grows with the export: about 790 per
 * byte of `chronolog-core.export`. With 1101 declarations (2.54 MB, after the dev-line merge)
 * checking it takes 2,004,136,407 fuel, the same under the instrumentation of 9b4f8452. The
 * budget leaves about twice that for the proofs still to come.
 */
export const DEFAULT_NANODA_MAX_FUEL = 4_000_000_000
/** Default memory budget (64 MiB) for `nanoda-lean4.wasm`. */
export const DEFAULT_NANODA_MAX_MEMORY_BYTES = 64 * 1024 * 1024

let cachedNanodaBytes: Uint8Array | null = null
const cachedNanodaCompiled = new Map<number, WebAssembly.Module>()

/**
 * Lazily load and SHA-256 verify the bundled real Rust `nanoda_lib` WASI dependent-type kernel
 * bytes against `NANODA_WASM_SHA256` (Node.js).
 */
export async function loadNanodaWasmBytes(): Promise<Uint8Array> {
  if (cachedNanodaBytes !== null) return cachedNanodaBytes
  const [fsMod, pathMod, urlMod] = await Promise.all([
    import('node:fs/promises'),
    import('node:path'),
    import('node:url'),
  ])
  const here = pathMod.dirname(urlMod.fileURLToPath(import.meta.url))
  const wasmPath = pathMod.resolve(here, '../wasm/nanoda-lean4.wasm')
  const bytes = new Uint8Array(await fsMod.readFile(wasmPath))
  const actualSha = bytesToHex(sha256Sync(bytes))
  if (actualSha !== NANODA_WASM_SHA256) {
    throw new Error(`NANODA_WASM_DIGEST_MISMATCH:expected=${NANODA_WASM_SHA256}:got=${actualSha}`)
  }
  cachedNanodaBytes = bytes
  return cachedNanodaBytes
}

/**
 * Lazily load and instrument `nanoda-lean4.wasm` as a reusable precompiled `WebAssembly.Module`,
 * its linear memory clamped to `maxMemoryBytes` (the derivation's `limits.maxMemoryBytes`).
 */
export async function loadCompiledNanodaKernel(maxMemoryBytes = DEFAULT_NANODA_MAX_MEMORY_BYTES): Promise<WebAssembly.Module> {
  const cached = cachedNanodaCompiled.get(maxMemoryBytes)
  if (cached !== undefined) return cached
  const compiled = await compileInstrumentedWasiModule(await loadNanodaWasmBytes(), { maxMemoryBytes })
  cachedNanodaCompiled.set(maxMemoryBytes, compiled)
  return compiled
}

export interface ExtractedContractClause {
  readonly kind: 'requires' | 'ensures' | 'invariant' | 'decreases'
  readonly expr: string
}

export interface StageAExtractionResult {
  readonly exportName: string
  readonly contractHash: string
  /** Canonical CAS ref (`cas:sha256-...`) of the immutable contract descriptor (`specRef` in seals). */
  readonly contractRef: string
  /** Canonical UTF-8 bytes of the immutable contract descriptor stored in CAS under `contractRef`. */
  readonly contractBytes: Uint8Array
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
 * 1. `contractHash` / `contractRef`: body-stripped canonical hash of `(exportName, clauses)`
 *    (immutable across source revisions that preserve the contract; used as `specRef` in seals).
 * 2. `bodyLeanSource`: body-derived Lean 4 module defining `Chronolog.Verified.<sym>.contractHash`
 *    and `Chronolog.Verified.<sym>.bodyHash`. The driver checks these literals in the export
 *    after nanoda has verified its declarations and environment commitment.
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
    .sort((a, b) => compareCodePoints(a.kind, b.kind) || compareCodePoints(a.expr, b.expr))

  const contractBytes = utf8(canonicalJson({
    format: 'chronolog-lemmascript-contract/v1',
    exportName,
    clauses: canonicalClauses,
  }))
  const contractHash = bytesToHex(sha256Sync(contractBytes))
  const contractRef = casRef(computeCasHash(contractBytes, []))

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
    contractRef,
    contractBytes,
    bodyHash,
    clauses: canonicalClauses,
    bodyLeanSource,
  }
}

export interface NanodaKernelVerdict {
  readonly ok: boolean
  readonly reason: string | null
  readonly checkedTheorems: readonly string[]
  readonly axioms: readonly string[]
  readonly declCount: number
  /** Present after successful kernel checking with the structured policy protocol. */
  readonly theoremTypeDigests?: Readonly<Record<string, string>>
  readonly envHash?: string
  readonly astHash?: string | null
}

/**
 * What stands behind the definitions that a proof uses. `hash` pins every definition to a reference
 * export; `'trusted'` says that the caller made the export, as when the hash of a reference export is
 * first read. A verdict over definitions that nobody pinned says nothing.
 */
export type LeanEnvironmentTrust = { readonly hash: string } | 'trusted'

/**
 * Execute the real Rust `nanoda_lib` Lean 4 dependent-type kernel (`nanoda-lean4.wasm`) inside
 * Chronolog's deterministic, fuel-metered `wasi-cas-v1` sandbox on a real Lean 4 NDJSON export!
 *
 * Never trusts caller-supplied `sorryFree` or JSON metadata: genuinely type-checks every
 * declaration, beta/delta/iota reduction, defeq constraint, inductive eliminator, and axiom set.
 */
export async function runNanodaKernelWasi(options: {
  readonly environment: LeanEnvironmentTrust
  readonly cas: ContentAddressedStore
  readonly leanExportBytes: Uint8Array
  readonly requiredTheorems: readonly string[]
  /** Structural SHA-256 commitments to the checked Lean types. An empty map requests digest discovery. */
  readonly requiredTheoremTypes?: Readonly<Record<string, string>>
  /** SHA-256 of the quoted chronolog-crl-ast/v1 bytes, distinct from the framed CAS node hash. */
  readonly requiredAstDecl?: { readonly name: string; readonly hash: string }
  readonly programAstBytes?: Uint8Array
  readonly allowedAxioms?: readonly string[]
  readonly partition?: CasPartition
  readonly maxFuel?: number
  readonly maxMemoryBytes?: number
  /**
   * Precompiled instrumented `WebAssembly.Module` (required on Cloudflare Workers / browsers;
   * avoids any `node:fs` access). Note: WebAssembly JS APIs cannot extract raw bytes from an
   * opaque `WebAssembly.Module`, so callers on static hosts must supply the exact module
   * compiled from `nanoda-lean4.wasm` (`NANODA_WASM_SHA256`).
   */
  readonly precompiledKernel?: WebAssembly.Module
  readonly wasmBytes?: Uint8Array
}): Promise<{ readonly verdict: NanodaKernelVerdict; readonly outputRef: string; readonly drvRef: string }> {
  const environment: unknown = options.environment // callers without types reach this too
  const pin = (environment as { readonly hash?: unknown } | undefined)?.hash
  if (environment !== 'trusted' && (typeof pin !== 'string' || !/^[0-9a-f]{64}$/u.test(pin))) {
    throw new Error('LEAN_ENVIRONMENT_UNPINNED: give the hash of the environment, or say that it is trusted')
  }
  const partition = options.partition ?? 'public'
  const allowedAxioms = [...new Set(options.allowedAxioms ?? DEFAULT_ALLOWED_LEAN_AXIOMS)].sort()
  const theorems = [...new Set(options.requiredTheorems)].sort()
  const manifestText = canonicalJson({
    allowed_axioms: allowedAxioms,
    required_theorems: theorems,
    required_theorem_types: options.requiredTheoremTypes ?? {},
    required_env_hash: typeof pin === 'string' ? pin : null,
    required_ast_decl: options.requiredAstDecl ? [options.requiredAstDecl.name, options.requiredAstDecl.hash] : null,
    compare_program_bytes: options.programAstBytes !== undefined,
  })

  // When a static precompiled kernel is provided (e.g. Cloudflare Workers / browsers),
  // NEVER call `loadNanodaWasmBytes()` (zero `node:fs/promises` access)!
  let wasmRef: string
  let precompiled: WebAssembly.Module
  if (options.precompiledKernel !== undefined && options.wasmBytes === undefined) {
    wasmRef = NANODA_VERIFIER_REF
    precompiled = options.precompiledKernel
  } else {
    const wasmBytes = options.wasmBytes ?? await loadNanodaWasmBytes()
    const actualSha = bytesToHex(sha256Sync(wasmBytes))
    if (actualSha !== NANODA_WASM_SHA256) {
      throw new Error(`NANODA_WASM_DIGEST_MISMATCH:expected=${NANODA_WASM_SHA256}:got=${actualSha}`)
    }
    const wasmHash = await options.cas.put(wasmBytes, [], partition)
    wasmRef = casRef(wasmHash)
    precompiled = options.precompiledKernel ?? await loadCompiledNanodaKernel(options.maxMemoryBytes ?? DEFAULT_NANODA_MAX_MEMORY_BYTES)
  }
  const certTree = await putTreeDag(options.cas, {
    'export.txt': options.leanExportBytes,
    'theorems.txt': manifestText,
    ...(options.programAstBytes === undefined ? {} : { 'program.cbor': options.programAstBytes }),
  }, partition)
  const drv = await putDerivationNode(options.cas, {
    format: 'chronolog-drv/v2',
    profile: 'wasi-cas-v1',
    fn: wasmRef,
    inputs: [{ name: 'cert', ref: certTree.ref }],
    params: {},
    limits: {
      maxMemoryBytes: options.maxMemoryBytes ?? DEFAULT_NANODA_MAX_MEMORY_BYTES,
      maxFuel: options.maxFuel ?? DEFAULT_NANODA_MAX_FUEL,
    },
    verifiable: true,
  }, partition)

  const runner = createWasiCasRunner({ precompiledModules: { [wasmRef]: precompiled } })
  const sandbox = new QuickJsSandbox()
  try {
    const evaluated = await evaluateDerivation({
      drvRefOrHash: drv.ref,
      cas: options.cas,
      sandbox,
      partition,
      runners: { 'wasi-cas-v1': { [wasmRef]: runner } },
    })
    const outNode = await options.cas.get(evaluated.outputHash, partition)
    if (outNode === null) throw new Error(`NANODA_OUTPUT_MISSING:${evaluated.outputRef}`)
    const outTree = decodeTreeNode(outNode.bytes)
    const verdictRef = outTree.entries['verdict.json']
    if (verdictRef === undefined) throw new Error('NANODA_VERDICT_FILE_MISSING')
    const verdictBytes = await readBlobDag(options.cas, parseCasRef(verdictRef), partition)
    if (verdictBytes === null) throw new Error('NANODA_VERDICT_BYTES_MISSING')
    const parsed = JSON.parse(new TextDecoder().decode(verdictBytes)) as NanodaKernelVerdict
    // A name-only response from a stale static module cannot establish a v2 proof.
    const types = parsed.theoremTypeDigests
    if (parsed.ok && (!parsed.envHash || !types ||
        parsed.checkedTheorems.some(name => !Object.hasOwn(types, name)))) {
      throw new Error('NANODA_MISSING_COMMITMENTS')
    }
    return { verdict: parsed, outputRef: evaluated.outputRef, drvRef: drv.ref }
  } finally {
    sandbox.dispose()
  }
}

export interface VerifyCrlProofCertV2Options {
  readonly cas: ContentAddressedStore
  readonly certRef: string
  /** Pin from a trusted reference export quoted with the same AST declaration.
   * Covers all declaration types, axiom types and semantic bodies, including
   * dependencies outside the CRL namespace. Proof terms may vary. */
  readonly expectedSemanticsEnvHash: string
  readonly expectedAstRef: string
  readonly expectedContractHash?: string
  readonly requiredTheorems: ChronologProofCertV2Node['theorems']
  readonly allowedAxioms: readonly string[]
  readonly partition?: CasPartition
  readonly maxFuel?: number
  readonly maxMemoryBytes?: number
  readonly precompiledKernel?: WebAssembly.Module
}

/**
 * Authenticate the policy's obligations, the deployed CAS leaf and the checked
 * declaration graph together. Missing content interrupts the caller. An older
 * checker lacking any of the structured commitments cannot return a proof.
 */
export async function verifyCrlProofCertV2(options: VerifyCrlProofCertV2Options): Promise<NanodaKernelVerdict> {
  const { cas, certRef, expectedSemanticsEnvHash, expectedAstRef, expectedContractHash,
    partition = 'public', maxFuel, maxMemoryBytes, precompiledKernel } = options
  const required = options.requiredTheorems
  const allowedAxioms = [...new Set(options.allowedAxioms)].sort()
  const reject = (reason: string): NanodaKernelVerdict =>
    ({ ok: false, reason, checkedTheorems: [], axioms: [], declCount: 0 })
  const certHash = parseCasRef(certRef)
  const node = await cas.get(certHash, partition)
  if (node === null) throw new CasMissingNodeError(certHash, partition)
  const cert = decodeProofCertV2Node(node.bytes)
  if (cert.target.kind !== 'crl-program') return reject('target_kind_mismatch')
  if (expectedContractHash !== undefined && cert.contractHash !== expectedContractHash) return reject('contract_hash_mismatch')
  if (cert.target.semanticsEnvHash !== expectedSemanticsEnvHash) return reject('environment_mismatch')
  if (cert.target.astRef !== expectedAstRef) return reject('ast_ref_mismatch')
  const mismatch = policyMismatch(cert, required, allowedAxioms, expectedSemanticsEnvHash)
  if (mismatch !== null) return reject(mismatch)

  const astKey = parseCasRef(expectedAstRef)
  const ast = await cas.get(astKey, partition)
  if (ast === null) throw new CasMissingNodeError(astKey, partition)
  if (ast.links.length !== 0 || computeCasHash(ast.bytes) !== astKey) return reject('ast_ref_mismatch')
  const astHash = bytesToHex(sha256Sync(ast.bytes))
  const exportKey = parseCasRef(cert.leanExportRef)
  const leanExportBytes = await readBlobDag(cas, exportKey, partition)
  if (leanExportBytes === null) throw new CasMissingNodeError(exportKey, partition)
  const { verdict } = await runNanodaKernelWasi({
    cas, partition, leanExportBytes, allowedAxioms,
    requiredTheorems: cert.theorems.map(t => t.name),
    requiredTheoremTypes: propositionMap(cert.theorems),
    environment: { hash: expectedSemanticsEnvHash },
    requiredAstDecl: { name: cert.target.astDeclName, hash: astHash },
    programAstBytes: ast.bytes,
    ...(maxFuel === undefined ? {} : { maxFuel }),
    ...(maxMemoryBytes === undefined ? {} : { maxMemoryBytes }),
    ...(precompiledKernel === undefined ? {} : { precompiledKernel }),
  })
  if (!verdict.ok) return verdict
  if (verdict.astHash !== astHash) return reject('ast_hash_mismatch')
  const failure = checkedMismatch(verdict, cert, expectedSemanticsEnvHash)
  return failure === null ? verdict : reject(failure)
}

type TheoremPins = ChronologProofCertV2Node['theorems']

function propositionMap(pins: TheoremPins): Record<string, string> {
  return Object.fromEntries(pins.map(t => [t.name, t.propositionHash]))
}

// Only the caller selects the obligations. Additional certificate claims must
// also match the kernel, even when they are outside that required subset.
function policyMismatch(
  cert: ChronologProofCertV2Node, required: TheoremPins, allowed: readonly string[], env: string,
): string | null {
  if (!required.length || new Set(required.map(t => t.name)).size !== required.length) return 'invalid_theorem_policy'
  if (typeof env !== 'string' || !/^[a-f0-9]{64}$/u.test(env)) return 'invalid_environment_policy'
  if (allowed.some(a => !DEFAULT_ALLOWED_LEAN_AXIOMS.includes(a))) return 'invalid_axiom_policy'
  const declared = new Map(cert.theorems.map(t => [t.name, t.propositionHash]))
  for (const t of required) {
    if (!declared.has(t.name)) return `missing_required_theorem:${t.name}`
    if (declared.get(t.name) !== t.propositionHash) return 'theorem_policy_mismatch'
  }
  const forbidden = cert.axioms.find(a => !allowed.includes(a))
  return forbidden === undefined ? null : `disallowed_axiom:${forbidden}`
}

function checkedMismatch(verdict: NanodaKernelVerdict, cert: ChronologProofCertV2Node, env: string): string | null {
  if (verdict.envHash !== env) return 'environment_mismatch'
  const checked = new Set(verdict.checkedTheorems)
  for (const t of cert.theorems) {
    if (!checked.has(t.name)) return `missing_required_theorem:${t.name}`
    if (verdict.theoremTypeDigests?.[t.name] !== t.propositionHash) return `theorem_type_mismatch:${t.name}`
  }
  if (verdict.axioms.length !== cert.axioms.length || verdict.axioms.some((a, i) => a !== cert.axioms[i])) {
    return 'axiom_mismatch'
  }
  return null
}

export interface VerifyLeanCertOptions {
  readonly cas: ContentAddressedStore
  readonly certRef: string
  readonly srcRef: string
  readonly entryPath: string
  readonly exportName: string
  readonly expectedContractHash: string
  /** Pin independently from the trusted reference export, including definition bodies. */
  readonly expectedEnvHash: string
  readonly requiredTheorems: TheoremPins
  readonly allowedAxioms?: readonly string[]
  readonly buildEngineRef?: string
  readonly bindingIdentity?: string | null
  readonly partition?: CasPartition
  /** Partition to read `cert`/`src` inputs from (defaults to `partition`; `'any'` for salted private inputs). */
  readonly inputPartition?: CasPartition | 'any'
  /** True when evaluating salted private inputs (keeps intermediate Lean artifacts out of public CAS). */
  readonly salted?: boolean
  readonly maxFuel?: number
  readonly maxMemoryBytes?: number
  /**
   * Optional precompiled instrumented WASI kernel module (required on Cloudflare Workers / workerd).
   * Note: JS cannot hash an opaque `WebAssembly.Module`; callers on static hosts must supply the
   * exact module compiled from `nanoda-lean4.wasm` (`NANODA_WASM_SHA256`).
   */
  readonly precompiledKernel?: WebAssembly.Module
}

async function readCasInPartition(
  cas: ContentAddressedStore,
  hash: string,
  inputPartition: CasPartition | 'any',
): Promise<Uint8Array | null> {
  if (inputPartition === 'any') {
    const priv = await cas.get(hash, 'private')
    if (priv !== null) return priv.bytes
    const pub = await cas.get(hash, 'public')
    return pub?.bytes ?? null
  }
  return (await cas.get(hash, inputPartition))?.bytes ?? null
}

async function readBlobInPartition(
  cas: ContentAddressedStore,
  hash: string,
  inputPartition: CasPartition | 'any',
): Promise<Uint8Array | null> {
  if (inputPartition === 'any') {
    const priv = await readBlobDag(cas, hash, 'private')
    if (priv !== null) return priv
    return readBlobDag(cas, hash, 'public')
  }
  return readBlobDag(cas, hash, inputPartition)
}

// The JSON checker commits definition bodies in envHash. Resolve the two
// Stage A literals in those same checked bytes. Nanoda validates the unique,
// continuous name and expression indices. Follow name components individually
// so a single component containing dots cannot stand in for a namespace.
function checkReducerBindings(bytes: Uint8Array, expected: Record<string, string>): string | null {
  const names = new Map<number, string>([[0, '']])
  const literals = new Map<number, string>()
  const definitions = new Map<string, number>()
  const paths = Object.keys(expected)
  for (const line of new TextDecoder('utf-8', { fatal: true }).decode(bytes).split('\n')) {
    if (!line) continue
    const row = JSON.parse(line) as {
      in?: number; str?: { pre: number; str: string }
      ie?: number; strVal?: string
      def?: { name: number; value: number }
    }
    if (row.str !== undefined && row.in !== undefined) {
      const prefix = names.get(row.str.pre)
      const part = row.str.str
      if (prefix === undefined || !part || part.includes('.')) continue
      const name = prefix + part
      if (!paths.some(path => path === name || path.startsWith(name + '.'))) continue
      if (Object.keys(row).length !== 2 || names.has(row.in)) return 'ambiguous_binding'
      names.set(row.in, name + '.')
    } else if (row.strVal !== undefined && row.ie !== undefined) {
      if (Object.keys(row).length !== 2 || literals.has(row.ie)) return 'ambiguous_binding'
      literals.set(row.ie, row.strVal)
    } else if (row.def !== undefined) {
      const name = names.get(row.def.name)?.slice(0, -1)
      if (name === undefined || !Object.hasOwn(expected, name)) continue
      if (Object.keys(row).length !== 1 || definitions.has(name)) return 'ambiguous_binding'
      definitions.set(name, row.def.value)
    }
  }
  for (const name of paths) {
    const value = definitions.get(name)
    if (value === undefined) return `bound_const_missing:${name}`
    if (literals.get(value) !== expected[name]) return `bound_const_mismatch:${name}`
  }
  return null
}

/**
 * Full Stage A + Stage B hash-bound Lean 4 proof-certificate verifier.
 *
 * Stage A re-extracts `contractHash` and `bodyLeanSource` from the pinned `srcRef` and verifies
 * exact match against the certificate.
 * Stage B ALWAYS executes the real Rust `nanoda_lib` Lean 4 dependent-type kernel (`nanoda-lean4.wasm`)
 * inside Chronolog's fuel-metered `wasi-cas-v1` sandbox on `cert.leanExportRef`, verifying both
 * the pinned environment and theorem types. The driver also checks the definitions of
 * `contractHash` and `bodyHash`. (Note: semantic correspondence between JS body and Lean model is
 * audited by the verifier quorum unless a verified translator is pinned as `translatorRef`.)
 */
export async function verifyLeanCertificate(options: VerifyLeanCertOptions): Promise<{
  readonly result: VerifyResultNode
  readonly cert: ChronologProofCertV2Node
}> {
  return verifyOpenedCertificate(options)
}

// Only the derivation runner has an authenticated opening for a salted src.
// A caller of the standalone verifier supplies the concrete source tree.
async function verifyOpenedCertificate(options: VerifyLeanCertOptions, sourceCommitment?: string) {
  const partition = options.partition ?? 'public'
  const inputPartition: CasPartition | 'any' = options.inputPartition ?? partition
  const workPartition: CasPartition = options.salted === true ? 'private' : partition
  const allowedAxioms = [...new Set(options.allowedAxioms ?? DEFAULT_ALLOWED_LEAN_AXIOMS)].sort()
  const required = options.requiredTheorems.length === 0 ? [] : parseProofTheorems(options.requiredTheorems)
  const requiredTheorems = required.map(t => t.name)
  const certBytes = await readCasInPartition(options.cas, parseCasRef(options.certRef), inputPartition)
  if (certBytes === null) throw new Error(`LEAN_CERT_MISSING:${options.certRef}`)
  const cert = decodeProofCertV2Node(certBytes)
  const target = cert.target
  if (target.kind !== 'js-reducer') throw new Error('LEAN_CERT_TARGET_MISMATCH')

  // Stage A: Re-extract contractHash + bodyHash from the pinned source tree for `exportName`.
  const srcBytes = await readCasInPartition(options.cas, parseCasRef(options.srcRef), inputPartition)
  if (srcBytes === null) throw new Error(`LEAN_SRC_MISSING:${options.srcRef}`)
  const srcTree = decodeTreeNode(srcBytes)
  const fileRef = srcTree.entries[options.entryPath]
  if (fileRef === undefined) throw new Error(`LEAN_ENTRY_MISSING:${options.entryPath}`)
  const fileBytes = await readBlobInPartition(options.cas, parseCasRef(fileRef), inputPartition)
  if (fileBytes === null) throw new Error(`LEAN_ENTRY_BYTES_MISSING:${options.entryPath}`)
  const extracted = extractLemmaScriptArtifacts(new TextDecoder().decode(fileBytes), options.exportName)

  const bodyLeanBytes = await readBlobInPartition(options.cas, parseCasRef(target.bodyLeanRef), inputPartition)
  const exportBytes = await readBlobInPartition(options.cas, parseCasRef(cert.leanExportRef), inputPartition)

  // Store the immutable contract descriptor in CAS (never write private salted contracts to public CAS!).
  await options.cas.put(extracted.contractBytes, [], workPartition)

  const safeSymbol = options.exportName.replace(/[^A-Za-z0-9_]/gu, '_')
  const expectedNsPrefix = `Chronolog.Verified.${safeSymbol}.`

  let verdict: VerifyResultNode['verdict'] = 'proved'
  let reason: string | null
  let kernelDeclCount = 0
  let kernelAxioms: readonly string[] = []
  const policyError = policyMismatch(cert, required, allowedAxioms, options.expectedEnvHash)

  const badNamespaceThm = requiredTheorems.find(t => !t.startsWith(expectedNsPrefix))

  if (requiredTheorems.length === 0) {
    verdict = 'inconclusive'
    reason = 'no_required_theorems'
  } else if (badNamespaceThm !== undefined) {
    verdict = 'refuted'
    reason = `theorem_namespace_mismatch:expected=${expectedNsPrefix}*:got=${badNamespaceThm}`
  } else if (target.translatorRef !== LEMMASCRIPT_EXTRACTOR_REF) {
    verdict = 'refuted'
    reason = 'translator_ref_mismatch'
  } else if (target.exportName !== options.exportName) {
    verdict = 'refuted'
    reason = `export_name_mismatch:expected=${options.exportName}:got=${target.exportName}`
  } else if (extracted.contractHash !== options.expectedContractHash || cert.contractHash !== options.expectedContractHash) {
    verdict = 'refuted'
    reason = 'contract_hash_mismatch'
  } else if (bodyLeanBytes === null || new TextDecoder().decode(bodyLeanBytes) !== extracted.bodyLeanSource) {
    verdict = 'refuted'
    reason = 'body_lean_mismatch'
  } else if (target.srcRef !== options.srcRef && target.srcRef !== sourceCommitment) {
    // The same entry can appear in distinct trees, with different dependencies.
    verdict = 'refuted'
    reason = 'source_ref_mismatch'
  } else if (policyError !== null) {
    verdict = 'refuted'
    reason = policyError
  } else if (exportBytes === null) {
    verdict = 'inconclusive'
    reason = 'lean_export_missing'
  } else {
    const { verdict: kv } = await runNanodaKernelWasi({
      cas: options.cas,
      leanExportBytes: exportBytes,
      requiredTheorems: cert.theorems.map(t => t.name),
      requiredTheoremTypes: propositionMap(cert.theorems),
      environment: { hash: options.expectedEnvHash },
      allowedAxioms,
      partition: workPartition,
      ...(options.maxFuel === undefined ? {} : { maxFuel: options.maxFuel }),
      ...(options.maxMemoryBytes === undefined ? {} : { maxMemoryBytes: options.maxMemoryBytes }),
      ...(options.precompiledKernel === undefined ? {} : { precompiledKernel: options.precompiledKernel }),
    })
    kernelDeclCount = kv.declCount
    kernelAxioms = kv.axioms
    reason = kv.ok
      ? checkedMismatch(kv, cert, options.expectedEnvHash) ?? checkReducerBindings(exportBytes, {
        [`${expectedNsPrefix}contractHash`]: extracted.contractHash,
        [`${expectedNsPrefix}bodyHash`]: extracted.bodyHash,
      })
      : kv.reason ?? 'nanoda_typecheck_failed'
    if (reason !== null) verdict = 'refuted'
  }

  // A theorem name in a partial verdict establishes neither its proposition
  // nor the environment. Credit requires all commitments to have matched.
  const obligations: VerifyObligationResult[] = requiredTheorems.map(name => ({
    name, status: verdict === 'proved' ? 'proved' : verdict === 'refuted' ? 'failed' : 'inconclusive',
  }))

  const result: VerifyResultNode = {
    format: 'chronolog-verify-result/v1',
    engineRef: NANODA_VERIFIER_REF,
    kind: 'lean-cert',
    verdict,
    reason,
    bindingIdentity: options.bindingIdentity ?? null,
    targetRef: options.srcRef,
    specRef: extracted.contractRef,
    scope: {
      exportName: options.exportName,
      contractHash: options.expectedContractHash,
      certRef: options.certRef,
      translatorRef: target.translatorRef,
      ...(options.buildEngineRef === undefined ? {} : { buildEngineRef: options.buildEngineRef }),
      axioms: allowedAxioms,
      usedAxioms: [...kernelAxioms],
      declCount: kernelDeclCount,
      theorems: required,
      envHash: options.expectedEnvHash,
    },
    obligations,
    counterexampleRef: null,
  }
  return { result, cert }
}

/**
 * Build and store a `chronolog-proof-cert/v2` binding Stage A's body-derived Lean artifact to
 * REAL Lean 4 NDJSON export bytes (`lean4export` / `leanexport` 3.1.0 format) in CAS.
 */
export async function buildProofCertBundle(options: {
  readonly cas: ContentAddressedStore
  readonly srcRef: string
  readonly entrySource: string
  readonly exportName: string
  readonly leanExportBytes: Uint8Array | string
  readonly theorems: TheoremPins
  /** Exact axioms used by the export, distinct from the caller’s allowlist. */
  readonly axioms: readonly string[]
  readonly partition?: CasPartition
}): Promise<{
  readonly extracted: StageAExtractionResult
  readonly certRef: string
  readonly cert: ChronologProofCertV2Node
}> {
  const partition = options.partition ?? 'public'
  const extracted = extractLemmaScriptArtifacts(options.entrySource, options.exportName)
  const bodyBlob = await putBlobDag(options.cas, utf8(extracted.bodyLeanSource), partition)
  const exportRaw = typeof options.leanExportBytes === 'string' ? utf8(options.leanExportBytes) : options.leanExportBytes
  const exportBlob = await putBlobDag(options.cas, exportRaw, partition)
  const cert = assertValidProofCertV2Node({
    format: 'chronolog-proof-cert/v2',
    target: {
      kind: 'js-reducer',
      translatorRef: LEMMASCRIPT_EXTRACTOR_REF,
      srcRef: options.srcRef,
      exportName: options.exportName,
      bodyLeanRef: casRef(bodyBlob.hash),
    },
    contractHash: extracted.contractHash,
    leanExportRef: casRef(exportBlob.hash),
    axioms: options.axioms,
    theorems: options.theorems,
  })
  const stored = await putProofCertV2Node(options.cas, cert, partition)
  return { extracted, certRef: stored.ref, cert }
}

/**
 * Deterministic `DerivationRunner` for `lean-cert` (`NANODA_VERIFIER_REF`), executing the
 * real Rust `nanoda_lib` dependent-type Lean 4 kernel (`nanoda-lean4.wasm`) inside fuel-metered
 * `wasi-cas-v1` and supporting static precompiled `WebAssembly.Module` injection (`workerd`).
 */
export function createLeanCertDerivationRunner(options: {
  readonly precompiledKernel?: WebAssembly.Module
} = {}): DerivationRunner {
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
    const requiredTheorems = parseProofTheorems(params.theorems)
    const expectedEnvHash = params.envHash
    if (typeof expectedEnvHash !== 'string' || !/^[a-f0-9]{64}$/u.test(expectedEnvHash)) {
      throw new Error('LEAN_DRV_INVALID_ENV_HASH')
    }
    const allowedAxioms = params.axioms
    if (allowedAxioms !== undefined && (!Array.isArray(allowedAxioms) || !allowedAxioms.every(a => typeof a === 'string'))) {
      throw new Error('LEAN_DRV_INVALID_AXIOMS')
    }

    const srcSalted = isSaltedDerivationInput(srcInput)
    const certSalted = isSaltedDerivationInput(certInput)
    const contractInput = drv.inputs.find(i => i.name === 'contract')
    const contractSalted = contractInput !== undefined && isSaltedDerivationInput(contractInput)
    const anySalted = srcSalted || certSalted || contractSalted

    const sourceCommitment = srcSalted ? `salted:sha256-${srcInput.salted}` : undefined
    const { result } = await verifyOpenedCertificate({
      cas,
      certRef: inputs.cert,
      srcRef: inputs.src,
      entryPath,
      exportName,
      expectedContractHash,
      expectedEnvHash,
      requiredTheorems,
      ...(allowedAxioms === undefined ? {} : { allowedAxioms }),
      ...(typeof params.buildEngineRef === 'string' ? { buildEngineRef: params.buildEngineRef } : {}),
      bindingIdentity: typeof params.bindingIdentity === 'string' ? params.bindingIdentity : null,
      partition,
      inputPartition: anySalted ? 'any' : partition,
      salted: anySalted,
      maxFuel: drv.limits.maxFuel,
      maxMemoryBytes: drv.limits.maxMemoryBytes,
      ...(options.precompiledKernel === undefined ? {} : { precompiledKernel: options.precompiledKernel }),
    }, sourceCommitment)

    // When a separate `contract` input (public or salted) is supplied, verify its opened ref
    // matches `extracted.contractRef` so `specRef` pins the immutable contract (not the per-revision cert!)
    // and stays constant across contract-preserving source upgrades even under salted inputs!
    let finalVerdict = result.verdict
    let finalReason = result.reason
    if (contractInput !== undefined && inputs.contract !== result.specRef) {
      finalVerdict = 'refuted'
      finalReason = 'contract_ref_mismatch'
    }

    const publicTargetRef = sourceCommitment ?? result.targetRef
    const publicSpecRef = contractInput !== undefined && contractSalted
      ? `salted:sha256-${contractInput.salted}`
      : result.specRef
    const sanitizedScope = certSalted
      ? { ...result.scope, certRef: `salted:sha256-${certInput.salted}` }
      : result.scope
    const sanitized: VerifyResultNode = {
      ...result,
      verdict: finalVerdict,
      reason: finalReason,
      targetRef: publicTargetRef,
      specRef: publicSpecRef,
      scope: sanitizedScope,
      counterexampleRef: null,
    }
    const stored = await putVerifyResultNode(cas, sanitized, partition)
    return stored.ref
  }
}
