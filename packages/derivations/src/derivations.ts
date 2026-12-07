import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import {
  computeDerivationHash,
  encodeKernelCbor,
  MLDSA65_PUBLIC_KEY_BYTES,
  MLDSA65_SIGNATURE_BYTES,
  type DerivationRecord,
} from '@chronolog/kernel'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'

export interface CleanForkSqliteHandle {
  query(sql: string, params?: readonly unknown[]): { readonly columns: readonly string[]; readonly rows: ReadonlyArray<readonly unknown[]> }
  exec(sql: string, params?: readonly unknown[]): unknown
  commit(): string | null
  close(): void
}

export interface CleanForkSqliteDriver {
  openDb(options: {
    readonly dbRoot: string | null
    readonly cas: ContentAddressedStore
    readonly partition: CasPartition
    readonly readOnly: boolean
    readonly actor: string
    readonly opId: string
    readonly opTimeMs: bigint
    readonly onMissingCas: (hash: string) => never
  }): CleanForkSqliteHandle
}

export interface ClaimAssertion {
  readonly v: 1
  readonly kind: 'claim'
  readonly derivationHash: string
  readonly outputRoot: string
  readonly height: number
  readonly signer: Uint8Array
  readonly signature: Uint8Array
}

export interface ChallengeAssertion {
  readonly v: 1
  readonly kind: 'challenge'
  readonly derivationHash: string
  readonly disputedClaimSigner: Uint8Array
  readonly claimedOutputRoot: string
  readonly expectedOutputRoot: string
  readonly stepIndex?: number
  readonly challenger: Uint8Array
  readonly signature: Uint8Array
}

export interface SanctionVerdict {
  readonly revokedSignerHex: string
  readonly derivationHash: string
  readonly reason: 'invalid_claim_output'
}

export type ClaimVerificationPolicy =
  | { readonly mode: 'replay' }
  | { readonly mode: 'm-of-n'; readonly threshold: number; readonly trustedSigners: ReadonlySet<string> }
  | { readonly mode: 'spot-check'; readonly trustedSigners: ReadonlySet<string>; readonly threshold: number }

const CLAIM_DOMAIN = utf8('chronolog/claim/v1')
const CHALLENGE_DOMAIN = utf8('chronolog/challenge/v1')

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

export function signClaim(params: {
  readonly derivation: DerivationRecord
  readonly outputRoot: string
  readonly height: number
  readonly signerPublicKey: Uint8Array
  readonly signingSeed: Uint8Array
}): ClaimAssertion {
  const derivationHash = computeDerivationHash(params.derivation)
  const payload = encodeKernelCbor({
    v: 1,
    kind: 'claim',
    derivationHash,
    outputRoot: params.outputRoot,
    height: params.height,
    signer: params.signerPublicKey,
  })
  const signature = signMLDSA65Sync(params.signingSeed, concatBytes(CLAIM_DOMAIN, payload))
  return {
    v: 1,
    kind: 'claim',
    derivationHash,
    outputRoot: params.outputRoot,
    height: params.height,
    signer: params.signerPublicKey,
    signature,
  }
}

export function verifyClaimSignature(claim: ClaimAssertion): boolean {
  if (claim.signer.length !== MLDSA65_PUBLIC_KEY_BYTES || claim.signature.length !== MLDSA65_SIGNATURE_BYTES) {
    return false
  }
  const payload = encodeKernelCbor({
    v: 1,
    kind: 'claim',
    derivationHash: claim.derivationHash,
    outputRoot: claim.outputRoot,
    height: claim.height,
    signer: claim.signer,
  })
  return verifyMLDSA65Sync(claim.signer, concatBytes(CLAIM_DOMAIN, payload), claim.signature)
}

export function signChallenge(params: {
  readonly derivationHash: string
  readonly disputedClaimSigner: Uint8Array
  readonly claimedOutputRoot: string
  readonly expectedOutputRoot: string
  readonly stepIndex?: number
  readonly challengerPublicKey: Uint8Array
  readonly signingSeed: Uint8Array
}): ChallengeAssertion {
  const payload = encodeKernelCbor({
    v: 1,
    kind: 'challenge',
    derivationHash: params.derivationHash,
    disputedClaimSigner: params.disputedClaimSigner,
    claimedOutputRoot: params.claimedOutputRoot,
    expectedOutputRoot: params.expectedOutputRoot,
    stepIndex: params.stepIndex ?? null,
    challenger: params.challengerPublicKey,
  })
  const signature = signMLDSA65Sync(params.signingSeed, concatBytes(CHALLENGE_DOMAIN, payload))
  return {
    v: 1,
    kind: 'challenge',
    derivationHash: params.derivationHash,
    disputedClaimSigner: params.disputedClaimSigner,
    claimedOutputRoot: params.claimedOutputRoot,
    expectedOutputRoot: params.expectedOutputRoot,
    ...(params.stepIndex !== undefined ? { stepIndex: params.stepIndex } : {}),
    challenger: params.challengerPublicKey,
    signature,
  }
}

export function evaluateClaims(
  derivation: DerivationRecord,
  claims: readonly ClaimAssertion[],
  policy: ClaimVerificationPolicy,
  replayFn?: (derivation: DerivationRecord) => string,
  sanctionedSigners: ReadonlySet<string> = new Set(),
): {
  readonly accepted: boolean
  readonly outputRoot: string | null
  readonly trustedClaimers: readonly string[]
  readonly sanctions: readonly SanctionVerdict[]
} {
  const drvHash = computeDerivationHash(derivation)
  const validClaims = claims.filter(c => {
    if (c.derivationHash !== drvHash) return false
    const pkHex = bytesToHex(c.signer)
    if (sanctionedSigners.has(pkHex)) return false
    return verifyClaimSignature(c)
  })

  if (policy.mode === 'replay') {
    if (!replayFn) throw new Error('REPLAY_POLICY_REQUIRES_REPLAY_FN')
    const expected = replayFn(derivation)
    const sanctions: SanctionVerdict[] = []
    const matchedSigners: string[] = []
    for (const c of validClaims) {
      const pkHex = bytesToHex(c.signer)
      if (c.outputRoot === expected) {
        matchedSigners.push(pkHex)
      } else {
        sanctions.push({ revokedSignerHex: pkHex, derivationHash: drvHash, reason: 'invalid_claim_output' })
      }
    }
    return { accepted: true, outputRoot: expected, trustedClaimers: matchedSigners, sanctions }
  }

  // M-of-N or spot-check policy
  const byOutput = new Map<string, Set<string>>()
  for (const c of validClaims) {
    const pkHex = bytesToHex(c.signer)
    if (!policy.trustedSigners.has(pkHex)) continue
    let set = byOutput.get(c.outputRoot)
    if (!set) {
      set = new Set<string>()
      byOutput.set(c.outputRoot, set)
    }
    set.add(pkHex)
  }

  let bestOutput: string | null = null
  let bestSigners: string[] = []
  for (const [root, signers] of byOutput.entries()) {
    if (signers.size >= policy.threshold && signers.size > bestSigners.length) {
      bestOutput = root
      bestSigners = [...signers].sort()
    }
  }

  const sanctions: SanctionVerdict[] = []
  if (policy.mode === 'spot-check' && replayFn && bestOutput !== null) {
    const expected = replayFn(derivation)
    for (const c of validClaims) {
      const pkHex = bytesToHex(c.signer)
      if (c.outputRoot !== expected) {
        sanctions.push({ revokedSignerHex: pkHex, derivationHash: drvHash, reason: 'invalid_claim_output' })
      }
    }
    if (expected !== bestOutput) {
      return { accepted: true, outputRoot: expected, trustedClaimers: [], sanctions }
    }
  }

  return {
    accepted: bestOutput !== null,
    outputRoot: bestOutput,
    trustedClaimers: bestSigners,
    sanctions,
  }
}

export interface LadderCheckpoint {
  readonly height: number
  readonly stateRoot: string
  readonly claim: ClaimAssertion
}

/**
 * Logarithmic checkpoint ladder (§11.3) so author-clock rewinds cost O(1) extra fetch.
 * Keeps the tip plus roughly one checkpoint per power-of-2 distance bucket behind tip.
 */
export class CheckpointLadder {
  readonly #entries = new Map<number, LadderCheckpoint>()

  add(entry: LadderCheckpoint): void {
    this.#entries.set(entry.height, entry)
    this.#compact()
  }

  list(): readonly LadderCheckpoint[] {
    return [...this.#entries.values()].sort((a, b) => a.height - b.height)
  }

  bestAtOrBefore(height: number): LadderCheckpoint | null {
    let best: LadderCheckpoint | null = null
    for (const entry of this.#entries.values()) {
      if (entry.height <= height && (best === null || entry.height > best.height)) {
        best = entry
      }
    }
    return best
  }

  #compact(): void {
    const sorted = this.list()
    if (sorted.length <= 4) return
    const tip = sorted[sorted.length - 1]!.height
    const keep = new Set<number>([sorted[0]!.height, tip])
    const buckets = new Map<number, number>()
    for (const entry of sorted) {
      const dist = tip - entry.height
      if (dist <= 2) {
        keep.add(entry.height)
        continue
      }
      const bucket = Math.floor(Math.log2(dist))
      const existing = buckets.get(bucket)
      if (existing === undefined || entry.height > existing) {
        buckets.set(bucket, entry.height)
      }
    }
    for (const h of buckets.values()) keep.add(h)
    for (const h of [...this.#entries.keys()]) {
      if (!keep.has(h)) this.#entries.delete(h)
    }
  }
}

export interface CleanForkReconstructionOptions {
  readonly driver: CleanForkSqliteDriver
  readonly cas: ContentAddressedStore
  readonly sourceDbRoot: string
  /** Optional target CAS store for clean-fork output (defaults to `cas`). */
  readonly targetCas?: ContentAddressedStore
  readonly sourcePartition?: CasPartition
  readonly targetPartition?: CasPartition
  /** Optional allowlist of tables/virtual tables to keep; omits disallowed or removed tables. */
  readonly permittedTables?: ReadonlySet<string>
  /** Optional CAS hash filter for content references reachable from reconstructed rows. */
  readonly permittedContentRefs?: ReadonlySet<string>
}

export interface CleanForkReconstructionResult {
  readonly cleanDbRoot: string
  readonly tablesReconstructed: readonly string[]
  readonly rowsCopied: number
  readonly permittedClosureRoots: readonly string[]
}

function quoteSqliteIdent(ident: string): string {
  return `"${ident.replaceAll('"', '""')}"`
}

/**
 * Disclosure-scoped clean-fork reconstruction derivation (§8.4).
 *
 * Re-encrypting existing SQLite-CAS pages leaks deleted secrets in freeblocks, unallocated
 * page space and FTS shadow tables. This derivation rebuilds ONLY permitted live schema,
 * rows and FTS indexes into a brand-new empty SQLite-CAS database, guaranteeing zero
 * residual deleted bytes in the child's reachable CAS closure.
 */
export function reconstructCleanForkDb(
  options: CleanForkReconstructionOptions,
): CleanForkReconstructionResult {
  const missingCas = (hash: string): never => {
    throw new Error(`CLEAN_FORK_MISSING_CAS:${hash}`)
  }

  // Step 1: Read schema and live visible rows from source DB, then close it before opening destination
  // (sqlite-cas Emscripten module tracks one active MerklePageFile at a time).
  const schemaEntries: Array<{ type: string; name: string; tblName: string; sql: string }> = []
  const tableSnapshots: Array<{
    readonly name: string
    readonly sql: string
    readonly columns: readonly string[]
    readonly rows: readonly (readonly { readonly value: unknown; readonly isBlob: boolean }[])[]
  }> = []
  const virtualTables = new Set<string>()
  const shadowTables = new Set<string>()

  const srcHandle = options.driver.openDb({
    dbRoot: options.sourceDbRoot,
    cas: options.cas,
    partition: options.sourcePartition ?? 'public',
    readOnly: true,
    actor: 'clean-fork',
    opId: 'clean-fork-read',
    opTimeMs: 0n,
    onMissingCas: missingCas,
  })
  try {
    const schemaRes = srcHandle.query(
      `SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY rowid ASC`,
    )
    for (const row of schemaRes.rows) {
      const type = typeof row[0] === 'string' ? row[0] : ''
      const name = typeof row[1] === 'string' ? row[1] : ''
      const tblName = typeof row[2] === 'string' ? row[2] : ''
      const sql = typeof row[3] === 'string' ? row[3] : ''
      schemaEntries.push({ type, name, tblName, sql })
      if (type === 'table' && /^CREATE\s+VIRTUAL\s+TABLE\b/iu.test(sql)) {
        virtualTables.add(name)
      }
    }

    // SQLite FTS5 / rtree / sqlite-vec shadow suffixes; never drop arbitrary user tables sharing a prefix.
    const SHADOW_SUFFIXES = ['_data', '_idx', '_content', '_docsize', '_config', '_rowid', '_node', '_parent', '_chunks', '_rowids', '_vector_chunks00', '_info']
    const isShadowOfVirtualTable = (tableName: string): boolean => {
      if (shadowTables.has(tableName)) return true
      for (const vt of virtualTables) {
        if (tableName !== vt && SHADOW_SUFFIXES.some(suffix => tableName === `${vt}${suffix}`)) return true
      }
      return false
    }

    const generatedColsOf = (createSql: string): Set<string> => {
      const out = new Set<string>()
      const open = createSql.indexOf('(')
      const close = createSql.lastIndexOf(')')
      if (open < 0 || close <= open) return out
      const body = createSql.slice(open + 1, close)
      for (const part of body.split(',')) {
        if (/\bGENERATED\s+ALWAYS\s+AS\b|\bAS\s*\(/iu.test(part)) {
          const m = /^\s*(?:"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|([A-Za-z_][A-Za-z0-9_]*))/u.exec(part)
          const col = m?.[1] ?? m?.[2] ?? m?.[3] ?? m?.[4]
          if (col) out.add(col.toLowerCase())
        }
      }
      return out
    }

    for (const entry of schemaEntries) {
      if (entry.type !== 'table') continue
      if (isShadowOfVirtualTable(entry.name)) continue
      if (options.permittedTables && !options.permittedTables.has(entry.name)) continue
      const generated = virtualTables.has(entry.name) ? new Set<string>() : generatedColsOf(entry.sql)
      const probe = srcHandle.query(`SELECT * FROM ${quoteSqliteIdent(entry.name)} LIMIT 0`)
      const writableCols: string[] = []
      for (const col of probe.columns) {
        if (!generated.has(col.toLowerCase())) writableCols.push(col)
      }
      let typedRows: { readonly value: unknown; readonly isBlob: boolean }[][] = []
      if (writableCols.length > 0) {
        const selectExprs = writableCols
          .map(col => `typeof(${quoteSqliteIdent(col)}), ${quoteSqliteIdent(col)}`)
          .join(', ')
        const data = srcHandle.query(`SELECT ${selectExprs} FROM ${quoteSqliteIdent(entry.name)}`)
        typedRows = data.rows.map(r => {
          const out: { readonly value: unknown; readonly isBlob: boolean }[] = []
          for (let i = 0; i < writableCols.length; i++) {
            out.push({
              isBlob: r[i * 2] === 'blob',
              value: r[i * 2 + 1]!,
            })
          }
          return out
        })
      }
      tableSnapshots.push({
        name: entry.name,
        sql: entry.sql,
        columns: writableCols,
        rows: typedRows,
      })
    }
  } finally {
    srcHandle.close()
  }

  // Step 2: Reconstruct ONLY permitted live schema + rows into a brand-new empty SQLite-CAS DB.
  const dstHandle = options.driver.openDb({
    dbRoot: null,
    cas: options.targetCas ?? options.cas,
    partition: options.targetPartition ?? options.sourcePartition ?? 'public',
    readOnly: false,
    actor: 'clean-fork',
    opId: 'clean-fork-write',
    opTimeMs: 0n,
    onMissingCas: missingCas,
  })
  try {
    const tablesReconstructed: string[] = []
    let rowsCopied = 0

    for (const snap of tableSnapshots) {
      dstHandle.exec(snap.sql)
      tablesReconstructed.push(snap.name)
      if (snap.columns.length > 0 && snap.rows.length > 0) {
        const colList = snap.columns.map(quoteSqliteIdent).join(', ')
        const plainPlaceholders = snap.columns.map(() => '?').join(', ')
        const plainInsertSql = `INSERT INTO ${quoteSqliteIdent(snap.name)} (${colList}) VALUES (${plainPlaceholders})`
        for (const r of snap.rows) {
          const hasBlob = r.some(cell => cell.isBlob)
          if (!hasBlob) {
            dstHandle.exec(plainInsertSql, r.map(cell => cell.value))
          } else {
            const valuesSql: string[] = []
            const params: unknown[] = []
            for (const cell of r) {
              if (cell.isBlob && typeof cell.value === 'string' && /^[0-9a-f]*$/iu.test(cell.value)) {
                valuesSql.push(`X'${cell.value}'`)
              } else {
                valuesSql.push('?')
                params.push(cell.value)
              }
            }
            dstHandle.exec(`INSERT INTO ${quoteSqliteIdent(snap.name)} (${colList}) VALUES (${valuesSql.join(', ')})`, params)
          }
          rowsCopied++
        }
      }
    }

    const reconstructedSet = new Set(tablesReconstructed)
    for (const entry of schemaEntries) {
      if (entry.type === 'index' || entry.type === 'trigger') {
        if (!reconstructedSet.has(entry.tblName)) continue
        dstHandle.exec(entry.sql)
      } else if (entry.type === 'view') {
        if (options.permittedTables && !options.permittedTables.has(entry.name)) continue
        dstHandle.exec(entry.sql)
      }
    }

    const cleanDbRoot = dstHandle.commit()
    if (!cleanDbRoot) {
      throw new Error('CLEAN_FORK_EMPTY_COMMIT')
    }

    const closure = new Set<string>([cleanDbRoot])
    if (options.permittedContentRefs) {
      for (const ref of options.permittedContentRefs) {
        closure.add(ref)
      }
    }

    return {
      cleanDbRoot,
      tablesReconstructed,
      rowsCopied,
      permittedClosureRoots: [...closure].sort(),
    }
  } finally {
    try {
      dstHandle.close()
    } catch {
      // ignore if already closed by commit/driver
    }
  }
}

export function computeCleanForkDerivationHash(
  sourceDbRoot: string,
  permittedTables: readonly string[],
): string {
  return bytesToHex(
    sha256Sync(
      encodeKernelCbor({
        v: 1,
        kind: 'clean-fork',
        sourceDbRoot,
        permittedTables: [...permittedTables].sort(),
      }),
    ),
  )
}
