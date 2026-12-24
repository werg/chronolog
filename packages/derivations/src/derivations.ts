import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { computeDerivationHash, type DerivationRecord, type EntryStatement, type LogEntry, type UnifiedDerivationInputSalted } from '@chronolog/kernel'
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

export interface SanctionVerdict {
  readonly revokedSignerHex: string
  readonly derivationHash: string
  readonly reason: 'invalid_claim_output'
}

export type ClaimVerificationPolicy =
  | { readonly mode: 'replay' }
  | { readonly mode: 'm-of-n'; readonly threshold: number; readonly trustedSigners: ReadonlySet<string> }
  | { readonly mode: 'spot-check'; readonly trustedSigners: ReadonlySet<string>; readonly threshold: number }

// ---------------------------------------------------------------------------
// Claims and challenges, each a note in an entry (`note/n`)
// ---------------------------------------------------------------------------

export type ClaimKind = 'build' | 'publication' | 'execution'

/** What ran (or was built) and what came out. */
export interface Claim {
  readonly kind: ClaimKind
  readonly derivationHash: string
  readonly outputRoot: string
  readonly runtime?: string | null
  readonly context?: unknown
}
export interface Challenge {
  readonly derivationHash: string
  /** The entry with the claim it disputes. */
  readonly entry: string
  readonly claimedOutputRoot: string
  readonly expectedOutputRoot: string
}
/** Which entry says it, and whose: the author's id. */
export interface Said { readonly entryId: string; readonly signerHex: string }
export type SaidClaim = Required<Claim> & Said

export const claimNote = ({ kind, derivationHash, outputRoot, runtime = null, context = null }: Claim): EntryStatement =>
  ({ relation: 'claim', value: { kind, derivationHash, outputRoot, runtime, context } })
export const challengeNote = ({ derivationHash, entry, claimedOutputRoot, expectedOutputRoot }: Challenge): EntryStatement =>
  ({ relation: 'challenge', value: { derivationHash, entry: hexToBytes(entry), claimedOutputRoot, expectedOutputRoot } })

const CLAIM_KINDS: ReadonlySet<unknown> = new Set<ClaimKind>(['build', 'publication', 'execution'])

/**
 * Canonical claim reference: a lowercase SHA-256 digest, bare (derivation hashes) or as a `cas:sha256-<digest>` CAS ref (package builds). Anything else
 * (wrong length, uppercase, other algorithms, free text) is not a root a verifier can compare.
 */
const CLAIM_REF_RE = /^(?:cas:sha256-)?[0-9a-f]{64}$/u
const isClaimRef = (value: unknown): value is string => typeof value === 'string' && CLAIM_REF_RE.test(value)
const textOr = (value: unknown): string | null => typeof value === 'string' ? value : null

function notesOf<T>(entry: LogEntry, relation: string, read: (value: Record<string, unknown>) => T | null): readonly (T & Said)[] {
  return entry.notes.flatMap(note => {
    if (note.relation !== relation || note.value === null || typeof note.value !== 'object') return []
    const said = read(note.value as Record<string, unknown>)
    return said === null ? [] : [{ ...said, entryId: entry.id, signerHex: entry.by }]
  })
}

/** The well-formed claims in an entry. One whose references are not canonical (`isClaimRef`) is left out. The entry's signature was checked before a log took it. */
export const claimsIn = (entry: LogEntry): readonly SaidClaim[] => notesOf(entry, 'claim', ({ kind, derivationHash, outputRoot, runtime, context }) =>
  CLAIM_KINDS.has(kind) && isClaimRef(derivationHash) && isClaimRef(outputRoot) ? { kind: kind as ClaimKind, derivationHash, outputRoot, runtime: textOr(runtime), context: context ?? null } : null)

export const challengesIn = (entry: LogEntry): readonly (Challenge & Said)[] => notesOf(entry, 'challenge', ({ derivationHash, entry: of, claimedOutputRoot, expectedOutputRoot }) =>
  isClaimRef(derivationHash) && of instanceof Uint8Array && of.length === 32 && isClaimRef(claimedOutputRoot) && isClaimRef(expectedOutputRoot)
    ? { derivationHash, entry: bytesToHex(of), claimedOutputRoot, expectedOutputRoot } : null)

export interface EvaluateClaimsResult {
  readonly accepted: boolean
  /** Explicitly separates independent replay verification from configured quorum trust. */
  readonly basis: 'replay' | 'quorum-trust' | 'none'
  readonly ambiguous: boolean
  readonly outputRoot: string | null
  readonly trustedClaimers: readonly string[]
  /**
   * Signers who signed two different `outputRoot`s for this same derivation. Their claims count
   * for nothing (no quorum vote, no trusted claimer, no stale-tie advantage): a signer that
   * contradicts itself vouches for neither output. Reported so callers can act on the evidence.
   */
  readonly equivocators: readonly string[]
  /** Claims validly signed against a different derivationHash (e.g. pre-reordering revision); NEVER sanctioned as fraud. */
  readonly staleClaims: readonly SaidClaim[]
  readonly sanctions: readonly SanctionVerdict[]
}

/**
 * What the claims in a log's entries say about a derivation.
 * - Separates stale claims (different `derivationHash` after history reordering) from actual fraud.
 * - Rejects ambiguous quorum ties (`ambiguous: true`) instead of choosing by encounter order.
 * - Reports explicit verification `basis` (`'replay'` vs `'quorum-trust'` vs `'none'`).
 * - Drops every claim of a signer that equivocates (two outputs for one derivation) and reports it.
 * - Throws `CLAIM_POLICY_THRESHOLD_INVALID` for a quorum threshold that is not an integer >= 1.
 */
export function evaluateClaims(
  derivation: DerivationRecord,
  entries: readonly LogEntry[],
  policy: ClaimVerificationPolicy,
  replayFn?: (derivation: DerivationRecord) => string,
  sanctionedSigners: ReadonlySet<string> = new Set(),
): EvaluateClaimsResult {
  if (policy.mode !== 'replay' && !(Number.isSafeInteger(policy.threshold) && policy.threshold >= 1)) {
    throw new Error('CLAIM_POLICY_THRESHOLD_INVALID')
  }
  const drvHash = computeDerivationHash(derivation)
  const allMatching: SaidClaim[] = []
  const staleClaims: SaidClaim[] = []

  for (const entry of entries) {
    for (const c of claimsIn(entry)) {
      if (sanctionedSigners.has(c.signerHex)) continue
      if (c.derivationHash === drvHash) allMatching.push(c)
      else staleClaims.push(c)
    }
  }

  // A signer that claims two different outputs for one derivation contradicts itself.
  const outputsBySigner = new Map<string, Set<string>>()
  for (const c of allMatching) {
    let outputs = outputsBySigner.get(c.signerHex)
    if (!outputs) {
      outputs = new Set<string>()
      outputsBySigner.set(c.signerHex, outputs)
    }
    outputs.add(c.outputRoot)
  }
  const equivocatorSet = new Set<string>()
  for (const [signer, outputs] of outputsBySigner) if (outputs.size > 1) equivocatorSet.add(signer)
  const equivocators = [...equivocatorSet].sort()
  const matchingClaims = allMatching.filter(c => !equivocatorSet.has(c.signerHex))

  if (policy.mode === 'replay') {
    if (!replayFn) throw new Error('REPLAY_POLICY_REQUIRES_REPLAY_FN')
    const expected = replayFn(derivation)
    const sanctions: SanctionVerdict[] = []
    const matchedSigners = new Set<string>()
    // Replay proves fraud even for an equivocating signer, but its correct claim never counts.
    for (const c of allMatching) {
      if (c.outputRoot === expected) {
        if (!equivocatorSet.has(c.signerHex)) matchedSigners.add(c.signerHex)
      } else {
        sanctions.push({ revokedSignerHex: c.signerHex, derivationHash: drvHash, reason: 'invalid_claim_output' })
      }
    }
    return {
      accepted: true,
      basis: 'replay',
      ambiguous: false,
      outputRoot: expected,
      trustedClaimers: [...matchedSigners].sort(),
      equivocators,
      staleClaims,
      sanctions,
    }
  }

  // M-of-N or spot-check quorum trust
  const byOutput = new Map<string, Set<string>>()
  for (const c of matchingClaims) {
    if (!policy.trustedSigners.has(c.signerHex)) continue
    let set = byOutput.get(c.outputRoot)
    if (!set) {
      set = new Set<string>()
      byOutput.set(c.outputRoot, set)
    }
    set.add(c.signerHex)
  }

  const qualifying = [...byOutput.entries()]
    .filter(([, signers]) => signers.size >= policy.threshold)
    .sort((a, b) => b[1].size - a[1].size || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))

  const hasAmbiguousTie =
    qualifying.length >= 2 && qualifying[0]![1].size === qualifying[1]![1].size

  const sanctions: SanctionVerdict[] = []
  if (policy.mode === 'spot-check' && replayFn && qualifying.length > 0) {
    const expected = replayFn(derivation)
    const matched = new Set<string>()
    for (const c of allMatching) {
      if (c.outputRoot === expected) {
        if (policy.trustedSigners.has(c.signerHex) && !equivocatorSet.has(c.signerHex)) matched.add(c.signerHex)
      } else {
        sanctions.push({ revokedSignerHex: c.signerHex, derivationHash: drvHash, reason: 'invalid_claim_output' })
      }
    }
    return {
      accepted: true,
      basis: 'replay',
      ambiguous: false,
      outputRoot: expected,
      trustedClaimers: [...matched].sort(),
      equivocators,
      staleClaims,
      sanctions,
    }
  }

  if (qualifying.length === 0 || hasAmbiguousTie) {
    return {
      accepted: false,
      basis: 'none',
      ambiguous: hasAmbiguousTie,
      outputRoot: null,
      trustedClaimers: [],
      equivocators,
      staleClaims,
      sanctions,
    }
  }

  const [bestOutput, bestSigners] = qualifying[0]!
  return {
    accepted: true,
    basis: 'quorum-trust',
    ambiguous: false,
    outputRoot: bestOutput,
    trustedClaimers: [...bestSigners].sort(),
    equivocators,
    staleClaims,
    sanctions,
  }
}

/**
 * Enumerate every CAS hash that must be retained for permanent challengeability of a
 * `chronolog-drv/v2` derivation — including both public links (`fn`, public `inputs`) and
 * opened private `DerivationSaltedInput` hashes (which are NOT ordinary public CAS links).
 */
export function collectDerivationRetentionPins(
  derivation: DerivationRecord,
  openSaltedInput?: (input: UnifiedDerivationInputSalted) => string | null,
): {
  readonly publicRefs: readonly string[]
  readonly privateRefs: readonly string[]
  readonly unresolvedSalted: readonly string[]
} {
  const publicRefs = new Set<string>([derivation.fn])
  const privateRefs = new Set<string>()
  const unresolvedSalted: string[] = []
  for (const input of derivation.inputs) {
    if ('ref' in input) {
      publicRefs.add(input.ref)
    } else {
      const opened = openSaltedInput?.(input) ?? null
      if (opened !== null) privateRefs.add(opened)
      else unresolvedSalted.push(input.name)
    }
  }
  return {
    publicRefs: [...publicRefs].sort(),
    privateRefs: [...privateRefs].sort(),
    unresolvedSalted: unresolvedSalted.sort(),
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

/** What a claim of a private domain names beside its run (`context.sealed`): the hashes of the copies that its readers can open. */
export type SealedClaim = readonly [output: string, reads: string]
/** The two hashes a claim of a private domain names beside its run, or none if it says something else. */
export function sealedClaim(value: unknown): SealedClaim | undefined {
  return Array.isArray(value) && value.length === 2 && value.every(at => typeof at === 'string' && /^[0-9a-f]{64}$/u.test(at)) ? value as unknown as SealedClaim : undefined
}
