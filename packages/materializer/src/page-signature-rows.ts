/**
 * Disclosed signatures for a page-fact batch (docs/VERIFIABLE_SHARING.md, Tier Z): the public half of
 * an authentication that leaves the ML-DSA-65 checks outside the zkVM. A batch's journal commits its
 * signature statement (`signatures`: the entries `tr ‖ µ ‖ SHAKE256(sig)` sorted, cut by the ML-DSA
 * circuit's canonical plan, one digest per chunk). Rows `(publicKey, µ, signature)` that rebuild
 * exactly those digests, each verifying natively, show every covered fact's signature verifies
 * without disclosing a payload. The ML-DSA circuit later replaces the native checks with proofs
 * over the same digests.
 */
import { bytesToHex, concatBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyBinding, mldsa65Representative, shake256x64, verifyMLDSA65Representative } from '@chronolog/crypto'
import { factSignatureCheck, type SignedFact } from '@chronolog/kernel'
import type { PageSequenceAuthentication } from './page-sequence-proof.js'
import type { FuelMeter } from './wasm-sandbox.js'

export interface PageSignatureRow {
  /** The author's ML-DSA-65 key, 1952 bytes hex. */
  readonly publicKey: string
  /** The message representative µ over `chronolog/fact/v1 ‖ payload`, or a batch root's message (64 bytes hex). */
  readonly mu: string
  /** The signature, 3309 bytes hex. */
  readonly signature: string
}
export type PageSignatureStatement = PageSequenceAuthentication['signatures']

/** The largest chunk of each shape the ML-DSA circuit proves (`chronolog_mldsa_plan::Caps`). */
export const PAGE_SIGNATURE_CAPS = {
  zk: { singleKey: 13, distinct: 3 },
  public: { singleKey: 16, distinct: 13 },
} as const
export interface PageSignatureChunk { readonly start: number; readonly len: number; readonly singleKey: boolean }

/**
 * The canonical cut (`chronolog_mldsa_plan::chunk_plan`): a run of two or more consecutive checks
 * under one key becomes single-key chunks of at most `singleKey`; other checks pack into
 * all-distinct chunks of at most `distinct`, which close at every run. A leftover single check of a
 * run is an ordinary one-check chunk.
 */
export function chunkPlan(trs: readonly Uint8Array[], caps: { readonly singleKey: number; readonly distinct: number }): PageSignatureChunk[] {
  const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i])
  const out: PageSignatureChunk[] = []
  let open: { start: number; len: number } | null = null
  const flush = () => { if (open !== null) { out.push({ start: open.start, len: open.len, singleKey: false }); open = null } }
  let i = 0
  while (i < trs.length) {
    let j = i + 1
    while (j < trs.length && same(trs[j]!, trs[i]!)) j++
    if (j - i === 1) {
      open ??= { start: i, len: 0 }
      open.len++
      if (open.len === caps.distinct) flush()
    } else {
      flush()
      for (let s = i; s < j;) {
        const len = Math.min(caps.singleKey, j - s)
        out.push({ start: s, len, singleKey: len > 1 })
        s += len
      }
    }
    i = j
  }
  flush()
  return out
}

const BATCH_DOMAIN = utf8('chronolog/mldsa65-batch/v1')
const compare = (a: Uint8Array, b: Uint8Array): number => {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i]! - b[i]!
  return 0
}

/** The statement these rows make under `caps`: sorted entries, the canonical plan, a digest per chunk. */
export function pageSignatureStatement(rows: readonly PageSignatureRow[], caps: 'zk' | 'public'): PageSignatureStatement {
  const entries = rows.map(r => concatBytes(mldsa65PublicKeyBinding(hexToBytes(r.publicKey)), hexToBytes(r.mu), shake256x64(hexToBytes(r.signature))))
  entries.sort(compare)
  const plan = chunkPlan(entries.map(e => e.subarray(0, 64)), PAGE_SIGNATURE_CAPS[caps])
  const digests = plan.map(c => {
    const n = new Uint8Array(4)
    new DataView(n.buffer).setUint32(0, c.len, true)
    return bytesToHex(shake256x64(BATCH_DOMAIN, n, new Uint8Array(2), ...entries.slice(c.start, c.start + c.len)))
  })
  return { caps, count: rows.length, chunks: plan.map(c => ({ len: c.len, singleKey: c.singleKey })), digests }
}

/**
 * The rows a discloser publishes for these facts (any order: the statement sorts). Facts of one
 * signed batch share their root's row, as the batch states their check once.
 */
export function pageSignatureRows(facts: readonly SignedFact[]): PageSignatureRow[] {
  const rows = new Map<string, PageSignatureRow>()
  for (const f of facts) {
    const check = factSignatureCheck(f)
    if (check === null) throw new Error('PAGE_SIGNATURE_INVALID')
    const row = { publicKey: bytesToHex(f.author), mu: bytesToHex(mldsa65Representative(f.author, check.message)), signature: bytesToHex(check.signature) }
    rows.set(`${row.mu}${row.signature}`, row)
  }
  return [...rows.values()]
}

const hex = (value: unknown, bytes: number): value is string => typeof value === 'string' && value.length === 2 * bytes && /^[0-9a-f]*$/u.test(value)

/** Copy and strictly bound untrusted rows before any hashing: at most 256, exact fields, no row twice. */
export function normalizePageSignatureRows(raw: unknown): readonly PageSignatureRow[] {
  if (!Array.isArray(raw) || raw.length > 256) throw new Error('PAGE_SIGNATURE_TABLE_INVALID')
  const seen = new Set<string>()
  return raw.map((v: unknown) => {
    if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new Error('PAGE_SIGNATURE_TABLE_INVALID')
    const r = v as Record<string, unknown>
    if (Object.keys(r).length !== 3 || !hex(r.publicKey, 1952) || !hex(r.mu, 64) || !hex(r.signature, 3309)) throw new Error('PAGE_SIGNATURE_TABLE_INVALID')
    const key = `${r.mu}${r.signature}`
    if (seen.has(key)) throw new Error('PAGE_SIGNATURE_TABLE_INVALID')
    seen.add(key)
    return { publicKey: r.publicKey, mu: r.mu, signature: r.signature }
  })
}

/**
 * Check disclosed rows against a batch's committed signature statement: exactly `count` rows that
 * rebuild its plan and digests, each signature verifying its µ (20 fuel per row, the reducer crypto
 * bridge's native-signature charge). The caller verifies the journal that committed `statement`.
 */
export function verifyPageSignatureRows(statement: PageSignatureStatement, rows: readonly PageSignatureRow[], fuel: FuelMeter): void {
  if (rows.length !== statement.count) throw new Error('PAGE_SIGNATURE_COVERAGE_MISMATCH')
  const rebuilt = pageSignatureStatement(rows, statement.caps)
  if (JSON.stringify(rebuilt.chunks) !== JSON.stringify(statement.chunks) || rebuilt.digests.length !== statement.digests.length ||
      rebuilt.digests.some((d, i) => d !== statement.digests[i])) throw new Error('PAGE_SIGNATURE_DIGEST_MISMATCH')
  for (const r of rows) {
    fuel.charge(20)
    if (!verifyMLDSA65Representative(hexToBytes(r.publicKey), hexToBytes(r.mu), hexToBytes(r.signature))) throw new Error('PAGE_SIGNATURE_INVALID')
  }
}
