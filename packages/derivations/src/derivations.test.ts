import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'
import type { DerivationRecord } from '@chronolog/kernel'
import {
  CheckpointLadder,
  evaluateClaims,
  reconstructCleanForkDb,
  signClaim,
  verifyClaimSignature,
} from './derivations.js'

function makeIdentity(tag: string): { seed: Uint8Array; pub: Uint8Array; hex: string } {
  const seed = sha256Sync(utf8(`drv-seed:${tag}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}

function scanCasReachableForAscii(cas: ContentAddressedStore, root: string, needle: string): boolean {
  const needleBytes = utf8(needle)
  const visited = new Set<string>()
  const queue = [root]
  while (queue.length > 0) {
    const hash = queue.shift()!
    if (visited.has(hash)) continue
    visited.add(hash)
    const node = cas.getSync(hash, 'any')
    if (!node) continue
    if (Buffer.from(node.bytes).includes(Buffer.from(needleBytes))) return true
    for (const link of node.links) queue.push(link)
  }
  return false
}

describe('@chronolog/derivations unified claims, ladder, and clean-fork reconstruction', () => {
  it('evaluates M-of-N claims, replay verification, and sanctions dishonest claimers', () => {
    const idx1 = makeIdentity('idx1')
    const idx2 = makeIdentity('idx2')
    const evil = makeIdentity('evil')
    const drv: DerivationRecord = {
      v: 3,
      format: 'chronolog-drv/v3',
      kind: 'checkpoint',
      fnHash: bytesToHex(sha256Sync(utf8('fn:fold'))),
      inputs: { cut: bytesToHex(sha256Sync(utf8('cut:10'))) },
      params: {},
      limits: { maxFuel: 1_000_000 },
    }
    const goodRoot = bytesToHex(sha256Sync(utf8('state:good')))
    const badRoot = bytesToHex(sha256Sync(utf8('state:evil')))
    const c1 = signClaim({ derivation: drv, outputRoot: goodRoot, height: 10, signerPublicKey: idx1.pub, signingSeed: idx1.seed })
    const c2 = signClaim({ derivation: drv, outputRoot: goodRoot, height: 10, signerPublicKey: idx2.pub, signingSeed: idx2.seed })
    const cBad = signClaim({ derivation: drv, outputRoot: badRoot, height: 10, signerPublicKey: evil.pub, signingSeed: evil.seed })

    expect(verifyClaimSignature(c1)).toBe(true)

    const mOfN = evaluateClaims(drv, [c1, c2, cBad], {
      mode: 'm-of-n',
      threshold: 2,
      trustedSigners: new Set([idx1.hex, idx2.hex, evil.hex]),
    })
    expect(mOfN.accepted).toBe(true)
    expect(mOfN.outputRoot).toBe(goodRoot)

    const spot = evaluateClaims(
      drv,
      [c1, c2, cBad],
      { mode: 'spot-check', threshold: 2, trustedSigners: new Set([idx1.hex, idx2.hex, evil.hex]) },
      () => goodRoot,
    )
    expect(spot.sanctions).toHaveLength(1)
    expect(spot.sanctions[0]?.revokedSignerHex).toBe(evil.hex)
  })

  it('maintains a logarithmic checkpoint ladder', () => {
    const idx = makeIdentity('ladder')
    const drv: DerivationRecord = {
      v: 3,
      format: 'chronolog-drv/v3',
      kind: 'checkpoint',
      fnHash: bytesToHex(sha256Sync(utf8('fn:fold'))),
      inputs: {},
      params: {},
      limits: { maxFuel: 1000 },
    }
    const ladder = new CheckpointLadder()
    for (let h = 1; h <= 64; h++) {
      const root = bytesToHex(sha256Sync(utf8(`root:${h}`)))
      const claim = signClaim({ derivation: drv, outputRoot: root, height: h, signerPublicKey: idx.pub, signingSeed: idx.seed })
      ladder.add({ height: h, stateRoot: root, claim })
    }
    expect(ladder.list().length).toBeLessThan(15)
    expect(ladder.bestAtOrBefore(64)?.height).toBe(64)
    expect(ladder.bestAtOrBefore(40)?.height).toBeLessThanOrEqual(40)
    expect(ladder.bestAtOrBefore(40)?.height).toBeGreaterThanOrEqual(1)
  })

  it('clean-fork reconstruction strips deleted secrets from SQLite pages, FTS5 tables, and excluded tables', async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const SECRET_MARKER = 'TOP_SECRET_DELETED_TOKEN_987654321'
    const FTS_SECRET = 'FTS_SECRET_DELETED_TOKEN_123456789'
    const AUDIT_SECRET = 'PRIVATE_AUDIT_TABLE_SECRET_555555'

    const db = driver.openDb({
      dbRoot: null,
      cas,
      partition: 'public',
      readOnly: false,
      actor: 'alice',
      opId: 'op1',
      opTimeMs: 1n,
      onMissingCas: h => { throw new Error(`missing:${h}`) },
    })
    db.exec('CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT)')
    db.exec('CREATE VIRTUAL TABLE docs_fts USING fts5(body)')
    db.exec('CREATE TABLE audit_log (id INTEGER PRIMARY KEY, secret TEXT)')
    db.exec('INSERT INTO docs (id, body) VALUES (1, ?), (2, ?)', [SECRET_MARKER, 'public retained note'])
    db.exec('INSERT INTO docs_fts (body) VALUES (?), (?)', [FTS_SECRET, 'public searchable note'])
    db.exec('INSERT INTO audit_log (id, secret) VALUES (1, ?)', [AUDIT_SECRET])
    db.exec('DELETE FROM docs WHERE id = 1')
    db.exec('DELETE FROM docs_fts WHERE body = ?', [FTS_SECRET])
    const dirtyRoot = db.commit()

    // Confirm raw dirty SQLite-CAS pages STILL contain the deleted secret marker!
    expect(scanCasReachableForAscii(cas, dirtyRoot, SECRET_MARKER)).toBe(true)

    // Reconstruct a clean fork permitting only `docs` and `docs_fts` (excluding `audit_log`)
    const clean = reconstructCleanForkDb({
      driver,
      cas,
      sourceDbRoot: dirtyRoot,
      permittedTables: new Set(['docs', 'docs_fts']),
    })

    expect(clean.tablesReconstructed).toEqual(['docs', 'docs_fts'])
    expect(clean.rowsCopied).toBe(2)

    // Verify EVERY CAS object reachable from the clean fork has ZERO traces of any deleted/excluded secret!
    expect(scanCasReachableForAscii(cas, clean.cleanDbRoot, SECRET_MARKER)).toBe(false)
    expect(scanCasReachableForAscii(cas, clean.cleanDbRoot, FTS_SECRET)).toBe(false)
    expect(scanCasReachableForAscii(cas, clean.cleanDbRoot, AUDIT_SECRET)).toBe(false)
    // Verify retained public data IS intact and searchable via FTS5!
    const verifyDb = driver.openDb({
      dbRoot: clean.cleanDbRoot,
      cas,
      partition: 'public',
      readOnly: true,
      actor: 'bob',
      opId: 'op2',
      opTimeMs: 2n,
      onMissingCas: h => { throw new Error(`missing:${h}`) },
    })
    try {
      const docs = verifyDb.query('SELECT id, body FROM docs')
      expect(docs.rows).toEqual([[2, 'public retained note']])
      const fts = verifyDb.query("SELECT body FROM docs_fts WHERE docs_fts MATCH 'searchable'")
      expect(fts.rows).toEqual([['public searchable note']])
    } finally {
      verifyDb.close()
    }
  })
})
