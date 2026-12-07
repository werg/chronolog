import { describe, expect, it } from 'vitest'
import { createSqliteCasDriver } from 'chronolog-db'
import { MemoryBytesStore } from '@chronolog/records'
import {
  DEFAULT_COST_SCHEDULE,
  createMlsLeafNode,
  createPqMlsCommit,
  verifyMlsCommitDeterministic,
  type FeePolicyHook,
  type UsageVector,
} from '@chronolog/kernel'
import { vInt, vString, type DatalogTuple } from '@chronolog/datalog'
import { createApplicationSession } from './runtime.js'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { FactIdSet } from './reconcile.js'
import { createLogIdentity, generateMlKemKeyPair, bytesToHex } from './index.js'

describe('Unified ApplicationSession + TopicKernel + Prolly + Datalog + Sovereign Fuel + PQ-MLS + Clean Fork', () => {
  it('clean-fork (clean: true) on live ApplicationSession + chronolog/sql + FTS5 erases deleted secret bytes from every child CAS node', async () => {
    const sqliteDriver = await createSqliteCasDriver()
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: {
        publicKey: device.identity.publicKey,
        wrapKey: device.wrapKey.publicKey,
        reader: true,
        writer: true,
        administrator: true,
      },
      privateLog: false,
      topics: { db: { module: 'chronolog/sql' } },
    })
    const session = await createApplicationSession({
      device,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
      sqliteDriver,
    })

    const SECRET_MARKER = 'SECRET_MARKER_CLEAN_FORK_998877_DO_NOT_LEAK'
    const RETAINED_MARKER = 'RETAINED_PUBLIC_ROW_112233'
    try {
      const migrate = await session.submit({
        visibility: 'public',
        updates: [{
          topic: 'db',
          input: {
            command: 'migrate',
            arguments: {
              statements: [
                'CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)',
                'CREATE VIRTUAL TABLE notes_fts USING fts5(body)',
              ],
            },
          },
        }],
      })
      expect((await migrate.materialized()).outcome).toBe('accepted')

      const insert = await session.submit({
        visibility: 'public',
        updates: [{
          topic: 'db',
          input: {
            command: 'exec',
            arguments: {
              statements: [
                { sql: 'INSERT INTO notes (id, body) VALUES (1, ?)', params: [SECRET_MARKER] },
                { sql: 'INSERT INTO notes (id, body) VALUES (2, ?)', params: [RETAINED_MARKER] },
                { sql: 'INSERT INTO notes_fts (body) VALUES (?)', params: [SECRET_MARKER] },
                { sql: 'INSERT INTO notes_fts (body) VALUES (?)', params: [RETAINED_MARKER] },
              ],
            },
          },
        }],
      })
      expect((await insert.materialized()).outcome).toBe('accepted')

      const del = await session.submit({
        visibility: 'public',
        updates: [{
          topic: 'db',
          input: {
            command: 'exec',
            arguments: {
              statements: [
                { sql: 'DELETE FROM notes WHERE id = 1' },
                { sql: 'DELETE FROM notes_fts WHERE body = ?', params: [SECRET_MARKER] },
              ],
            },
          },
        }],
      })
      expect((await del.materialized()).outcome).toBe('accepted')

      const cleanFork = await session.fork({ clean: true })
      const needle = Buffer.from(SECRET_MARKER, 'utf8')
      for (const node of cleanFork.casNodes) {
        expect(Buffer.from(node.bytes).includes(needle)).toBe(false)
      }

      const childDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
      const child = await createApplicationSession({
        device: childDevice,
        genesis: cleanFork.genesisBytes,
        casNodes: cleanFork.casNodes,
        sqliteDriver,
      })
      try {
        const rows = await child.query('db', { query: 'sql', arguments: { sql: 'SELECT id, body FROM notes ORDER BY id' } })
        expect((rows.value as { rows: unknown[][] }).rows).toEqual([[2, RETAINED_MARKER]])
        const fts = await child.query('db', { query: 'sql', arguments: { sql: 'SELECT body FROM notes_fts WHERE notes_fts MATCH ?', params: ['RETAINED_PUBLIC_ROW_112233'] } })
        expect((fts.value as { rows: unknown[][] }).rows).toEqual([[RETAINED_MARKER]])
      } finally {
        await child.close()
      }
    } finally {
      await session.close()
    }
  })

  it('tracks deterministic UsageVector and invokes sovereign FeePolicyHook through native FuelMeter jet without double-wrapping', async () => {
    const sqliteDriver = await createSqliteCasDriver()
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const charges: Array<{ totalFuel: number; accepted: boolean; usage: UsageVector }> = []
    const feePolicy: FeePolicyHook = {
      name: 'test-gas-meter',
      beforeCommand: ({ budget }) => ({ ok: true, effectiveBudget: budget, escrowToken: 'escrow-1' }),
      afterCommand: ({ state, accepted, usage, totalFuel }) => {
        charges.push({ totalFuel, accepted, usage })
        return { state, feeCharged: totalFuel, refunded: 0 }
      },
    }

    const created = await createLogGenesis({
      creator: {
        publicKey: device.identity.publicKey,
        wrapKey: device.wrapKey.publicKey,
        reader: true,
        writer: true,
        administrator: true,
      },
      privateLog: false,
      topics: { db: { module: 'chronolog/sql' } },
    })
    const session = await createApplicationSession({
      device,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
      sqliteDriver,
      costSchedule: DEFAULT_COST_SCHEDULE,
      feePolicy,
    })

    try {
      const op = await session.submit({
        visibility: 'public',
        updates: [{
          topic: 'db',
          input: {
            command: 'migrate',
            arguments: {
              statements: [
                'CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)',
              ],
            },
          },
        }],
      })
      const mat = await op.materialized()
      expect(mat.outcome).toBe('accepted')

      const usage = session.operationUsage(op.id)
      expect(usage).toBeDefined()
      expect(usage!.jsTicks).toBeGreaterThan(0)
      expect(usage!.pageWrites).toBeGreaterThan(0)
      expect(charges.some(c => c.accepted && c.totalFuel > 0)).toBe(true)
    } finally {
      await session.close()
    }
  })

  it('projects live topic state to hash-keyed Prolly views, runs Rust authority-jet presets, PQ-MLS groups, and O(1) FactIdSet summaries', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: {
        publicKey: device.identity.publicKey,
        wrapKey: device.wrapKey.publicKey,
        reader: true,
        writer: true,
        administrator: true,
      },
      privateLog: false,
      topics: { kv: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const session = await createApplicationSession({
      device,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
    })

    try {
      const op = await session.command('kv:merge', { values: { alice: 'admin', bob: 'writer', carol: 'reader' } })
      expect((await op.materialized()).outcome).toBe('accepted')

      // 1. Prolly lookup view + selective-disclosure inclusion & absence proofs
      const view = await session.projectTopicToProllyView('kv', { mode: 'hash-keyed' })
      const inc = await view.prove('entries')
      expect(inc.kind).toBe('inclusion')
      expect(view.verify(inc)).toBe(true)
      const abs = await view.prove('missing-key')
      expect(abs.kind).toBe('absence')
      expect(view.verify(abs)).toBe(true)

      // 2. Dolt-style 3-way row merge
      const merged = session.mergeTopicRowsThreeWay(
        { a: 1, b: 2 },
        { a: 10, b: 2 },
        { a: 1, b: 20, c: 30 },
      )
      expect(merged.conflicts).toHaveLength(0)
      expect(merged.merged.get('a')).toBe(10)
      expect(merged.merged.get('b')).toBe(20)
      expect(merged.merged.get('c')).toBe(30)

      // 3. Rust WASM authority jet (openAdmission preset)
      const baseFacts: Record<string, readonly DatalogTuple[]> = {
        config: [[vString('log_id'), vString(session.logId)]],
        open_role: [[vString('writer')]],
        open_join: [[vString('dev-1'), vString('writer'), vInt(1n), vString(session.logId)]],
      }
      const authRes = await session.evaluateAuthorityPreset('openAdmission', baseFacts)
      expect(authRes.query('can').some(t => t[0]?.kind === 'string' && t[0].value === 'dev-1' && t[1]?.kind === 'string' && t[1].value === 'write')).toBe(true)

      // 4. 2027-ready PQ-MLS group creation + commit + deterministic zero-RNG verify
      const aliceId = createLogIdentity({ accountId: 'alice' })
      const bobId = createLogIdentity({ accountId: 'bob' })
      const bobKem = generateMlKemKeyPair()
      const createdMls = await session.createPqMlsGroup({
        group: 'default',
        creatorIdentityKey: aliceId.publicKey,
        creatorSigningSeed: aliceId.signingSeed,
        creatorCredential: bytesToHex(aliceId.publicKey),
      })
      const bobLeaf = createMlsLeafNode({
        leafIndex: 1,
        identityKey: bobId.publicKey,
        signingSeed: bobId.signingSeed,
        encryptionKey: bobKem.publicKey,
        credential: bytesToHex(bobId.publicKey),
      })
      const { commit, nextState } = await createPqMlsCommit({
        state: createdMls.state,
        senderLeafIndex: 0,
        senderIdentityKey: aliceId.publicKey,
        senderSigningSeed: aliceId.signingSeed,
        proposals: [{ kind: 'add', leaf: bobLeaf }],
      })
      expect(verifyMlsCommitDeterministic(createdMls.state, commit).ok).toBe(true)
      expect(nextState.epoch).toBe(1)

      // 5. O(1) prefix-XOR FactIdSet range summary parity
      const set = new FactIdSet()
      for (let i = 0; i < 200; i++) {
        set.add(i.toString(16).padStart(64, '0'))
      }
      const all = set.summary('')
      expect(all.count).toBe(200)
      const sub = set.summary('0000000000000000')
      expect(sub.count).toBe(200)
      expect(sub.fp).toEqual(all.fp)
    } finally {
      await session.close()
    }
  })
})
