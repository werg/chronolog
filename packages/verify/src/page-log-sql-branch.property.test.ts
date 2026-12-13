import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession, LogService, LogSession, createLog, createLogIdentity, notaryPolicy } from '@chronolog/peer-session'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/**
 * Layer 3: merge equivalence of page-log SQL branches. Whatever statements a branch runs (some
 * refused by the program: duplicate keys, a missing table), merging it while its topic did not
 * move leaves the topic exactly where the branch is (the same database root, so the same rows),
 * on the writing device and on another replica; and a branch never changes the log by itself.
 * Once the topic moved, the topic-guarded merge is refused whole and the log stays as it was.
 */
type Stmt =
  | { readonly kind: 'insert'; readonly id: number; readonly qty: number }
  | { readonly kind: 'update'; readonly id: number; readonly qty: number }
  | { readonly kind: 'delete'; readonly id: number }
  | { readonly kind: 'bad' }

const stmtArb: fc.Arbitrary<Stmt> = fc.oneof(
  { weight: 3, arbitrary: fc.record({ kind: fc.constant('insert' as const), id: fc.integer({ min: 1, max: 5 }), qty: fc.nat(99) }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant('update' as const), id: fc.integer({ min: 1, max: 5 }), qty: fc.nat(99) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('delete' as const), id: fc.integer({ min: 1, max: 5 }) }) },
  { weight: 1, arbitrary: fc.constant({ kind: 'bad' as const }) },
)

const toSql = (s: Stmt): [string, (string | number)[]] => {
  switch (s.kind) {
    case 'insert': return ['INSERT INTO stock(id, qty) VALUES (?, ?)', [s.id, s.qty]]
    case 'update': return ['UPDATE stock SET qty = ? WHERE id = ?', [s.qty, s.id]]
    case 'delete': return ['DELETE FROM stock WHERE id = ?', [s.id]]
    case 'bad': return ['INSERT INTO missing VALUES (1)', []]
  }
}

async function sqlLog() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  // The service signs the anchors (both devices are the owner's): writes are final SLACK_MS after
  // their author time
  const genesis = await createLog(host, {
    creator: owner,
    settlement: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['db'] }],
  })
  const store = new MemoryBytesStore()
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
    modules: { cas: new ContentAddressedStore({ store }), sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const imports = await seedStandardModules(new ContentAddressedStore({ store }))
  expect((await setup.bindTopic({ domain: 'app', topic: 'db', module: imports['chronolog/sql']!, imports })).ok).toBe(true)
  const open = async () => {
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    return app
  }
  const a = await open()
  const migrate = await a.write('db', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE stock (id INTEGER PRIMARY KEY, qty INTEGER NOT NULL)'] } })
  expect(await migrate.finalized()).toMatchObject({ outcome: 'accepted' })
  return { a, open }
}

const rowsOf = async (app: LogApplicationSession) =>
  (await app.query<{ rows: unknown[][] }>('db', { query: 'sql', arguments: { sql: 'SELECT id, qty FROM stock ORDER BY id' } })).rows
const rootOf = (app: LogApplicationSession) => app.topic<{ dbRoot: string | null }>('db')!.dbRoot

describe('page-log SQL branches merge into exactly the branch', () => {
  it('a merged branch is the branch: same root and rows on every replica; a moved topic refuses it', async () => {
    const { a, open } = await sqlLog()
    const b = await open()
    await fc.assert(
      fc.asyncProperty(fc.array(stmtArb, { minLength: 1, maxLength: 6 }), fc.boolean(), async (stmts, moveFirst) => {
        await b.sync()
        const before = rootOf(a)
        const beforeRows = await rowsOf(a)
        const branch = await a.forkSql('db')
        for (const s of stmts) {
          const [sql, params] = toSql(s)
          await branch.exec(sql, params).catch((err: { code?: string }) => expect(err.code).toBe('SQL_BRANCH_REFUSED'))
        }
        // The branch never changed the log
        expect(rootOf(a)).toBe(before)
        expect(await rowsOf(a)).toEqual(beforeRows)
        if (branch.statements.length === 0) return
        const branchRows = (await branch.query('SELECT id, qty FROM stock ORDER BY id')).rows
        if (moveFirst) {
          // Another device moves the topic first: the merge is refused, the log keeps that write only
          const moved = await b.write('db', 'exec', { command: 'exec', arguments: { statements: [{ sql: 'INSERT OR REPLACE INTO stock(id, qty) VALUES (100, 1)', params: [] }] } })
          expect(await moved.finalized()).toMatchObject({ outcome: 'accepted' })
          await a.sync()
          const kept = rootOf(a)
          expect(await (await branch.merge()).finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'ASSUMPTION_FAILED:db' })
          expect(rootOf(a)).toBe(kept)
          return
        }
        expect(await (await branch.merge()).finalized()).toMatchObject({ outcome: 'accepted' })
        expect(rootOf(a)).toBe(branch.root)
        expect(await rowsOf(a)).toEqual(branchRows)
        await b.sync()
        expect(rootOf(b)).toBe(branch.root)
        branch.close()
      }),
      { numRuns: 8 },
    )
    await a.close()
    await b.close()
  }, 300_000)
})
