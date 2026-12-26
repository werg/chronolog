import { NO_STEP, utf8 } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import {
  BACKUP_RESTORE_EQUIVOCATION_WARNING,
  IndexedDbStepJournal,
  MemoryStrictStepJournal,
  SeatKeyVault,
  StrictMemoryBytesStore,
  acquireSingleTabSeatLock,
  checkPersistentSeatStorage,
  createMemorySeatLockProvider,
  type StrictIdbDatabaseLike,
  type StrictIdbFactoryLike,
  type StrictIdbObjectStoreLike,
  type StrictIdbOpenRequestLike,
  type StrictIdbRequestLike,
  type StrictIdbTransactionLike,
} from './browser-seat.js'

const LOG = 'a'.repeat(64)
const DOMAIN = 'ledger'

/** Minimal synchronous-microtask mock IndexedDB factory that records transaction durability. */
function createMockIdbFactory(): {
  readonly factory: StrictIdbFactoryLike
  readonly durabilities: readonly (string | undefined)[]
  readonly clearAll: () => void
} {
  const databases = new Map<string, Map<string, Map<string, Uint8Array>>>()
  const durabilities: (string | undefined)[] = []

  const makeReq = <T>(run: () => T): StrictIdbRequestLike<T> => {
    const req: { result: T; error: Error | null; onsuccess: ((ev: unknown) => void) | null; onerror: ((ev: unknown) => void) | null } = {
      result: undefined as unknown as T, error: null, onsuccess: null, onerror: null,
    }
    queueMicrotask(() => {
      try {
        req.result = run()
        req.onsuccess?.({})
      } catch (e) {
        req.error = e instanceof Error ? e : new Error(String(e))
        req.onerror?.({})
      }
    })
    return req
  }

  const factory: StrictIdbFactoryLike = {
    open(name: string): StrictIdbOpenRequestLike {
      const req: {
        result: StrictIdbDatabaseLike
        error: Error | null
        onsuccess: ((ev: unknown) => void) | null
        onerror: ((ev: unknown) => void) | null
        onupgradeneeded: ((ev: unknown) => void) | null
        onblocked: ((ev: unknown) => void) | null
      } = {
        result: undefined as unknown as StrictIdbDatabaseLike,
        error: null,
        onsuccess: null,
        onerror: null,
        onupgradeneeded: null,
        onblocked: null,
      }
      queueMicrotask(() => {
        let stores = databases.get(name)
        const isNew = stores === undefined
        if (stores === undefined) {
          stores = new Map()
          databases.set(name, stores)
        }
        const dbStores = stores
        const db: StrictIdbDatabaseLike = {
          objectStoreNames: { contains: storeName => dbStores.has(storeName) },
          createObjectStore: storeName => { if (!dbStores.has(storeName)) dbStores.set(storeName, new Map()) },
          transaction(_storeNames, mode, options): StrictIdbTransactionLike {
            if (mode === 'readwrite') durabilities.push(options?.durability)
            let aborted = false
            const staged = new Map<string, Map<string, Uint8Array | null>>()
            const tx: StrictIdbTransactionLike = {
              error: null,
              oncomplete: null,
              onerror: null,
              onabort: null,
              abort() {
                if (aborted) return
                aborted = true
                queueMicrotask(() => { tx.onabort?.({}) })
              },
              objectStore(storeName: string): StrictIdbObjectStoreLike {
                const map = dbStores.get(storeName)!
                const changes = staged.get(storeName) ?? new Map<string, Uint8Array | null>()
                staged.set(storeName, changes)
                return {
                  get: key => makeReq(() => changes.has(key) ? changes.get(key) ?? undefined : map.get(key)),
                  put: (val, key) => makeReq(() => { changes.set(key, new Uint8Array(val)); return key }),
                  delete: key => makeReq(() => { changes.set(key, null); return undefined }),
                  getAllKeys: () => makeReq(() => [...map.keys()]),
                }
              },
            }
            if (mode === 'readwrite') {
              // Commit after pending microtasks finish their object-store ops
              setTimeout(() => {
                if (aborted) return
                for (const [storeName, changes] of staged) {
                  const map = dbStores.get(storeName)!
                  for (const [k, v] of changes) {
                    if (v === null) map.delete(k)
                    else map.set(k, v)
                  }
                }
                tx.oncomplete?.({})
              }, 0)
            }
            return tx
          },
          close() { /* noop */ },
        }
        req.result = db
        if (isNew) req.onupgradeneeded?.({})
        req.onsuccess?.({})
      })
      return req
    },
  }

  return { factory, durabilities, clearAll: () => { databases.clear() } }
}

describe('browser/worker committee seat primitives (NATIVE.md §3)', () => {
  it('persists votes with strict durability in IndexedDbStepJournal and co-locates SeatKeyVault', async () => {
    const idb = createMockIdbFactory()
    const vaultStore = new StrictMemoryBytesStore()
    const seedBytes = new Uint8Array(32).fill(7)
    const vault = await SeatKeyVault.openOrCreate({
      store: vaultStore,
      logId: LOG,
      domain: DOMAIN,
      randomBytes: () => seedBytes,
    })
    expect(vault.createdFresh).toBe(true)
    const sig = vault.sign(utf8('batch-1'))
    expect(vault.verify(utf8('batch-1'), sig)).toBe(true)

    const journal = await IndexedDbStepJournal.open({
      databaseName: 'test-seat',
      logId: LOG,
      signer: vault.publicKeyHex,
      owner: 'tab-1',
      indexedDB: idb.factory,
    })
    expect(journal.durability).toBe('strict')
    expect(journal.isOf(LOG, vault.publicKeyHex)).toBe(true)

    const id1 = '1'.repeat(64)
    const signed = await journal.sign({ domain: DOMAIN, kind: 'batch', step: NO_STEP, n: 1 }, () => ({ id: id1, bytes: utf8('cert-1') }))
    expect(signed.id).toBe(id1)
    // Repeating height 1 returns the exact previously signed bytes without invoking `make` again
    let calledAgain = false
    const again = await journal.sign({ domain: DOMAIN, kind: 'batch', step: NO_STEP, n: 1 }, () => { calledAgain = true; return { id: '2'.repeat(64), bytes: utf8('cert-2') } })
    expect(calledAgain).toBe(false)
    expect(again.id).toBe(id1)

    await journal.settled({ domain: DOMAIN, kind: 'batch', step: NO_STEP, n: 1 }, id1)
    expect(journal.strictWriteTransactions).toBeGreaterThanOrEqual(3)
    expect(idb.durabilities.length).toBeGreaterThanOrEqual(3)
    expect(idb.durabilities.every(d => d === 'strict')).toBe(true)
    journal.close()
  })

  it('MemoryStrictStepJournal enforces strict durability and fences stale owners', async () => {
    const store = new StrictMemoryBytesStore()
    const vault = await SeatKeyVault.openOrCreate({ store, logId: LOG, domain: DOMAIN, randomBytes: () => new Uint8Array(32).fill(9) })
    const j1 = await MemoryStrictStepJournal.open({ store, logId: LOG, signer: vault.publicKeyHex, owner: 'worker-1' })
    await j1.write([{ key: 'height', value: 1 }])
    expect(j1.strictWrites).toBeGreaterThanOrEqual(2)

    // Opening a second owner fences the first
    const j2 = await MemoryStrictStepJournal.open({ store, logId: LOG, signer: vault.publicKeyHex, owner: 'worker-2' })
    await expect(j1.write([{ key: 'height', value: 2 }])).rejects.toThrow('CONSENSUS_FENCED')
    expect(await j2.get<number>('height')).toBe(1)

    // Relaxed writes are refused on strict store
    await expect(store.put('k', utf8('v'), { durability: 'relaxed' })).rejects.toThrow('SEAT_STORAGE_STRICT_DURABILITY_REQUIRED')
  })

  it('destroys seat key cleanly on wipe and rejects reusing session/personal keys', async () => {
    const store = new StrictMemoryBytesStore()
    const v1 = await SeatKeyVault.openOrCreate({ store, logId: LOG, domain: DOMAIN, randomBytes: () => new Uint8Array(32).fill(11) })
    // Reopening from the same store keeps the same key
    const v1Again = await SeatKeyVault.openOrCreate({ store, logId: LOG, domain: DOMAIN })
    expect(v1Again.createdFresh).toBe(false)
    expect(v1Again.publicKeyHex).toBe(v1.publicKeyHex)

    // Reusing a forbidden session/personal key is refused
    await expect(SeatKeyVault.openOrCreate({
      store, logId: LOG, domain: DOMAIN, forbiddenPublicKeys: [v1.publicKeyHex],
    })).rejects.toThrow('SEAT_KEY_REUSED_WITH_SESSION')

    // Destroying the vault wipes the key so reopening mints a fresh seat key
    await v1.destroy()
    expect(v1.destroyed).toBe(true)
    expect(() => v1.sign(utf8('x'))).toThrow('SEAT_KEY_VAULT_DESTROYED')

    const v2 = await SeatKeyVault.openOrCreate({ store, logId: LOG, domain: DOMAIN, randomBytes: () => new Uint8Array(32).fill(12) })
    expect(v2.createdFresh).toBe(true)
    expect(v2.publicKeyHex).not.toBe(v1.publicKeyHex)
  })

  it('enforces single-tab exclusive seat locks via acquireSingleTabSeatLock', async () => {
    const locks = createMemorySeatLockProvider()
    const first = await acquireSingleTabSeatLock({ logId: LOG, domain: DOMAIN, locks })
    expect(first.acquired).toBe(true)
    if (!first.acquired) throw new Error('expected lock')
    expect(first.held()).toBe(true)

    // Second tab fails closed while first tab holds the seat lock
    const second = await acquireSingleTabSeatLock({ logId: LOG, domain: DOMAIN, locks })
    expect(second.acquired).toBe(false)
    if (!second.acquired) expect(second.reason).toBe('already-held')

    // After first tab releases, second tab can acquire
    await first.release()
    expect(first.held()).toBe(false)
    const third = await acquireSingleTabSeatLock({ logId: LOG, domain: DOMAIN, locks })
    expect(third.acquired).toBe(true)
    if (third.acquired) await third.release()

    // Missing lock provider fails closed as unsupported
    const unsupported = await acquireSingleTabSeatLock({ logId: LOG, domain: DOMAIN, locks: null })
    expect(unsupported.acquired).toBe(false)
    if (!unsupported.acquired) expect(unsupported.reason).toBe('unsupported')
  })

  it('reports persistent storage state and always emits the backup-restore equivocation warning', async () => {
    const granted = await checkPersistentSeatStorage({
      storage: { persisted: async () => false, persist: async () => true, estimate: async () => ({ usage: 1024, quota: 100_000 }) },
    })
    expect(granted.state).toBe('persisted')
    expect(granted.persisted).toBe(true)
    expect(granted.warnings).toEqual(['BACKUP_RESTORE_EQUIVOCATION_RISK'])
    expect(granted.backupWarning).toBe(BACKUP_RESTORE_EQUIVOCATION_WARNING)
    expect(granted.usageBytes).toBe(1024)

    const refused = await checkPersistentSeatStorage({
      storage: { persisted: async () => false, persist: async () => false },
    })
    expect(refused.state).toBe('best-effort')
    expect(refused.persisted).toBe(false)
    expect(refused.warnings).toEqual(['STORAGE_NOT_PERSISTED', 'BACKUP_RESTORE_EQUIVOCATION_RISK'])

    const missing = await checkPersistentSeatStorage({ storage: null })
    expect(missing.state).toBe('unsupported')
    expect(missing.warnings).toEqual(['STORAGE_API_UNSUPPORTED', 'BACKUP_RESTORE_EQUIVOCATION_RISK'])
  })
})
