/**
 * Browser profile storage: the IndexedDB databases one profile (device name) owns, persistent
 * storage state and requests, and the profile wipe. Passive: nothing here touches storage until
 * a function is called, so it is safe on the page and in Workers.
 */

const PROFILE_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/u

/** Identity store: signer, wrap keys, device binding (`BrowserMetadataStore`). */
export const PROFILE_METADATA_DATABASE_PREFIX = 'chronolog-metadata:'
/** Record store: journal, envelopes, evidence, keys and every CAS node (`IndexedDbBytesStore`). */
export const PROFILE_DATA_DATABASE_PREFIX = 'chronolog-data:'
/** Persisted `createLiveView` snapshots (`createIndexedDbSnapshotStorage`). */
export const PROFILE_VIEWS_DATABASE_PREFIX = 'chronolog-views:'

export function assertBrowserProfileId(profileId: string): void {
  if (typeof profileId !== 'string' || !PROFILE_NAME.test(profileId)) throw new Error('BROWSER_STORAGE_NAME_INVALID')
}

/** Every IndexedDB database a browser profile owns, in wipe order (keys last). */
export function browserProfileDatabases(profileId: string): readonly string[] {
  assertBrowserProfileId(profileId)
  return [PROFILE_VIEWS_DATABASE_PREFIX + profileId, PROFILE_DATA_DATABASE_PREFIX + profileId, PROFILE_METADATA_DATABASE_PREFIX + profileId]
}

interface StorageManagerLike { persist?: () => Promise<boolean>; persisted?: () => Promise<boolean> }
const storageManager = (): StorageManagerLike | undefined =>
  (globalThis as { navigator?: { storage?: StorageManagerLike } }).navigator?.storage

/**
 * Read whether this origin's storage is exempt from best-effort eviction. Never prompts and
 * never requests persistence.
 */
export async function persistentStorageState(): Promise<'persisted' | 'best-effort' | 'unsupported'> {
  const storage = storageManager()
  if (typeof storage?.persisted !== 'function') return 'unsupported'
  try { return await storage.persisted() ? 'persisted' : 'best-effort' } catch { return 'unsupported' }
}

/**
 * Ask the browser to keep this origin's storage (device keys, journal, CAS, view snapshots) out
 * of best-effort eviction. The browser may prompt. Call it only when it protects something real:
 * on app install, or the first time the device holds writes it could not deliver. Resolves true
 * when storage is (or already was) persisted, false when refused, null when unsupported. Never throws.
 */
export async function requestPersistentStorage(): Promise<boolean | null> {
  const storage = storageManager()
  if (typeof storage?.persist !== 'function') return null
  try {
    if (typeof storage.persisted === 'function' && await storage.persisted()) return true
    return await storage.persist()
  } catch {
    return false
  }
}

function deleteDatabase(name: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(name)
    request.onsuccess = () => { resolve() }
    request.onerror = () => { reject(request.error ?? new Error('BROWSER_PROFILE_WIPE_FAILED')) }
    // Chronolog connections close on `versionchange`, so `blocked` means a foreign connection
    // still holds the database open. The deletion stays queued and completes once it closes.
    request.onblocked = () => { reject(new Error('BROWSER_PROFILE_WIPE_BLOCKED')) }
  })
}

/** Removes `createViewStore` drafts and retained operation references of one profile. */
export interface ProfileViewStorage { readonly length: number; key(index: number): string | null; removeItem(key: string): void }

/**
 * Delete everything a browser profile keeps on this device: its device keys (identity store),
 * its record store (journal, envelopes, key-group keys, CAS, SQLite pages) and its persisted
 * live-view snapshots. Pass `viewStorage` (the storage given to `createViewStore`, usually
 * `localStorage`) to also drop the profile's drafts and retained operation references.
 *
 * Works with no session open. Open Chronolog connections to these databases (a session or live
 * view in any tab) close themselves on the deletion and fail afterwards, so close sessions and
 * live views first. Rejects `BROWSER_PROFILE_WIPE_BLOCKED` if a foreign connection keeps a
 * database open, and `BROWSER_STORAGE_BACKEND_UNSUPPORTED` without IndexedDB.
 */
export async function wipeBrowserProfile(profileId: string, options: { readonly viewStorage?: ProfileViewStorage } = {}): Promise<void> {
  const names = browserProfileDatabases(profileId)
  if (typeof indexedDB === 'undefined') throw new Error('BROWSER_STORAGE_BACKEND_UNSUPPORTED')
  if (options.viewStorage !== undefined) {
    const marker = `:${encodeURIComponent(profileId)}:`
    const doomed: string[] = []
    for (let index = 0; index < options.viewStorage.length; index++) {
      const key = options.viewStorage.key(index)
      // createViewStore keys: `chronolog:view:<applicationId>:<profileId>:...` (segments URI-encoded).
      if (key === null || !key.startsWith('chronolog:view:')) continue
      const rest = key.slice('chronolog:view:'.length), appEnd = rest.indexOf(':')
      if (appEnd >= 0 && rest.slice(appEnd).startsWith(marker)) doomed.push(key)
    }
    for (const key of doomed) options.viewStorage.removeItem(key)
  }
  for (const name of names) await deleteDatabase(name)
}

/** Async or sync string storage for persisted `createLiveView` snapshots. */
export interface LiveViewSnapshotStorage {
  getItem(key: string): string | null | Promise<string | null>
  setItem(key: string, value: string): void | Promise<void>
}

const SNAPSHOTS = 'snapshots'

/**
 * IndexedDB-backed live-view snapshot storage in the profile's `chronolog-views:<profileId>`
 * database (removed by `wipeBrowserProfile`). Opens lazily, keeps one connection and closes it
 * when another context deletes or upgrades the database. Rejects without IndexedDB.
 */
export function createIndexedDbSnapshotStorage(profileId: string): LiveViewSnapshotStorage {
  assertBrowserProfileId(profileId)
  let opening: Promise<IDBDatabase> | undefined
  const open = (): Promise<IDBDatabase> => {
    if (typeof indexedDB === 'undefined') return Promise.reject(new Error('BROWSER_STORAGE_BACKEND_UNSUPPORTED'))
    opening ??= new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open(PROFILE_VIEWS_DATABASE_PREFIX + profileId, 1)
      request.onupgradeneeded = () => { request.result.createObjectStore(SNAPSHOTS) }
      request.onerror = () => { reject(request.error ?? new Error('LIVE_VIEW_STORAGE_UNAVAILABLE')) }
      request.onblocked = () => { reject(new Error('LIVE_VIEW_STORAGE_BLOCKED')) }
      request.onsuccess = () => {
        const database = request.result
        database.onversionchange = () => { database.close(); opening = undefined }
        resolve(database)
      }
    })
    const current = opening
    current.catch(() => { if (opening === current) opening = undefined })
    return current
  }
  const run = async <T>(mode: IDBTransactionMode, step: (store: IDBObjectStore) => IDBRequest): Promise<T> => {
    const database = await open()
    return new Promise<T>((resolve, reject) => {
      const transaction = database.transaction(SNAPSHOTS, mode)
      const request = step(transaction.objectStore(SNAPSHOTS))
      transaction.oncomplete = () => { resolve(request.result as T) }
      transaction.onabort = () => { reject(transaction.error ?? new Error('LIVE_VIEW_STORAGE_ABORTED')) }
      transaction.onerror = () => { /* abort reports the terminal error */ }
    })
  }
  return {
    async getItem(key) {
      const value = await run<unknown>('readonly', store => store.get(key))
      return typeof value === 'string' ? value : null
    },
    async setItem(key, value) { await run<unknown>('readwrite', store => store.put(value, key)) },
  }
}
