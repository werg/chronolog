/// <reference lib="dom" />
/** Where a page keeps something on this device: which app somebody chose, what they ask of any, and what they sent (`sent.ts`). The Guard's Worker alone reads and writes it, and an app's Worker, which has no origin, can't open it. */
export interface Kept {
  get(key: string): Promise<string | null>
  set(key: string, value: string | null): Promise<void>
  /** Puts it behind all that is under this name, and gives its key. Pages that do so at once don't get the same place. */
  add(under: string, value: string): Promise<string>
  /** The last ones that were added under this name, the newest first. */
  last(under: string, most: number): Promise<readonly (readonly [key: string, value: string])[]>
}
/** The key after this one, in the order that texts have. */
const after = (under: string, last: string | undefined): string => `${under}${String(last === undefined ? 0 : Number(last.slice(under.length)) + 1).padStart(12, '0')}`

/** For as long as whoever made it lives. */
export function keptInMemory(all = new Map<string, string>()): Kept {
  const keys = (under: string) => [...all.keys()].filter(key => key.startsWith(under)).sort().reverse()
  return {
    get: async key => all.get(key) ?? null,
    set: async (key, value) => { if (value === null) all.delete(key); else all.set(key, value) },
    async add(under, value) { const key = after(under, keys(under)[0]); all.set(key, value); return key },
    last: async (under, most) => keys(under).slice(0, most).map(key => [key, all.get(key)!]),
  }
}

/** `before`: what stands before each key there, where others keep something too. */
function keptIn(dbName: string, storeName: string, before = ''): Kept {
  let opening: Promise<IDBDatabase> | undefined
  const open = (): Promise<IDBDatabase> => {
    opening ??= new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open(dbName, 1)
      request.onupgradeneeded = () => {
        if (!request.result.objectStoreNames.contains(storeName)) request.result.createObjectStore(storeName)
      }
      request.onerror = () => { reject(request.error ?? new Error('UI_STORAGE_UNAVAILABLE')) }
      request.onblocked = () => { reject(new Error('UI_STORAGE_BLOCKED')) }
      request.onsuccess = () => {
        const db = request.result
        db.onversionchange = () => { db.close(); opening = undefined }
        resolve(db)
      }
    })
    const current = opening
    current.catch(() => { if (opening === current) opening = undefined })
    return current
  }
  const run = async <T>(mode: IDBTransactionMode, does: (at: IDBObjectStore) => { readonly result: T }): Promise<T> => {
    const db = await open()
    return new Promise<T>((resolve, reject) => {
      const tx = db.transaction(storeName, mode)
      const request = does(tx.objectStore(storeName))
      tx.oncomplete = () => { resolve(request.result) }
      tx.onabort = () => { reject(tx.error ?? new Error('UI_STORAGE_ABORTED')) }
      tx.onerror = () => { /* abort reports the terminal error */ }
    })
  }
  const range = (under: string) => IDBKeyRange.bound(under, `${under}\uffff`)
  return {
    get: async key => await run('readonly', at => at.get(before + key) as IDBRequest<string | undefined>) ?? null,
    set: async (key, value) => { await run('readwrite', at => (value === null ? at.delete(before + key) : at.put(value, before + key)) as IDBRequest<unknown>) },
    add: (under, value) => run('readwrite', at => {
      const made = { result: '' }, asked = at.openKeyCursor(range(before + under), 'prev')
      // In the same step as it is put there, so that nobody else can come between
      asked.onsuccess = () => { const key = after(before + under, asked.result?.key as string | undefined); made.result = key.slice(before.length); at.put(value, key) }
      return made
    }),
    last: (under, most) => run('readonly', at => {
      const made: { result: (readonly [string, string])[] } = { result: [] }, asked = at.openCursor(range(before + under), 'prev')
      asked.onsuccess = () => { const is = asked.result; if (is === null || made.result.length >= most) return; made.result.push([(is.key as string).slice(before.length), is.value as string]); is.continue() }
      return made
    }),
  }
}

const inProfiles = new Map<string, Kept>()
/** With what else a profile keeps (`chronolog-views:<profileId>`), so that no other profile sees it, and `wipeBrowserProfile(profileId)` deletes it. */
export function keptInProfile(profileId: string): Kept {
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/u.test(profileId)) throw new Error('INVALID_PROFILE')
  let store = inProfiles.get(profileId)
  // The object store is the one that is there already, so that the version of its schema stays 1
  if (store === undefined) inProfiles.set(profileId, store = keptIn(`chronolog-views:${profileId}`, 'pictures', 'ui-chosen:'))
  return store
}

/** In the browser's own database, so that it is there the next time. Prefer `keptInProfile(profileId)` for multi-profile isolation. */
export const keptHere: Kept = keptIn('chronolog-ui-chosen', 'chosen')
