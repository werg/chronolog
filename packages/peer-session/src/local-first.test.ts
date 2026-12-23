import { afterEach, describe, expect, it, vi } from 'vitest'
import { createLiveView, type ReactiveSession } from './live-view.js'
import {
  browserProfileDatabases,
  profilePictures,
  persistentStorageState,
  requestPersistentStorage,
  wipeBrowserProfile,
} from './browser-profile.js'
import { BrowserMetadataStore } from './browser-metadata.js'
import { connectTabWorkerOwner, createTabWorkerIdentity } from './browser-tab-owner.js'
import type { LogRevision, LogApplicationStatus } from './log-application.js'

// Minimal in-memory IndexedDB (fake-indexeddb is not a workspace dependency): open with
// upgrade, readonly/readwrite transactions over get/put, `databases()`, and `deleteDatabase`
// with `versionchange` delivery to open connections and `blocked` when one stays open.
const fakeDatabases = new Map<string, Map<string, Map<string, unknown>>>()
const openConnections = new Map<string, Set<FakeDatabase>>()
class FakeRequest { result: unknown; error: unknown = null; onsuccess: (() => void) | null = null; onerror: (() => void) | null = null; onblocked: (() => void) | null = null; onupgradeneeded: (() => void) | null = null }
class FakeDatabase {
  onversionchange: (() => void) | null = null
  closed = false
  constructor(readonly name: string, readonly stores: Map<string, Map<string, unknown>>) {}
  createObjectStore(store: string) { this.stores.set(store, new Map<string, unknown>()) }
  close() { this.closed = true; openConnections.get(this.name)?.delete(this) }
  transaction(store: string) {
    if (this.closed) throw new DOMException('closed', 'InvalidStateError')
    const rows = this.stores.get(store)!, queue: Array<() => void> = []
    const tx = {
      oncomplete: null as (() => void) | null, onabort: null as (() => void) | null, onerror: null as (() => void) | null, error: null,
      objectStore: () => ({
        get: (key: string) => { const r = new FakeRequest(); queue.push(() => { r.result = rows.get(key) }); return r },
        put: (value: unknown, key: string) => { const r = new FakeRequest(); queue.push(() => { rows.set(key, structuredClone(value)); r.result = key }); return r },
      }),
    }
    setTimeout(() => { for (const step of queue) step(); tx.oncomplete?.() }, 0)
    return tx
  }
}
const fakeIndexedDb = {
  open(name: string) {
    const request = new FakeRequest()
    setTimeout(() => {
      let stores = fakeDatabases.get(name)
      const created = stores === undefined
      stores ??= new Map<string, Map<string, unknown>>()
      fakeDatabases.set(name, stores)
      const db = new FakeDatabase(name, stores)
      request.result = db
      if (created) request.onupgradeneeded?.()
      const set = openConnections.get(name) ?? new Set(); set.add(db); openConnections.set(name, set)
      request.onsuccess?.()
    }, 0)
    return request
  },
  deleteDatabase(name: string) {
    const request = new FakeRequest()
    setTimeout(() => {
      for (const db of [...openConnections.get(name) ?? []]) db.onversionchange?.()
      if ((openConnections.get(name)?.size ?? 0) > 0) { request.onblocked?.(); return }
      fakeDatabases.delete(name); request.onsuccess?.()
    }, 0)
    return request
  },
  databases: () => Promise.resolve([...fakeDatabases.keys()].map(name => ({ name, version: 1 }))),
}
const useFakeIndexedDb = (): void => { fakeDatabases.clear(); openConnections.clear(); vi.stubGlobal('indexedDB', fakeIndexedDb) }
const createDatabase = async (name: string): Promise<FakeDatabase> => new Promise(resolve => {
  const request = fakeIndexedDb.open(name)
  request.onupgradeneeded = () => { (request.result as FakeDatabase).createObjectStore('values') }
  request.onsuccess = () => { resolve(request.result as FakeDatabase) }
})

afterEach(() => { vi.unstubAllGlobals() })

const revision = (n: number): LogRevision => ({ digest: `d${n}`, stateRoot: `s${n}`, evidence: `e${n}` })
const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

describe('createLiveView on evidence', () => {
  it('rederives when only the evidence changed (a fact turned final at the same state), and not for a repeat of both', async () => {
    let evidence = 'provisional', change: () => void = () => {}, reads = 0
    const session: ReactiveSession<{ revision: LogRevision; release(): void }> = {
      async readView() { reads++; return { revision: { digest: 'same', stateRoot: 's', evidence }, release() {} } },
      onChange: listener => { change = () => listener({ kind: 'materialized', changedTopics: [] }); return () => {} },
      onStatus: (_listener: (status: LogApplicationStatus) => void) => () => {},
    }
    const live = createLiveView(session, view => view.revision.evidence)
    const seen: string[] = []
    live.subscribe(snap => seen.push(snap.value))
    await live.ready()
    change(); await delay(5)
    expect(reads).toBe(2)
    expect(seen).toEqual(['provisional'])
    evidence = 'final'
    change(); await delay(5)
    expect(seen).toEqual(['provisional', 'final'])
    live.close()
  })
})

describe('createLiveView under a steady fact stream', () => {
  it('publishes each completed slow derive instead of starving, in revision order', async () => {
    let n = 0
    const changeListeners = new Set<(change: never) => void>()
    const session: ReactiveSession<{ revision: LogRevision; n: number; release(): void }> = {
      async readView() { const at = ++n; return { revision: revision(at), n: at, release() {} } },
      onChange: listener => { changeListeners.add(listener); return () => { changeListeners.delete(listener) } },
      onStatus: () => () => {},
    }
    const stream = setInterval(() => { for (const listener of changeListeners) listener({ kind: 'facts' } as never) }, 3)
    try {
      const live = createLiveView(session, async view => { await delay(40); return view.n })
      const seen: number[] = []
      live.subscribe(snap => seen.push(Number(snap.revision.digest.slice(1))))
      const started = Date.now()
      const first = await live.ready({ timeoutMs: 2_000 })
      expect(first.value).toBe(1)
      expect(Date.now() - started).toBeLessThan(400)
      await delay(150)
      expect(seen.length).toBeGreaterThan(1)
      expect(seen).toEqual([...seen].sort((a, b) => a - b))
      live.close()
    } finally { clearInterval(stream) }
  })
})

describe('wipeBrowserProfile', () => {
  it('names every database a profile owns', () => {
    expect(browserProfileDatabases('p1')).toEqual(['chronolog-views:p1', 'chronolog-data:p1', 'chronolog-metadata:p1'])
    expect(() => browserProfileDatabases('../x')).toThrow('BROWSER_STORAGE_NAME_INVALID')
  })

  it('deletes keys, journal/CAS and pictures of one profile only, with no session open', async () => {
    useFakeIndexedDb()
    for (const name of [...browserProfileDatabases('p1'), ...browserProfileDatabases('p2')]) (await createDatabase(name)).close()
    await wipeBrowserProfile('p1')
    expect((await fakeIndexedDb.databases()).map(d => d.name).sort()).toEqual(browserProfileDatabases('p2').slice().sort())
    await wipeBrowserProfile('p1') // idempotent
  })

  it('closes connections still open in this context (device identity store, picture store)', async () => {
    useFakeIndexedDb()
    const metadata = await BrowserMetadataStore.open('p1')
    await metadata.put('k', Uint8Array.of(1))
    const pictures = profilePictures('p1')
    await pictures.put('page', 'x')
    expect(await pictures.get('page')).toBe('x')
    await wipeBrowserProfile('p1')
    expect(await fakeIndexedDb.databases()).toEqual([])
    await expect(metadata.get('k')).rejects.toThrow('BROWSER_METADATA_CLOSED')
  })

  it('rejects BROWSER_PROFILE_WIPE_BLOCKED when a foreign connection keeps a database open', async () => {
    useFakeIndexedDb()
    const foreign = await createDatabase('chronolog-data:p1')
    await expect(wipeBrowserProfile('p1')).rejects.toThrow('BROWSER_PROFILE_WIPE_BLOCKED')
    foreign.close()
  })

  it('removes the profile’s view-store drafts and operation references when given their storage', async () => {
    useFakeIndexedDb()
    const rows = new Map<string, string>([
      ['chronolog:view:app:p1:main:draft:default', '1'],
      ['chronolog:view:app:p1:operation:main:ab', '2'],
      ['chronolog:view:app:p10:main:draft:default', '3'],
      ['chronolog:view:app:p2:main:draft:default', '4'],
      ['other', '5'],
    ])
    const viewStorage = { get length() { return rows.size }, key: (i: number) => [...rows.keys()][i] ?? null, removeItem: (key: string) => { rows.delete(key) } }
    await wipeBrowserProfile('p1', { viewStorage })
    expect([...rows.keys()]).toEqual(['chronolog:view:app:p10:main:draft:default', 'chronolog:view:app:p2:main:draft:default', 'other'])
  })
})

describe('persistent storage', () => {
  it('reads persistence state without requesting it', async () => {
    const persist = vi.fn(async () => true)
    vi.stubGlobal('navigator', { storage: { persisted: async () => false, persist } })
    expect(await persistentStorageState()).toBe('best-effort')
    expect(persist).not.toHaveBeenCalled()
    vi.stubGlobal('navigator', { storage: { persisted: async () => true, persist } })
    expect(await persistentStorageState()).toBe('persisted')
    vi.stubGlobal('navigator', {})
    expect(await persistentStorageState()).toBe('unsupported')
    expect(await requestPersistentStorage()).toBeNull()
  })

  it('requests persistence only when asked', async () => {
    const persist = vi.fn(async () => true)
    vi.stubGlobal('navigator', { storage: { persisted: async () => false, persist } })
    expect(await requestPersistentStorage()).toBe(true)
    expect(persist).toHaveBeenCalledTimes(1)
  })

  it('connectTabWorkerOwner never requests persistence at boot', async () => {
    const persist = vi.fn(async () => true)
    vi.stubGlobal('navigator', { storage: { persisted: async () => false, persist } })
    // Never answers boot; acknowledges retire so the failed attachment releases at once.
    class SilentWorker extends EventTarget {
      postMessage(message: { type?: string; id?: string; protocol?: string }) {
        if (message.type === 'retire') setTimeout(() => this.dispatchEvent(new MessageEvent('message', { data: { protocol: message.protocol, type: 'retired', id: message.id } })), 0)
      }
      terminate() {}
    }
    vi.stubGlobal('Worker', SilentWorker)
    await expect(connectTabWorkerOwner({ profileId: 'p1', workerUrl: 'https://app.test/w.js', timeoutMs: 20 }))
      .rejects.toThrow('Session worker timed out')
    expect(persist).not.toHaveBeenCalled()
  })

  it('connectTabWorkerOwner and createTabWorkerIdentity use a prestarted worker instead of constructing one', async () => {
    const constructed = vi.fn()
    vi.stubGlobal('Worker', class { constructor() { constructed() } })
    class PrestartedWorker extends EventTarget {
      readonly posted: string[] = []
      terminated = 0
      postMessage(message: { type?: string; id?: string; protocol?: string }) {
        this.posted.push(message.type ?? '')
        const reply = (data: Record<string, unknown>) => setTimeout(() => this.dispatchEvent(new MessageEvent('message', { data: { protocol: message.protocol, id: message.id, ...data } })), 0)
        if (message.type === 'retire') reply({ type: 'retired' })
        if (message.type === 'identity') reply({ type: 'identity', publicKey: 'ab'.repeat(1952) })
      }
      terminate() { this.terminated++ }
    }
    const owner = new PrestartedWorker()
    // Boot is never answered: the given worker is booted, then retired and terminated on failure.
    await expect(connectTabWorkerOwner({ profileId: 'p1', workerUrl: 'https://app.test/w.js', timeoutMs: 20, worker: owner as unknown as Worker }))
      .rejects.toThrow('Session worker timed out')
    expect(owner.posted).toEqual(['boot', 'retire'])
    expect(owner.terminated).toBe(1)
    const identity = new PrestartedWorker()
    expect(await createTabWorkerIdentity({ profileId: 'p1', workerUrl: 'https://app.test/w.js', worker: identity as unknown as Worker })).toBe('ab'.repeat(1952))
    expect(identity.posted).toEqual(['identity'])
    expect(identity.terminated).toBe(1)
    expect(constructed).not.toHaveBeenCalled()
  })
})
