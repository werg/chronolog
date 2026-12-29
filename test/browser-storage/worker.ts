import { encodeCanonicalCbor } from '@chronolog/canonical'
import { IndexedDbBytesStore } from '@chronolog/records/indexeddb-browser'
import { browserProfileDatabases, probeBrowserCapabilities, wipeBrowserProfile } from '@chronolog/peer-session/worker'
import { profilePictures } from '@chronolog/peer-session/browser'
import { ContentAddressedStore, encodeCasNode, hashCasNode, type BytesStore } from '@chronolog/records'

const endpoint = globalThis as unknown as {
  addEventListener(type: 'message', listener: (event: MessageEvent) => void): void
  postMessage(value: unknown): void
}
function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error('BROWSER_STORAGE_TEST: ' + message)
}
async function fails(task: Promise<unknown>, code: string): Promise<void> {
  try { await task } catch (error) {
    check(error instanceof Error && error.message.includes(code), 'wrong failure for ' + code + ': ' + String(error))
    return
  }
  throw new Error('BROWSER_STORAGE_TEST: unexpectedly succeeded: ' + code)
}
async function exercise(store: BytesStore): Promise<void> {
  check(await store.get('missing') === null, 'missing key')
  const input = Uint8Array.of(1, 3, 5)
  const written = store.put('data', input)
  input[0] = 200
  await written
  check((await store.get('data'))?.[0] === 1, 'input alias')
  const output = await store.get('data')
  check(output !== null, 'output exists')
  output[0] = 201
  check((await store.get('data'))?.[0] === 1, 'output alias')
  await store.put('empty', new Uint8Array())
  check((await store.get('empty'))?.length === 0, 'empty payload')
  const big = Uint8Array.from({ length: 128 * 1024 + 13 }, (_, index) => index % 251)
  await store.put('large', big)
  check((await store.get('large'))?.[big.length - 1] === big[big.length - 1], 'large payload')
  const first = store.put('ordering', Uint8Array.of(1))
  const second = store.put('ordering', Uint8Array.of(2))
  const third = store.get('ordering')
  await Promise.all([first, second])
  check((await third)?.[0] === 2, 'queued read after both puts')
  check(store.delete !== undefined, 'local eviction is available')
  await store.put('evicted', new Uint8Array(65536))
  await store.delete('evicted'); await store.delete('evicted')
  check(await store.get('evicted') === null, 'local eviction removes exactly its key')
  await fails(store.put('', Uint8Array.of(1)), 'RECORD_KEY_INVALID')
  await fails(store.get('x'.repeat(4097)), 'RECORD_KEY_INVALID')
}
/** What a build before 0.16 does with the store this one wrote: it opens version 1, and reads each value under its own key. */
async function idbOlderBuild(name: string): Promise<void> {
  const opened = (): Promise<IDBDatabase> => new Promise((resolve, reject) => {
    const request = indexedDB.open('chronolog-data:' + name, 1)
    request.onupgradeneeded = () => { for (const store of ['values', 'checkpoint-staging', 'changelog-meta']) request.result.createObjectStore(store) }
    request.onsuccess = () => { resolve(request.result) }
    request.onerror = () => { reject(request.error) }
  })
  const values = (database: IDBDatabase): Promise<number> => new Promise((resolve, reject) => {
    const request = database.transaction('values', 'readonly').objectStore('values').count()
    request.onsuccess = () => { resolve(request.result) }
    request.onerror = () => { reject(request.error) }
  })
  const bodies = (from: number) => Array.from({ length: 100 }, (_, i) => ({ key: 'cas/pub/' + String(from + i).padStart(64, '0'), value: Uint8Array.of(i) }))
  // A release that is open, and a preview of a later one beside it
  const release = await opened()
  let closed = false
  release.onversionchange = () => { closed = true }
  const preview = await IndexedDbBytesStore.open(name)
  await preview.conditionalBatch(null, bodies(0))
  check(!closed && await values(release) === 100, 'an older build open beside this one goes on and sees its values')
  release.close()
  await preview.putMany(bodies(100))
  await preview.close()
  // Back at the older one
  const back = await opened()
  check(await values(back) === 200, 'an older build opens what this one wrote')
  back.close()
}
async function idbCompareAndSwap(name: string): Promise<void> {
  let a = await IndexedDbBytesStore.open(name), b = await IndexedDbBytesStore.open(name)
  try {
    check(!await a.compareAndSwap('index', new Uint8Array(), Uint8Array.of(1)), 'CAS absent differs from empty')
    check(await a.compareAndSwap('index', null, new Uint8Array(), { durability: 'strict' }), 'CAS initializes an absent key')
    check(!await b.compareAndSwap('index', null, Uint8Array.of(1)), 'CAS cannot initialize an empty value twice')
    let expected = new Uint8Array()
    for (let round = 0; round < 8; round++) {
      const proposals = [Uint8Array.of(round, 1), Uint8Array.of(round, 2)]
      const winners = await Promise.all([
        a.compareAndSwap('index', expected, proposals[0]!, { durability: 'strict' }),
        b.compareAndSwap('index', expected, proposals[1]!, { durability: 'strict' }),
      ])
      check(winners.filter(Boolean).length === 1, 'CAS has one winner across independent database connections')
      expected = proposals[winners.indexOf(true)]!
      const actual = await b.get('index')
      check(actual?.length === expected.length && expected.every((byte, index) => actual[index] === byte), 'CAS stores exactly the winner')
    }
    // What a write is given is the store's from then on: the caller changes none of it
    check(await a.compareAndSwap('index', expected.slice(), Uint8Array.of(7, 8), { durability: 'strict' }), 'CAS swaps from the current value')
    await a.close(); await b.close()
    a = await IndexedDbBytesStore.open(name); b = await IndexedDbBytesStore.open(name)
    const persisted = await b.get('index')
    check(persisted?.[0] === 7 && persisted[1] === 8, 'CAS persists the swapped bytes across reopen')
    persisted[0] = 99
    check((await a.get('index'))?.[0] === 7, 'CAS returns no mutable storage alias')
  } finally { await a.close(); await b.close() }
}
async function idbConditionalBatch(name: string): Promise<void> {
  const a = await IndexedDbBytesStore.open(name), b = await IndexedDbBytesStore.open(name)
  try {
    await a.put('obsolete', Uint8Array.of(4))
    const results = await Promise.all([a, b].map((store, index) => store.conditionalBatch(
      { key: 'revision', expected: null }, [
        { key: 'revision', value: Uint8Array.of(index) }, { key: 'obsolete', value: null },
        { key: 'body/' + index, value: Uint8Array.of(index, 7) },
      ], { durability: 'strict' },
    )))
    check(results.filter(Boolean).length === 1, 'conditional batch has one winner across connections')
    const winner = results.indexOf(true)
    check(await b.get('obsolete') === null, 'conditional batch removes obsolete bytes')
    check((await b.get('body/' + winner))?.[1] === 7, 'conditional batch retains winning body')
    check(await b.get('body/' + (1 - winner)) === null, 'failed conditional batch publishes no body')
    check(!await a.conditionalBatch({ key: 'revision', expected: null }, [
      { key: 'body/' + winner, value: null }, { key: 'wrong', value: Uint8Array.of(9) },
    ]), 'stale batch comparison fails')
    check(await b.get('wrong') === null && (await b.get('body/' + winner))?.[1] === 7, 'stale batch changes nothing')
    check(await a.conditionalBatch({ key: 'revision', expected: Uint8Array.of(winner) }, [
      { key: 'revision', value: Uint8Array.of(2) }, { key: 'committed', value: Uint8Array.of(7, 8) },
    ], { durability: 'strict' }), 'strict conditional batch commits references together')
  } finally { await a.close(); await b.close() }
}

const privateScopes = Array.from({ length: 8 }, (_, index) => (index + 1).toString(16).padStart(64, '0'))
function privateScopeNodes(): { leaf: string; leafRaw: Uint8Array; root: string; rootRaw: Uint8Array } {
  const leafRaw = encodeCasNode(new TextEncoder().encode('parent-only private resource'))
  const leaf = hashCasNode(leafRaw)
  const rootRaw = encodeCasNode(new TextEncoder().encode('explicitly transferred source pointer'), [leaf])
  return { leaf, leafRaw, root: hashCasNode(rootRaw), rootRaw }
}
async function checkPrivateScopes(store: BytesStore): Promise<void> {
  const { leaf, leafRaw, root, rootRaw } = privateScopeNodes()
  for (const scope of privateScopes) {
    const cas = new ContentAddressedStore({ store, scope })
    const actual = await cas.getRaw(root, 'private')
    check(actual?.length === rootRaw.length && rootRaw.every((byte, index) => actual[index] === byte), 'each independent private grant survives reopen')
  }
  const parent = new ContentAddressedStore({ store, scope: privateScopes[0]! })
  const child = new ContentAddressedStore({ store, scope: privateScopes[1]! })
  child.markPartial()
  check(await child.ensureLoaded(root, 'private'), 'granted private root loads with read-ahead')
  check(child.getSync(leaf, 'private') === null && await child.getRaw(leaf, 'private') === null, 'linked descendant does not inherit its parent grant')
  const parentLeaf = await parent.getRaw(leaf, 'private')
  check(parentLeaf?.length === leafRaw.length && leafRaw.every((byte, index) => parentLeaf[index] === byte), 'original private leaf remains readable by its source scope')
  const outsider = new ContentAddressedStore({ store, scope: 'ff'.repeat(32) })
  outsider.markPartial()
  await outsider.indexAll()
  check(outsider.listKnownHashes('private').length === 0 && await outsider.getRaw(root) === null, 'ungranted private bytes stay absent from indexed and direct reads')
}
async function idbPrivateScopes(name: string): Promise<void> {
  const a = await IndexedDbBytesStore.open(name), b = await IndexedDbBytesStore.open(name)
  try {
    const { leaf, leafRaw, root, rootRaw } = privateScopeNodes()
    await new ContentAddressedStore({ store: a, scope: privateScopes[0]! }).putRaw(leaf, leafRaw, 'private')
    await Promise.all(privateScopes.map((scope, index) => {
      const cas = new ContentAddressedStore({ store: index % 2 === 0 ? a : b, scope })
      return index % 2 === 0 ? cas.putRaw(root, rootRaw, 'private')
        : cas.putManyVerified([{ hash: root, bytes: rootRaw, partition: 'private' }])
    }))
    check((await a.keys('cas/')).length === 2, 'private grants share one physical body per hash')
    await checkPrivateScopes(b)
  } finally { await a.close(); await b.close() }
  const reopened = await IndexedDbBytesStore.open(name)
  try { await checkPrivateScopes(reopened) } finally { await reopened.close() }
}

async function idbConformance(name: string): Promise<void> {
  let store = await IndexedDbBytesStore.open(name)
  check((await store.entries()).length === 0, 'empty IDB enumeration')
  await exercise(store)
  const snapshot = store.entries(), laterWrite = store.put('later', Uint8Array.of(8))
  const entries = await snapshot
  await laterWrite
  check(entries.map(entry => entry.key).join(',') === 'data,empty,large,ordering', 'sorted IDB snapshot precedes queued write')
  const batch = await store.getMany(['missing', 'ordering', 'empty', 'data'])
  check(batch[0] === null && batch[1]?.[0] === 2 && batch[2]?.length === 0 && batch[3]?.[0] === 1, 'ordered IDB batch')
  for (let index = 0; index < 150; index++) await store.put(`page/${index.toString().padStart(3, '0')}`, new Uint8Array(128).fill(index))
  let prefixCount = 0
  for await (const entry of store.iteratePrefix('page/')) { check(entry.key.startsWith('page/'), 'prefix filter'); prefixCount++ }
  check(prefixCount === 150, 'prefix scan returns all matching pages')
  await store.deleteMany(['page/000', 'page/001'])
  check(await store.get('page/000') === null && await store.get('page/001') === null, 'deleteMany removes keys')
  const target = await IndexedDbBytesStore.open(name + '-stream-restore')
  try {
    await fails(target.putStreamIfEmpty((async function* () { yield { key: 'identity', value: Uint8Array.of(1) }; throw Error('restore-interrupted') })()), 'restore-interrupted')
    check((await target.entries()).length === 0, 'interrupted IDB import publishes no identity')
    check(await target.putStreamIfEmpty(store.iterateEntries()), 'IDB streamed atomic restore')
    check(!await target.putStreamIfEmpty((async function* () { throw Error('must not consume input') })()), 'IDB restore refuses existing identity')
  } finally { await target.close() }
  await store.close()
  await fails(store.put('after-close', Uint8Array.of(1)), 'INDEXEDDB_STORE_CLOSED')
  store = await IndexedDbBytesStore.open(name)
  check((await store.get('ordering'))?.[0] === 2, 'IDB persisted order')
  await store.close()

  // Corrupt envelope detection
  const database = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open('chronolog-data:' + name)
    request.onsuccess = () => { resolve(request.result) }
    request.onerror = () => { reject(request.error) }
  })
  await new Promise<void>((resolve, reject) => {
    const tx = database.transaction('values', 'readwrite', { durability: 'strict' })
    tx.objectStore('values').put(encodeCanonicalCbor([1n, 'wrong-key', Uint8Array.of(1), new Uint8Array(32)]), 'ordering')
    tx.oncomplete = () => { resolve() }
    tx.onabort = () => { reject(tx.error) }
  })
  database.close()
  store = await IndexedDbBytesStore.open(name)
  await fails(store.get('ordering'), 'INDEXEDDB_VALUE_CORRUPT')
  await fails(store.compareAndSwap('ordering', null, Uint8Array.of(7)), 'INDEXEDDB_VALUE_CORRUPT')
  await fails(store.get('ordering'), 'INDEXEDDB_VALUE_CORRUPT')
  await store.close()
}

async function wipeProfile(name: string): Promise<void> {
  const store = await IndexedDbBytesStore.open(name)
  await store.put('history/test', Uint8Array.of(1))
  const pictures = profilePictures(name)
  await pictures.put('page', 'picture')
  check(await pictures.get('page') === 'picture', 'picture store round trip')
  // The connections are still open: the wipe closes them.
  await wipeBrowserProfile(name)
  const left = (await indexedDB.databases()).map(database => database.name)
  for (const database of browserProfileDatabases(name)) check(!left.includes(database), 'wiped ' + database)
  try { await store.close() } catch { /* closed by the wipe */ }
  await wipeBrowserProfile(name)
}

async function run(name: string): Promise<{ backend: string }> {
  const report = await probeBrowserCapabilities()
  check(report.secureContext && report.dedicatedWorker, 'worker available')
  check(report.crypto.mldsa65 && report.crypto.mlkem, 'native crypto available')
  check(report.indexedDb.writable && report.events.supported && report.events.backend === 'indexeddb', 'indexeddb backend available')
  check(report.sql.qualified, 'SQLite-CAS over IndexedDB is qualified')
  const store = await IndexedDbBytesStore.open(name)
  await store.put('history/test', Uint8Array.of(7, 8, 9))

  // Multi-tab concurrent access succeeds with zero storage locks!
  const second = await IndexedDbBytesStore.open(name)
  check((await second.get('history/test'))?.[2] === 9, 'concurrent second tab reads immediately')
  await second.put('history/from-tab2', Uint8Array.of(42))
  check((await store.get('history/from-tab2'))?.[0] === 42, 'first tab sees second tab write')
  await second.close()
  await store.close()

  await idbConformance(name + '-conformance')
  await idbOlderBuild(name + '-older')
  await idbCompareAndSwap(name + '-cas')
  await idbConditionalBatch(name + '-batch')
  await idbPrivateScopes(name + '-private-scopes')
  await wipeProfile(name + '-wipe')
  return { backend: report.events.backend }
}
async function resume(name: string): Promise<{ backend: string }> {
  const store = await IndexedDbBytesStore.open(name)
  check((await store.get('history/test'))?.[0] === 7, 'worker restart read')
  await store.close()
  const swapped = await IndexedDbBytesStore.open(name + '-cas')
  try {
    const value = await swapped.get('index')
    check(value?.[0] === 7 && value[1] === 8, 'strict CAS survives browser restart')
  } finally { await swapped.close() }
  const batched = await IndexedDbBytesStore.open(name + '-batch')
  try {
    check((await batched.get('revision'))?.[0] === 2 && (await batched.get('committed'))?.[1] === 8, 'strict conditional batch survives browser restart')
    check(await batched.get('obsolete') === null, 'strict batch deletion survives browser restart')
  } finally { await batched.close() }
  const privateStore = await IndexedDbBytesStore.open(name + '-private-scopes')
  try { await checkPrivateScopes(privateStore) } finally { await privateStore.close() }
  return { backend: 'indexeddb' }
}

endpoint.addEventListener('message', ({ data }) => {
  const message = data as { id: number; method: 'run' | 'resume'; name: string }
  void (message.method === 'run' ? run(message.name) : resume(message.name)).then(value => {
    endpoint.postMessage({ id: message.id, value })
  }, (error: unknown) => {
    endpoint.postMessage({ id: message.id, error: error instanceof Error ? error.message + '\n' + (error.stack ?? '') : String(error) })
  })
})
