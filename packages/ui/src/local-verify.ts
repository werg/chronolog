/**
 * An app that this device checks by itself. Whoever relies on an interface brings what they ask of it: anybody may run another app over a log's rules, with the
 * same Guard and the same words of the owner's on what sends, without the right to hand in releases there. Who or what wrote the app doesn't matter.
 */
import type { LogApplicationSession } from '@chronolog/peer-session/log-service'
import { makeApp, type AppModule } from './app.js'
import { check } from './check.js'
import type { Loaded, Source } from './device.js'
import { GUARD_WASM_SHA256 } from './guard-wasm.js'
import { askedOf, loadApp, offered, queryReleased, released, type Checkers } from './release.js'

async function sha256Hex(...parts: readonly Uint8Array[]): Promise<string> {
  const total = parts.reduce((n, p) => n + p.byteLength, 0)
  const buf = new Uint8Array(total)
  let off = 0
  for (const p of parts) { buf.set(p, off); off += p.byteLength }
  const digest = await crypto.subtle.digest('SHA-256', buf)
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')
}

/** Structured dual-checker attestation computed from a verified release + specs (Spec 18 §4 & §7 #6). */
export interface ReleaseAttestation {
  readonly module: string
  readonly releaseHash: string
  readonly specHashes: readonly string[]
  readonly guardWasmHash: string
  readonly theorems: readonly string[]
  readonly checkers: readonly ['nanoda', 'con-ron']
  readonly cached: boolean
  readonly translatorMode: 'quick' | 'pure-lean'
  readonly strictGuard: boolean
  readonly fallbackRenderer: boolean
  readonly residualTcb: readonly string[]
}

export interface Asked {
  readonly module: string
  /** The export of the app with its proofs (`ui release`). */
  readonly release: Uint8Array
  /** What it is held to: the log's spec, and whatever this person asks beside it. Each has to pass. */
  readonly specs: readonly Uint8Array[]
  readonly checkers: Checkers
  /** Optional persistent cache (`Kept` / IndexedDB) keyed by SHA-256 of release, specs, and both checkers. */
  readonly cache?: Kept
  /** Set `false` to compile the app itself with zero `QUICK` JS shims (pure Lean reduction). Defaults to `true`. */
  readonly quick?: boolean
  /** Set `true` to additionally emit `guardCode` compiled with `{ quick: false }` (removes all `QUICK` shims from the signing-path Guard TCB). */
  readonly strictGuard?: boolean
  /** Set `true` when running under the zero-library plain HTML Fallback Display (`?fallback=1`), removing MUI/Radix from `residualTcb`. */
  readonly fallbackRenderer?: boolean
}

/** `code`: the app for a device, if it has a proof of what every spec asks for. Otherwise it throws what a log would say. */
export async function verifyAlternativeUi({ module, release, specs, checkers, cache, quick = true, strictGuard = false, fallbackRenderer = false }: Asked): Promise<{ readonly program: string; readonly code: string; readonly guardCode?: string; readonly attestation: ReleaseAttestation }> {
  if (specs.length === 0) throw new Error('Nothing is asked of this app, so nobody would have checked it')
  const [releaseHash, specHashes, cacheKey] = await Promise.all([
    sha256Hex(release),
    Promise.all(specs.map(s => sha256Hex(s))),
    cache ? sha256Hex(new TextEncoder().encode(`chronolog-ui-verified/v1:${module}:`), release, checkers.checker, checkers.second, ...specs) : Promise.resolve(null),
  ])
  const theorems = specs.map(s => {
    try {
      const parsed = JSON.parse(new TextDecoder().decode(s)) as { readonly theorem?: unknown }
      return typeof parsed.theorem === 'string' ? parsed.theorem : 'spec'
    } catch { return 'spec' }
  })
  const translatorMode: 'quick' | 'pure-lean' = quick ? 'quick' : 'pure-lean'
  const residualTcb: string[] = [
    'Browser engine, OS, and device hardware',
    'Passkey / WebAuthn authenticator hardware and ML-DSA / SHA-256 cryptography',
    'Dual independent Lean proof checkers (nanoda + con-ron Wasm) and AnTT checker for Rattle guard.wasm',
  ]
  if (quick && !strictGuard) {
    residualTcb.push('Lean-to-JS translator and QUICK stdlib shims (use strictGuard: true or quick: false to drop QUICK shims from Guard)')
  } else {
    residualTcb.push('Core Lean-to-JS lambda/constructor reducer (all QUICK stdlib shims bypassed on signing path)')
  }
  if (!fallbackRenderer) {
    residualTcb.push('UI component library rendering internals (restricted prop surface; pass fallbackRenderer: true / ?fallback=1 to eliminate)')
  }
  const emit = (program: string, cached: boolean) => {
    const code = makeApp(program, module, { quick }).device
    const guardCode = strictGuard ? (quick ? makeApp(program, module, { quick: false }).device : code) : undefined
    return {
      program,
      code,
      ...(guardCode !== undefined ? { guardCode } : {}),
      attestation: {
        module, releaseHash, specHashes, guardWasmHash: GUARD_WASM_SHA256, theorems,
        checkers: ['nanoda', 'con-ron'] as const, cached, translatorMode, strictGuard, fallbackRenderer, residualTcb,
      },
    }
  }
  if (cache && cacheKey) {
    const hit = await cache.get(`verified:${cacheKey}`)
    if (hit !== null) return emit(hit, true)
  }
  let program: string | null = null
  for (const spec of specs) {
    const is = new TextDecoder().decode(await check(checkers, release, spec))
    if (program !== null && is !== program) throw new Error('These specs are about different apps')
    program = is
  }
  if (program === null) throw new Error('Nothing is asked of this app, so nobody would have checked it')
  if (cache && cacheKey) await cache.set(`verified:${cacheKey}`, program).catch(() => {})
  return emit(program, false)
}

/** Where a device keeps what it chose. */
export interface Kept { get(key: string): Promise<string | null>; set(key: string, value: string | null): Promise<void> }

function openKeptStore(dbName: string, storeName: string): Kept {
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
  const run = async <T>(mode: IDBTransactionMode, does: (at: IDBObjectStore) => IDBRequest<T>): Promise<T> => {
    const db = await open()
    return new Promise<T>((resolve, reject) => {
      const tx = db.transaction(storeName, mode)
      const request = does(tx.objectStore(storeName))
      tx.oncomplete = () => { resolve(request.result) }
      tx.onabort = () => { reject(tx.error ?? new Error('UI_STORAGE_ABORTED')) }
      tx.onerror = () => { /* abort reports the terminal error */ }
    })
  }
  return {
    get: async key => await run('readonly', at => at.get(key) as IDBRequest<string | undefined>) ?? null,
    set: async (key, value) => { await run('readwrite', at => (value === null ? at.delete(key) : at.put(value, key)) as IDBRequest<unknown>) },
  }
}

const profileKeptStores = new Map<string, Kept>()

/**
 * Profile-scoped store for chosen alternative UIs and personal laws inside `chronolog-views:<profileId>`,
 * ensuring multi-profile isolation and deletion by `wipeBrowserProfile(profileId)`.
 */
export function keptInProfile(profileId: string): Kept {
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/u.test(profileId)) throw new Error('INVALID_PROFILE')
  let store = profileKeptStores.get(profileId)
  if (store === undefined) {
    // Share `chronolog-views:<profileId>`'s object store with a namespaced key prefix so schema version stays 1.
    const inner = openKeptStore(`chronolog-views:${profileId}`, 'pictures')
    store = {
      get: key => inner.get(`ui-chosen:${key}`),
      set: (key, value) => inner.set(`ui-chosen:${key}`, value),
    }
    profileKeptStores.set(profileId, store)
  }
  return store
}

/** In the browser's own database, so that it is there the next time. Prefer `keptInProfile(profileId)` for multi-profile isolation. */
export const keptHere: Kept = openKeptStore('chronolog-ui-chosen', 'chosen')

/** A law of somebody's own: a spec as `ui spec` makes it, by the theorem that an app has to have a proof of. */
interface Law { readonly theorem: string; readonly spec: string }
/** How many one device holds the apps of a page to. Each is checked by both kernels. */
const MOST_LAWS = 8
function lawOf(bytes: Uint8Array): Law {
  try {
    const spec = new TextDecoder('utf-8', { fatal: true }).decode(bytes), { theorem, statement, pins } = JSON.parse(spec) as Partial<Record<string, unknown>>
    if (typeof theorem === 'string' && /^[\p{L}\p{N}_.']{1,120}$/u.test(theorem) && typeof statement === 'string' && typeof pins === 'object') return { theorem, spec }
  } catch { /* It says so below */ }
  throw new Error('This file is no spec, as `ui spec` makes them')
}

/**
 * The page's own app (`released`), or the one that this device picked among those that are offered beside it. That one is held to what the log asks of a release by now, by the log's own
 * checkers. Both are held to this person's own laws too, if there are any. If the log asks for something else one day and the app has no proof of that, or another version of the page's own
 * app has none of such a law, the tab says so and shows nothing: another app than somebody picked, or one without what they ask for, is never shown in silence.
 */
export function chosen(topic: string, module: string, { kept = keptHere, load = loadApp, verifyCache }: { readonly kept?: Kept; readonly load?: (code: string) => Promise<AppModule>; readonly verifyCache?: Kept } = {}): Source {
  const own = released(topic, module, load), keyOf = (app: LogApplicationSession) => `${app.logId}/${topic}`, lawsAt = (app: LogApplicationSession) => `${keyOf(app)}/laws`
  const lawsOf = async (app: LogApplicationSession) => JSON.parse(await kept.get(lawsAt(app)) ?? '[]') as readonly Law[]
  let last: { readonly of: string; readonly made: Promise<Loaded> } | null = null
  const made = async (app: LogApplicationSession, release: string, laws: readonly Law[]): Promise<Loaded> => {
    const it = await askedOf(app, topic, release), of = JSON.stringify([release, it.of, laws])
    if (last?.of !== of) last = { of, made: verifyAlternativeUi({ module, release: it.release, specs: [it.spec, ...laws.map(x => new TextEncoder().encode(x.spec))], checkers: it.checkers, ...(verifyCache ? { cache: verifyCache } : {}) }).then(async ({ code }) => ({ lean: await load(code), code })) }
    const { made } = last
    try { return await made } catch (error) { if (last?.made === made) last = null; throw error }
  }
  /** Which one runs: the picked one, or the page's own. Null: there is none yet. */
  const now = async (app: LogApplicationSession, picked: string | null, laws: readonly Law[]): Promise<Loaded | null> => {
    if (picked !== null) return await made(app, picked, laws)
    const release = laws.length > 0 ? (await queryReleased(app, topic))?.release : undefined
    // The log has checked its own against what it asks, and nobody has against the laws of this person
    return release === undefined ? await own.get(app) : await made(app, release, laws)
  }
  return {
    topic,
    async get(app) {
      const picked = await kept.get(keyOf(app))
      try { return await now(app, picked, await lawsOf(app)) } catch (error) {
        throw new Error(`${picked === null ? 'The app of this page' : 'The app that you picked for this page'} is not used: ${error instanceof Error ? error.message : String(error)}`, { cause: error })
      }
    },
    others: async app => ({ others: await offered(app, topic), chosen: await kept.get(keyOf(app)), laws: (await lawsOf(app)).map(x => x.theorem) }),
    async choose(app, release) {
      if (release !== null) {
        if (!Object.hasOwn(await offered(app, topic), release)) throw new Error('Nobody offers this app here any more')
        await made(app, release, await lawsOf(app))
      }
      await kept.set(keyOf(app), release)
    },
    async ask(app, law) {
      const laws = await lawsOf(app), next = typeof law === 'string' ? laws.filter(x => x.theorem !== law) : [...laws.filter(x => x.theorem !== lawOf(law).theorem), lawOf(law)]
      if (typeof law !== 'string') {
        if (next.length > MOST_LAWS) throw new Error(`There is room for ${MOST_LAWS} laws of your own`)
        await now(app, await kept.get(keyOf(app)), next)
      }
      await kept.set(lawsAt(app), next.length > 0 ? JSON.stringify(next) : null)
    },
  }
}
