/**
 * An app that this device checks by itself. Whoever relies on an interface brings what they ask of it: anybody may run another app over a log's rules, with the
 * same Guard and the same words of the owner's on what sends, without the right to hand in releases there. Who or what wrote the app doesn't matter.
 */
import type { LogApplicationSession } from '@chronolog/peer-session/log-service'
import { makeApp, type AppModule } from './app.js'
import { check } from './check.js'
import type { Loaded, Source } from './device.js'
import { askedOf, loadApp, offered, queryReleased, released, type Checkers } from './release.js'

export interface Asked {
  readonly module: string
  /** The export of the app with its proofs (`ui release`). */
  readonly release: Uint8Array
  /** What it is held to: the log's spec, and whatever this person asks beside it. Each has to pass. */
  readonly specs: readonly Uint8Array[]
  readonly checkers: Checkers
}
/** `code`: the app for a device, if it has a proof of what every spec asks for. Otherwise it throws what a log would say. */
export async function verifyAlternativeUi({ module, release, specs, checkers }: Asked): Promise<{ readonly program: string; readonly code: string }> {
  let program: string | null = null
  for (const spec of specs) {
    const is = new TextDecoder().decode(await check(checkers, release, spec))
    if (program !== null && is !== program) throw new Error('These specs are about different apps')
    program = is
  }
  if (program === null) throw new Error('Nothing is asked of this app, so nobody would have checked it')
  return { program, code: makeApp(program, module).device }
}

/** Where a device keeps what it chose. */
export interface Kept { get(key: string): Promise<string | null>; set(key: string, value: string | null): Promise<void> }
/** In the browser's own database, so that it is there the next time. */
export const keptHere: Kept = (() => {
  const store = async <T>(mode: IDBTransactionMode, does: (at: IDBObjectStore) => IDBRequest<T>): Promise<T> => {
    const result = <R>(request: IDBRequest<R>) => new Promise<R>((resolve, reject) => { request.onsuccess = () => { resolve(request.result) }; request.onerror = () => { reject(request.error!) } })
    const opening = indexedDB.open('chronolog-ui-chosen', 1)
    opening.onupgradeneeded = () => { opening.result.createObjectStore('chosen') }
    const db = await result(opening)
    try { return await result(does(db.transaction('chosen', mode).objectStore('chosen'))) } finally { db.close() }
  }
  return {
    get: async key => await store('readonly', at => at.get(key) as IDBRequest<string | undefined>) ?? null,
    set: async (key, value) => { await store('readwrite', at => (value === null ? at.delete(key) : at.put(value, key)) as IDBRequest<unknown>) },
  }
})()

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
export function chosen(topic: string, module: string, { kept = keptHere, load = loadApp }: { readonly kept?: Kept; readonly load?: (code: string) => Promise<AppModule> } = {}): Source {
  const own = released(topic, module, load), keyOf = (app: LogApplicationSession) => `${app.logId}/${topic}`, lawsAt = (app: LogApplicationSession) => `${keyOf(app)}/laws`
  const lawsOf = async (app: LogApplicationSession) => JSON.parse(await kept.get(lawsAt(app)) ?? '[]') as readonly Law[]
  let last: { readonly of: string; readonly made: Promise<Loaded> } | null = null
  const made = async (app: LogApplicationSession, release: string, laws: readonly Law[]): Promise<Loaded> => {
    const it = await askedOf(app, topic, release), of = JSON.stringify([release, it.of, laws])
    if (last?.of !== of) last = { of, made: verifyAlternativeUi({ module, release: it.release, specs: [it.spec, ...laws.map(x => new TextEncoder().encode(x.spec))], checkers: it.checkers }).then(async ({ code }) => ({ lean: await load(code), code })) }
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
