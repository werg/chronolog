/**
 * An app that this device checks by itself. Whoever relies on an interface brings what they ask of it: anybody may run another app over a log's rules, with the
 * same Guard and the same words of the owner's on what sends, without the right to hand in releases there. Who or what wrote the app doesn't matter.
 */
import type { LogApplicationSession } from '@chronolog/peer-session/log-service'
import { parseCasRef } from '@chronolog/peer-session/kernel'
import { makeApp, type AppModule } from './app.js'
import { check } from './check.js'
import type { Loaded, Source } from './device.js'
import { keptHere, type Kept } from './kept.js'
import { askedOf, loadApp, loadWithTwin, offered, queryReleased, released, theoremOf, type Checkers } from './release.js'

export interface Asked {
  readonly module: string
  /** The export of the app with its proofs (`ui release`). */
  readonly release: Uint8Array
  /** What it is held to: the log's spec, and whatever this person asks beside it. Each has to pass. */
  readonly specs: readonly Uint8Array[]
  readonly checkers: Checkers
}

/** The app's program, if it has a proof of what every spec asks for. Otherwise it throws what a log would say. `code`: made for a device. */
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
  const own = released(topic, module, load), keyOf = (app: LogApplicationSession) => `${app.logId}/${topic}`, lawsAt = (app: LogApplicationSession) => `${keyOf(app)}/laws`, checkedAt = (app: LogApplicationSession) => `${keyOf(app)}/checked`
  const lawsOf = async (app: LogApplicationSession) => JSON.parse(await kept.get(lawsAt(app)) ?? '[]') as readonly Law[]
  let last: { readonly of: string; readonly made: Promise<Loaded> } | null = null
  /** The checks take seconds, so what came of the last ones is kept, by all that they were about. It lies where the choice itself does: whoever can write there can choose too. */
  const checkedOnce = async (app: LogApplicationSession, of: string, asked: Asked): Promise<string> => {
    const had = JSON.parse(await kept.get(checkedAt(app)) ?? 'null') as { readonly of: string; readonly program: string } | null
    if (had?.of === of) return had.program
    const { program } = await verifyAlternativeUi(asked)
    await kept.set(checkedAt(app), JSON.stringify({ of, program })).catch(() => {})
    return program
  }
  const forget = async (app: LogApplicationSession): Promise<void> => { if (await kept.get(keyOf(app)) === null && (await lawsOf(app)).length === 0) await kept.set(checkedAt(app), null) }
  const made = async (app: LogApplicationSession, release: string, laws: readonly Law[]): Promise<Loaded> => {
    const it = await askedOf(app, topic, release), of = JSON.stringify([release, it.of, laws])
    if (last?.of !== of) last = { of, made: checkedOnce(app, of, { module, release: it.release, specs: [it.spec, ...laws.map(x => new TextEncoder().encode(x.spec))], checkers: it.checkers }).then(program => loadWithTwin(program, module, load, async () => ({ module, release: parseCasRef(release), theorems: [theoremOf(it.spec), ...laws.map(x => x.theorem)], here: true }))) }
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
      await forget(app)
    },
    async ask(app, law) {
      const laws = await lawsOf(app), next = typeof law === 'string' ? laws.filter(x => x.theorem !== law) : [...laws.filter(x => x.theorem !== lawOf(law).theorem), lawOf(law)]
      if (typeof law !== 'string') {
        if (next.length > MOST_LAWS) throw new Error(`There is room for ${MOST_LAWS} laws of your own`)
        await now(app, await kept.get(keyOf(app)), next)
      }
      await kept.set(lawsAt(app), next.length > 0 ? JSON.stringify(next) : null)
      await forget(app)
    },
  }
}
