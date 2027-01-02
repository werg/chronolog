/**
 * The topic that says which app a log runs. It takes a release only if a proof comes with it, and the proof is checked where the log is computed: each device runs the check or goes by
 * what others say came of it, as the log has it for any derivation. Two kernels look at it that share no code, and both have to take it. What is asked of a release is fixed when the topic is bound (`Spec`), so whoever may hand in releases can change how
 * the app is made and looks, and not what its commands mean.
 *
 * Whoever may write but not release can hand one in, and with it what it is to be held to (`handIn`). It waits until an owner lets it in on a sheet (`lean/Releases.lean`, `takeRelease`).
 * Or they offer it beside the log's own (`offer`), for whoever would rather use that one. Nobody has looked at it then, and it costs nobody anything: the device of whoever picks it checks
 * it against the log's spec before it runs (`chosen` in `local-verify.ts`).
 */
import { askReason, lawId, putLawChecker, type Lacks, type Law, type LogApplicationSession } from '@chronolog/peer-session/log-service'
import { casRef, type ContentAddressedStore, parseCasRef, putBlobDag, putTreeDag, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/peer-session/kernel'
import { makeApp, type AppModule } from './app.js'
import { isBound } from './bind.js'
import type { Loaded, Source } from './device.js'
import { appParts, type Checked } from './proofs.js'
import { KNOWN } from './translate.js'

/**
 * The app of the last release that the log took, for `provedApp`. It is made on this device, of the program that came out of the check. `module`: its module in Lean.
 * `load`: makes a module of its text, for a host that can't do that as a browser does.
 */
export const queryReleased = async (app: LogApplicationSession, topic: string): Promise<Released | null> =>
  isBound(app, topic) ? (await app.query(topic, null)) : null

export function released(topic: string, module: string, load: (code: string) => Promise<AppModule> = loadApp): Source {
  let last: { readonly program: string; readonly made: Promise<Loaded> } | null = null
  const make = async (app: LogApplicationSession, program: string): Promise<Loaded> => {
    // The check wrote it. A device that went by what others say came of it has yet to get it
    const bytes = await bytesOf(app, topic, program)
    if (!bytes) throw new Error('This device does not have the released app yet')
    return await loadWithTwin(new TextDecoder().decode(bytes), module, load, async () => {
      const { spec, law } = boundTo(app, topic).config as Asks, is = await queryReleased(app, topic), release = is?.program === program ? parseCasRef(is.release) : null
      // The page may ask for something else by now than when this was released. Only what was shown of this very release is said
      const bytes = release !== null && app.session.isLawShown(release, law, topic) ? await app.content.get(parseCasRef(spec)) ?? await bytesOf(app, topic, spec) : null
      return { module, release, theorems: bytes ? [theoremOf(bytes)] : [], here: false }
    })
  }
  return { topic, async get(app) {
    const is = await queryReleased(app, topic)
    if (!is) return null
    const asks = boundTo(app, topic).config as Partial<Asks> | null
    if (asks?.law !== undefined && app.session.shownLaw(parseCasRef(is.release), asks.law, topic)?.convicted != null) {
      throw new Error('This release was convicted under the log law')
    }
    if (last?.program !== is.program) last = { program: is.program, made: make(app, is.program) }
    const { made } = last
    try { return await made } catch (error) { if (last?.made === made) last = null; throw error }
  } }
}
/** In a private log it is found by what the log's state says of it, or locally in public when the release itself was checked openly. */
const bytesOf = async (app: LogApplicationSession, topic: string, ref: string): Promise<Uint8Array | null> => {
  const hash = parseCasRef(ref)
  if (app.content.visibilityFor(app.session.domainOf(topic)) === 'public') return app.content.get(hash)
  return (await app.content.get({ hash, visibility: 'private' } as unknown as Parameters<typeof app.content.get>[0]))
    ?? (await app.content.get(hash, { localOnly: true }))
}
/** What a spec asks for, by the theorem's name. */
export const theoremOf = (spec: Uint8Array): string => (JSON.parse(new TextDecoder().decode(spec)) as { readonly theorem: string }).theorem
/** An app of a checked program, and the same without shortcuts beside it. */
export async function loadWithTwin(program: string, module: string, load: (code: string) => Promise<AppModule>, checked: () => Promise<Checked>): Promise<Loaded> {
  const code = makeApp(program, module).device
  return { lean: await load(code), code, twin: await load(makeApp(program, module, { quick: false }).device), proofs: async () => appParts(await checked(), true) }
}
/** A module of text that was made here. */
export async function loadApp(code: string): Promise<AppModule> {
  const url = URL.createObjectURL(new Blob([code], { type: 'text/javascript' }))
  try { return await import(/* @vite-ignore */ url) as AppModule } finally { URL.revokeObjectURL(url) }
}

/** A release that was handed in. `spec`: what it is to be held to. */
export interface Waits { readonly release: string; readonly spec: string; readonly by: string; readonly at: number }
/** An app that somebody offers beside the log's own. `title` and all else is their word: nobody has checked it. */
export interface Offered { readonly title: string; readonly by: string; readonly at: number }
/** What stands in the topic. `program`: where the checked program is, to make the app of. `others`: by their releases. */
export interface Released { readonly release: string; readonly program: string; readonly by: string; readonly at: number; readonly waits?: Waits; readonly others?: Readonly<Record<string, Offered>> }

/**
 * `{ release }`: the log runs it from here on, if its proof holds. What waited is over with that, but for `{ release, holds: true }`: then something is still to be done (`takeRelease`).
 * `{ handIn, spec }`: it waits, in place of what waited before. Nobody has checked it yet, so it costs nobody anything. `{ over }`: it doesn't wait any more.
 * `{ offer, title }`: it can be had beside the log's own. `{ takeBack }`: not any more, by whoever offered it or may release.
 */
export const RELEASE_REDUCER = `const REF = /^cas:sha256-[0-9a-f]{64}$/, isRef = x => typeof x === 'string' && REF.test(x);
const TITLE = /^[\\p{L}\\p{N}](?:[\\p{L}\\p{M}\\p{N} .,&'()-]{0,58}[\\p{L}\\p{M}\\p{N}.)])?$/u, EACH = 4, ALL = 64;
export default {
  reduce(state, tx, ctx) {
    const { release, holds, handIn, spec, over, offer, title, takeBack } = tx.payload && typeof tx.payload === 'object' ? tx.payload : {};
    if (handIn !== undefined) {
      if (!isRef(handIn) || !isRef(spec)) return { ok: false, code: 'app:not_a_release' };
      if (tx.guest !== undefined) return { ok: false, code: 'app:not_yours_to_hand_in' };
      if (state === null) return { ok: false, code: 'app:nothing_released' };
      return { ok: true, state: { ...state, waits: { release: handIn, spec, by: tx.account ?? tx.author, at: tx.authorTimestampMs } } };
    }
    if (offer !== undefined) {
      if (!isRef(offer) || typeof title !== 'string' || !TITLE.test(title)) return { ok: false, code: 'app:not_an_offer' };
      if (tx.guest !== undefined) return { ok: false, code: 'app:not_yours_to_hand_in' };
      if (state === null) return { ok: false, code: 'app:nothing_released' };
      const others = state.others ?? {}, by = tx.account ?? tx.author, all = Object.entries(others);
      if (Object.hasOwn(others, offer) && others[offer].by !== by) return { ok: false, code: 'app:offered_already' };
      if (!Object.hasOwn(others, offer) && (all.length >= ALL || all.filter(([, it]) => it.by === by).length >= EACH)) return { ok: false, code: 'app:too_many_offers' };
      return { ok: true, state: { ...state, others: { ...others, [offer]: { title, by, at: tx.authorTimestampMs } } } };
    }
    if (takeBack !== undefined) {
      const { [takeBack]: it, ...others } = state?.others ?? {};
      if (!isRef(takeBack) || it === undefined) return { ok: false, code: 'app:not_offered' };
      if (it.by !== (tx.account ?? tx.author) && !ctx.can('bind')) return { ok: false, code: 'app:not_yours_to_take_back' };
      return { ok: true, state: { ...state, others } };
    }
    if (over !== undefined) {
      ctx.need('bind');
      if (!state || !state.waits || state.waits.release !== over) return { ok: false, code: 'app:does_not_wait' };
      const { waits, ...rest } = state;
      return { ok: true, state: rest };
    }
    if (!isRef(release)) return { ok: false, code: 'app:not_a_release' };
    ctx.need('bind');
    // Unified letting-in (Spec 28 §4.2 part 1): accepted ONLY if shown (by verified proof or L+1 claims) under the log's app law.
    const releaseHash = release.slice('cas:sha256-'.length);
    const shown = ctx.lawShown(releaseHash, ctx.config.law);
    if (!shown || typeof shown.output !== 'string') return { ok: false, code: 'app:not_proved', detail: 'release is not shown under the log law' };
    const program = 'cas:sha256-' + shown.output;
    const still = holds === true && state && state.waits && state.waits.release === release ? { waits: state.waits } : {};
    const others = state && state.others ? { others: state.others } : {};
    return { ok: true, state: { release, program, by: tx.account ?? tx.author, at: tx.authorTimestampMs, ...still, ...others } };
  },
  query(state) { return state; },
};
`

/**
 * `checker`: lean-program.wasm, which says that a release is what its spec asks for, by the kernel nanoda. `second`: lean-second.wasm, which has con-ron look at the same proofs. Both are
 * Chronolog's (its specs/lean).
 */
export interface Checkers { readonly checker: Uint8Array; readonly second: Uint8Array }

/** What a log asks of a release, as one reference: a checker, and the spec that it holds releases to. */
export async function putChecker(cas: ContentAddressedStore, checker: Uint8Array, spec: Uint8Array): Promise<string> {
  const program = await putBlobDag(cas, checker, 'public'), pins = await putTreeDag(cas, { 'spec.json': spec }, 'public')
  return await putWasiProcV3Descriptor(cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(program.hash), packages: { spec: pins.ref }, maxMemoryBytes: 512 * 2 ** 20, maxFuel: 100_000_000_000,
  })
}

/** What the topic of the releases is bound with. `spec`, `checker` and `second` say of what the descriptors were made, so that others can be made of the same checkers. */
export interface Asks { readonly derive: { readonly descriptors: readonly [string, string] }; readonly checkerSpec: string; readonly spec: string; readonly checker: string; readonly second: string; readonly law: string }
/** The canonical Chronolog `Law` for an app release topic (`Asks`). */
export function appLaw(asks: Pick<Asks, 'checkerSpec' | 'spec'>): Law {
  return {
    checker: asks.checkerSpec,
    asks: [asks.spec, ''],
    shell: null,
    of: 'whole',
  }
}
export async function asksOf(cas: ContentAddressedStore, { checker, second }: Checkers, spec: Uint8Array): Promise<Asks> {
  const put = async (bytes: Uint8Array): Promise<string> => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  const descriptors: readonly [string, string] = [await putChecker(cas, checker, spec), await putChecker(cas, second, spec)]
  const checkerSpec = await putLawChecker(cas, {
    binding: 'self',
    steps: [
      { descriptor: descriptors[0], args: ['lean-program', 'check', '/pkg/spec/spec.json'] },
      { descriptor: descriptors[1], args: ['lean-second', '/pkg/spec/spec.json'] },
    ],
  })
  const specRef = await put(spec)
  const law = lawId(appLaw({ checkerSpec, spec: specRef }))
  return { derive: { descriptors }, checkerSpec, spec: specRef, checker: await put(checker), second: await put(second), law }
}

/** Binds the topic, for an owner or administrator. `spec`: what `ui spec` made. */
export async function bindReleases(app: LogApplicationSession, topic: string, checkers: Checkers, spec: Uint8Array): Promise<void> {
  const config = await asksOf(app.cas, checkers, spec), module = casRef(await app.cas.put(new TextEncoder().encode(RELEASE_REDUCER), [], 'public')), bound = { topic, module, config }
  await app.session.publishContent([config.checkerSpec, ...config.derive.descriptors.map(parseCasRef)]).catch(() => undefined)
  if (isBound(app, topic)) await app.rebindTopic(bound)
  else await app.bindTopic(bound)
}

/** What the log said no with. `lacks`: the right that was missing, where that is why. */
const refusedFor = (code: string, lacks?: Lacks): Error => Object.assign(new Error(`The log refused this release: ${code}`), { code, ...(lacks === undefined ? {} : { lacks }) })

/** Writes to the topic, and says why if the log refuses it. */
async function say(app: LogApplicationSession, topic: string, id: string, command: string, input: { readonly [name: string]: string | boolean }, content: readonly string[]): Promise<Released> {
  const done = await (await app.submit({ updates: [{ topic, command, input }], operationId: id, content: [...content] })).materialized()
  if (done.outcome === 'rejected') {
    await app.acknowledgeRefusal(id)
    throw refusedFor(done.rejectionCode ?? '', done.lacks)
  }
  return (await queryReleased(app, topic))!
}
const put = async (app: LogApplicationSession, topic: string, bytes: Uint8Array): Promise<string> => (await putBlobDag(app.cas, bytes, app.content.visibilityFor(app.session.domainOf(topic)))).hash
/** Show `(hash, appLaw(asks))` through Chronolog's unified `showLaw` FIRST; throws `app:not_proved`, or that `bind` at the topic is missing. */
async function showAppRelease(app: LogApplicationSession, topic: string, hash: string, asks: Asks): Promise<string> {
  const law = asks.law ?? lawId(appLaw(asks))
  const existing = app.session.isLawShown(hash, law, topic) ? app.session.shownLaw(hash, law, topic) : null
  if (existing !== null && existing.output !== null) return existing.output
  const visibility = app.content.visibilityFor(app.session.domainOf(topic))
  const descriptors = asks.derive.descriptors.map(parseCasRef)
  await app.session.publishContent(visibility === 'public' ? [hash, asks.checkerSpec, ...descriptors] : [asks.checkerSpec, ...descriptors]).catch(() => undefined)
  try {
    const shown = await app.session.showLaw({
      at: topic,
      program: hash,
      law,
      lawSpec: appLaw(asks),
      by: 'proof',
      from: hash,
      partition: visibility === 'public' ? 'public' : 'private',
    })
    if (shown.output === null) throw Object.assign(new Error('The log refused this release: app:not_proved: checker produced no program'), { code: 'app:not_proved' })
    return shown.output
  } catch (error) {
    const err = error as { readonly code?: string; readonly detail?: string; readonly message?: string }
    if (err.code === 'AUTHORITY_UNAUTHORIZED') {
      const lacks = { word: 'bind', at: `topic:${topic}`, who: app.id }
      throw refusedFor(askReason(lacks), lacks)
    }
    if (err.code === 'AUTHORITY_LAW_PROOF_INVALID') {
      const detail = err.detail ?? err.message ?? ''
      throw Object.assign(new Error(`The log refused this release: app:not_proved: ${detail}`), { code: 'app:not_proved' })
    }
    throw error
  }
}

/** Releases an app: verifies and lets it in through Chronolog's unified `showLaw` FIRST, then records the release in the topic. */
export async function release(app: LogApplicationSession, topic: string, id: string, exported: Uint8Array): Promise<Released> {
  const hash = await put(app, topic, exported)
  const asks = boundTo(app, topic).config as Asks
  const programHash = await showAppRelease(app, topic, hash, asks)
  return await say(app, topic, id, 'release', { release: casRef(hash) }, [hash, programHash])
}
/** Hands one in, for whoever may write but not release. `spec`: what `ui spec` made for it, whether that is another one than now or not. */
export async function handIn(app: LogApplicationSession, topic: string, id: string, exported: Uint8Array, spec: Uint8Array): Promise<Released> {
  const [hash, held] = [await put(app, topic, exported), await put(app, topic, spec)]
  return await say(app, topic, id, 'handIn', { handIn: casRef(hash), spec: casRef(held) }, [hash, held])
}

/** Offers one beside the log's own, for whoever may write. `title`: what others see of it before they pick it, in letters, numbers and `.,&'()-`. */
export async function offer(app: LogApplicationSession, topic: string, id: string, exported: Uint8Array, title: string): Promise<Released> {
  const hash = await put(app, topic, exported)
  return await say(app, topic, id, 'offer', { offer: casRef(hash), title }, [hash])
}
/** Takes back what this person offered, or what anybody did for whoever may release. */
export async function takeBack(app: LogApplicationSession, topic: string, id: string, release: string): Promise<void> { await say(app, topic, id, 'takeBack', { takeBack: release }, []) }
/** What is offered beside the log's own, by the release, in the order in which it was. */
export const offered = async (app: LogApplicationSession, topic: string): Promise<Readonly<Record<string, Offered>>> =>
  Object.fromEntries(Object.entries((await queryReleased(app, topic))?.others ?? {}).sort(([a, x], [b, y]) => x.at - y.at || (a < b ? -1 : 1)))
/** What this device has of the release, and what the log asks of one: its spec and both checkers. */
export async function askedOf(app: LogApplicationSession, topic: string, release: string): Promise<{ readonly release: Uint8Array; readonly spec: Uint8Array; readonly checkers: Checkers; /** What names both. */ readonly of: string }> {
  const asks = boundTo(app, topic).config as Asks
  const [it, spec, checker, second] = await Promise.all([release, asks.spec, asks.checker, asks.second].map(async ref => {
    const bytes = await app.content.get(parseCasRef(ref)) ?? await bytesOf(app, topic, ref)
    if (!bytes) throw new Error('This device does not have all of this version yet')
    return bytes
  })) as [Uint8Array, Uint8Array, Uint8Array, Uint8Array]
  return { release: it, spec, checkers: { checker, second }, of: asks.derive.descriptors.join(' ') }
}

type Bound = ReturnType<LogApplicationSession['session']['bindings']>[number]
const boundTo = (app: LogApplicationSession, topic: string): Bound => {
  const is = app.session.bindings().find(b => b.topics.includes(topic))
  if (!is) throw new Error(`This page has no ${topic}`)
  return is
}
/** One topic, and nothing else of what the log runs: all that isn't named here stays. */
async function rebind(app: LogApplicationSession, topic: string, to: { readonly module?: string; readonly config?: unknown }): Promise<void> {
  const { topics, module, exportName, imports, builtins, config, interpreter } = boundTo(app, topic)
  // The log's service has to hold it before anybody is told to run it
  if (app.content.unpublished > 0) await app.sync()
  await app.rebindTopic({ topic: [...topics], module, exportName, imports, builtins, config, interpreter, ...to,
    ...to.module === undefined ? {} : { imports: Object.fromEntries(Object.entries(imports).map(([name, ref]) => [name, ref === module ? to.module! : ref])) } })
}

/** What waits, and whether its words are others than those that the page goes by. Null: nothing does. */
export async function waiting(app: LogApplicationSession, topic: string): Promise<{ readonly now: string; readonly waits: Waits & { readonly changes: boolean } | null } | null> {
  const is = await queryReleased(app, topic)
  if (!is) return null
  const { waits } = is
  // One that runs already waits for its rules, and that is where its words are
  return { now: is.release, waits: waits ? { ...waits, changes: waits.spec !== (boundTo(app, topic).config as Partial<Asks> | null)?.spec || waits.release === is.release } : null }
}

interface Spec { readonly format: string; readonly theorem: string; readonly statement: string; readonly program: readonly string[]; readonly closed: readonly string[]; readonly pins: Readonly<Record<string, string | null>> }
const AXIOMS = ['propext', 'Classical.choice', 'Quot.sound']
/**
 * What of a spec isn't the app's own: which theorem there has to be and what it says, and everything that a device goes by whatever the app is, such as what the Guard asks and what a
 * browser computes in its own way. An owner's sheet says that the words of the app change, so nothing else may.
 */
export function onlyItsWords(before: Uint8Array, after: Uint8Array): void {
  const [a, b] = [before, after].map(bytes => JSON.parse(new TextDecoder().decode(bytes)) as Spec) as [Spec, Spec]
  const kept = ({ format, theorem, statement, program, closed }: Spec): string => JSON.stringify([format, theorem, statement, program, closed])
  const known = new Set([...KNOWN, ...AXIOMS]), names = [...new Set([...Object.keys(a.pins), ...Object.keys(b.pins)])].filter(n => known.has(n) || a.closed.some(p => n.startsWith(p)))
  const other = kept(a) !== kept(b) ? a.theorem : names.find(n => a.pins[n] !== b.pins[n])
  if (other !== undefined) throw Object.assign(new Error(`This version is made with another library than this page has (${other}), so it can't be let in here. Whoever publishes the page can bring both`), { code: 'app:another_library' })
}

/**
 * An owner lets in what waits: just the release and the spec that the sheet had on it. `rules`: the topic that runs the rules of the app (`module`).
 * First the log holds releases to the new spec, and then it takes this one, with its proof. If it refuses, all is as before. Only then does the topic get the rules, which are made here, of the
 * program that came out of the check: whoever handed it in has no say in that. If this device ends in between, it still waits, and the same again does the rest.
 */
export async function takeRelease(app: LogApplicationSession, { releases, rules, module }: { readonly releases: string; readonly rules: string; readonly module: string }, { release, spec }: Pick<Waits, 'release' | 'spec'>, id: () => string): Promise<void> {
  const is = await waiting(app, releases), was = boundTo(app, releases).config as Asks
  if (is?.waits?.release !== release || is.waits.spec !== spec) throw new Error('Another version waits by now. Please look again')
  if (is.now !== release) {
    if (spec !== was.spec) {
      const [checker, second, before, after] = await Promise.all([was.checker, was.second, was.spec, spec].map(async ref => {
        const bytes = ref === undefined ? null : await app.content.get(parseCasRef(ref)) ?? await bytesOf(app, releases, ref)
        if (!bytes) throw new Error('This device does not have all of the new version yet')
        return bytes
      })) as [Uint8Array, Uint8Array, Uint8Array, Uint8Array]
      onlyItsWords(before, after)
      await rebind(app, releases, { config: await asksOf(app.cas, { checker, second }, after) })
    }
    const asksNow = boundTo(app, releases).config as Asks
    const hash = parseCasRef(release)
    try {
      const programHash = await showAppRelease(app, releases, hash, asksNow)
      await say(app, releases, id(), 'release', { release, holds: true }, [hash, programHash])
    } catch (error) {
      if (spec !== was.spec) await rebind(app, releases, { config: was })
      throw String((error as { code?: unknown }).code).startsWith('app:not_proved') ? new Error('Its proof does not hold for what it says of itself, so the page stays as it was') : error
    }
  }
  if (is.waits.changes) {
    const { program } = (await queryReleased(app, releases))!, bytes = await bytesOf(app, releases, program)
    if (!bytes) throw new Error('This device does not have the new version yet')
    const { reducer } = makeApp(new TextDecoder().decode(bytes), module)
    if (reducer === null) throw new Error('The new version has no topic of its own')
    await rebind(app, rules, { module: casRef(await app.cas.put(new TextEncoder().encode(reducer), [], 'public')) })
  }
  await say(app, releases, id(), 'over', { over: release }, [])
}
/** An owner turns down what waits. */
export async function leaveRelease(app: LogApplicationSession, topic: string, release: string, id: string): Promise<void> { await say(app, topic, id, 'over', { over: release }, []) }
