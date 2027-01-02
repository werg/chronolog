/**
 * What a Worker does for each tab that shows an app: it keeps the app's rules and the key, and is the only one who writes. The app itself runs apart (`workers.ts`).
 */
import type { Lacks, LogApplicationSession } from '@chronolog/peer-session/log-service'
import type { AppModule, Node, Read } from './app.js'
import { AppHost, type Apart, type Loaded } from './apart.js'
import { isBound } from './bind.js'
import { langFor, sameData, type Known, type PendingSheet, type Refusal, type Sign } from './guard.js'
import { keptHere, type Kept } from './kept.js'
import { appParts, type Part } from './proofs.js'
import { SentHere, type SentPage, type Standing } from './sent.js'
import type { Data } from './translate.js'
import { GuardWorkerController, type Did, type GuardFrame, type GuardStepResult } from './workers.js'

export type { Did, Known, Loaded, PendingSheet, Sign, Standing }
export const same = sameData

/**
 * Tells of a change in a log: the topics that changed, or null if it is who takes part and what they may do. A session says that by its status (`onChange` is for topics), and its status says much else too.
 */
function onMoved(app: LogApplicationSession, tell: (topics: readonly string[] | null) => void): () => void {
  let rules = app.session.authority?.version
  const ends = [app.onChange(change => { tell(change.changedTopics) }), app.onStatus(() => { const now = app.session.authority?.version; if (now !== rules) { rules = now; tell(null) } })]
  return () => { for (const end of ends) end() }
}

/** What somebody hears of a press that sent nothing. Null: they need not hear of it, since the same press sent something. */
export const said = (why: Refusal): string | null => (
  why.reason === 'unread' ? `Nothing was sent, because this could not be read there, or is not part of it: ${why.unread.map(t => t || 'a control without a name').join(', ')}`
    : why.reason === 'used' ? null
      : why.reason === 'changed' ? 'Nothing was sent, because this has just changed. Please look again.'
        : why.reason === 'barred' ? 'Nothing was sent. This can\u2019t be done now.'
          : 'Nothing was sent. This app asks for it in another way than its rules allow.'
)

/** What a tab is told: what changed on its screen, plus any Guard-owned Top-Layer confirmation sheet. */
export interface Shown {
  readonly tab: string
  readonly drawn: number
  readonly answered: number
  readonly top: readonly string[]
  readonly changed: Readonly<Record<string, Node>>
  readonly gone: readonly string[]
  readonly sheet: PendingSheet | null
  /** The language of this drawing, and all that the owner has words in. */
  readonly lang: string
  readonly langs: readonly string[]
  readonly trouble: string | null
  /** There is a newer release than what this tab shows. It has it once it opens the app again. */
  readonly newer: boolean
}
/** What a tab is asked for (`Ask`). It answers with `app.answer`. */
export interface Asked { readonly askedOf: string; readonly id: string; readonly kind: string; readonly of: unknown }
/** What a tab is told of what was sent from this device, once it has asked (`app.sent`), and each time that it changes. */
export interface ToldOfSent extends SentPage { readonly sentOf: string }
interface Tab {
  readonly host: AppHost
  readonly apart: Apart
  readonly controller: GuardWorkerController
  answered: number
  /** What languages its person reads, best first, as the page's own part of the tab says. An app has no say in it. */
  reads: readonly string[]
  places: ReadonlyMap<string, Node>
  top: readonly string[]
  trouble: string | null
}
const TABS = 32, SENT = 256, MOST_SHOWN = 1000, PICTURE = 8 * 2 ** 20
/** What a tab says that its person reads. */
const readsOf = (x: unknown): readonly string[] => (Array.isArray(x) ? x.filter(l => typeof l === 'string').slice(0, 32) : [])
const stopped = (error: unknown): string => `This app stopped, and what you did last may not have been sent. Load the page again to go on. ${error instanceof Error ? error.message : String(error)}`
const REFUSED = 'app:refused: '
const toHex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
/** The command name of every entry of an app. What it says is in the input. */
export const COMMAND = 'app'

/** What the Worker hands an extension (Tendriller's `worker-extensions.mjs`). */
export interface WorkerContext { readonly app: LogApplicationSession }

/** Hears what became of a command: why it was refused, or null if it was taken. */
export type Heard = (id: string, why: string | null) => Promise<void>
/** Asks whoever pressed for what this device can't give by itself, such as a signature of their passkey: the tab passes it on to the approval window. It rejects if they decline. */
export type Ask = (kind: string, of: unknown) => Promise<unknown>
/** `creator`: who began the log, on which the key hangs. `has`: whether this device knows the key. */
export interface PasskeyHere { readonly creator: string; readonly has: boolean }
/** Where an app's state is and its commands go. What it says is what the app goes by, so this is trusted. */
export interface World {
  /** If a passkey signs. `use`: with its public key, as the approval window gave it. */
  readonly passkey?: PasskeyHere & { use(publicKey: Uint8Array): Promise<void> } | undefined
  known(): Promise<Known | null>
  /** Whether it is another when these topics have changed. It is read again anyway when it changes who takes part in the log, or what they may do. */
  concerns(topics: readonly string[]): boolean
  /** If something of it lies outside this page's log: `changed` is called when that is another. Gives how to end that. */
  readonly watch?: ((changed: () => void) => () => void) | undefined
  /** `id`: what the entry is known by on this device (`operationId`). Gives why it was refused, or null if it was taken. */
  send(id: string, command: Data, sign: Sign, ask: Ask): Promise<string | null>
  /**
   * What becomes of what `send` wrote under this id, in the log that it went to: now, and each time that it changes, also after the page was opened anew. Null is told if there is no entry of it here.
   * Gives how to end that, or null for what is no entry that can be followed. Without this nobody is told that anything of it is final.
   */
  follow?(id: string, command: Data, tell: (is: Standing | null) => void): (() => void) | null
  /** What is proved of the programs that its commands go to, such as a ledger's. Nothing: it says nothing of them. */
  proofs?(): Promise<readonly Part[]>
  close(): void
}
/** Of several worlds, each part once. */
const partsOf = async (worlds: readonly World[]): Promise<readonly Part[]> => {
  const all = (await Promise.all(worlds.map(async w => await w.proofs?.() ?? []))).flat()
  return all.filter((p, i) => all.findIndex(x => same(x, p)) === i)
}
export type MakeWorld<C extends WorkerContext = WorkerContext> = (context: C, later: Heard) => Promise<World> | World

/** A missing right, for whoever pressed. */
const missing = ({ word, at }: Lacks): string => `This takes the right \u201c${word}\u201d ${at === 'page' ? 'on the whole page' : `at \u201c${at.replace(/^topic:/u, '')}\u201d`}, and that is missing here.`

const CODES: Readonly<Record<string, string>> = { late: 'It came after those who sign for this log had closed its time', withdrawn: 'The log withdrew it' }
/** Why a log didn't take something: in the words of the topic's rules if it was them, and otherwise in this page's. */
const whyNot = (code: string, lacks?: Lacks, reason?: string): string => (lacks !== undefined ? missing(lacks) : code.startsWith(REFUSED) ? code.slice(REFUSED.length) : CODES[code] ?? (reason === undefined ? code : `${reason} (${code})`))

/** What `World.follow` is for an entry in this log: `topic` is where it was written, and `id` the `operationId` that it was written under. All of it is what the log's session says. */
export function followEntry(app: LogApplicationSession, topic: string, id: string, tell: (is: Standing | null) => void): () => void {
  let over = new AbortController()
  const run = (): void => {
    over.abort()
    const { signal } = over = new AbortController()
    void (async () => {
      if (await app.operations.get(id) === null && !signal.aborted) tell(null)
      for await (const { opId, revisions, authorTimestampMs, materialized, finalized } of app.operations.subscribe({ operationId: id, signal })) {
        const { policy, sequence } = app.finality(topic), ends = policy !== null || sequence !== undefined
        const entry = { fact: opId, before: revisions.map(r => r.factId), dated: authorTimestampMs === null ? null : Number(authorTimestampMs) }
        tell(materialized === null ? { ...entry, is: 'pending' } : materialized.rejectionCode === 'undetermined' ? { ...entry, is: 'undetermined' } : materialized.outcome === 'rejected' ? { ...entry, is: 'refused', final: finalized, ends, why: whyNot(materialized.rejectionCode ?? '', materialized.lacks, materialized.rejectionReason) }
          : finalized ? { ...entry, is: 'final' } : { ...entry, is: 'taken', ends })
      }
    })().catch(() => {})
  }
  run()
  // What is final isn't followed any more, and in one case a log goes back behind it
  const deaf = app.onGivenUp(run)
  return () => { deaf(); over.abort() }
}

/** For an app over a topic that has its rules (`Ui.Rules`, `bindRules`). */
export const ofTopic = (topic: string): MakeWorld => ({ app }, later) => {
  const refused = async (id: string, code: string, lacks?: Lacks, reason?: string): Promise<string> => { await app.acknowledgeRefusal(id); return whyNot(code, lacks, reason) }
  const deaf = app.onRefusal(({ operationId, code, lacks, reason, withdrawn }) => { if (!withdrawn && mine.has(operationId)) refused(operationId, code, lacks, reason).then(said => later(operationId, said)).catch(() => {}) }), mine = new Set<string>()
  return {
    known: async () => isBound(app, topic) ? { state: await app.query<Data>(topic, null), me: app.members().find(m => m.principalHex === app.identity.id)?.accountId ?? app.identity.id } : null,
    concerns: topics => topics.includes(topic),
    async send(id, command) {
      mine.add(id)
      for (const old of [...mine].slice(0, -SENT)) mine.delete(old)
      const done = await (await app.submit({ updates: [{ topic, command: COMMAND, input: command }], operationId: id, approved: true })).materialized()
      return done.outcome === 'rejected' ? await refused(id, done.rejectionCode ?? 'The log refused it', done.lacks, done.rejectionReason) : null
    },
    follow: (id, _, tell) => followEntry(app, topic, id, tell),
    close: deaf,
  }
}

/** For an app over all three (`Ui.Together`). Who somebody is, the topic says: that is the one of the three that goes by it. */
export function together<C extends WorkerContext>(ledger: MakeWorld<C>, topic: MakeWorld<C>, log: MakeWorld<C>): MakeWorld<C> {
  return async (context, later) => {
    const worlds = { ledger: await ledger(context, later), topic: await topic(context, later), log: await log(context, later) }, all = Object.values(worlds)
    return {
      get passkey() { return worlds.ledger.passkey },
      async known() {
        const [ledger, topic, log] = await Promise.all(all.map(w => w.known()))
        return ledger && topic && log ? { me: topic.me, state: { ledger: ledger.state, topic: topic.state, log: log.state } } : null
      },
      concerns: topics => all.some(w => w.concerns(topics)),
      watch(changed) { const ends = all.map(w => w.watch?.(changed)); return () => { for (const end of ends) end?.() } },
      async send(id, command, sign, ask) {
        const [to, it] = command as readonly [keyof typeof worlds, Data]
        return await worlds[to].send(id, it, sign, ask)
      },
      follow(id, command, tell) {
        const [to, it] = command as readonly [keyof typeof worlds, Data]
        return worlds[to].follow?.(id, it, tell) ?? null
      },
      proofs: async () => partsOf(all),
      close() { for (const w of all) w.close() },
    }
  }
}

/** One of several of a kind, such as a ledger in another log. `name`: what the page calls it, without a colon, and no two the same. */
export interface One<C extends WorkerContext = WorkerContext> { readonly name: string; readonly context: C; readonly world: MakeWorld<C> }
/**
 * For an app over any number of a kind (`Signed.many`): a command goes to the one that it names, and what that one has says what it means.
 * `those` is asked each time, so there can be more of them, or fewer, while the page is open. One that can't be read now isn't shown, and nothing goes there.
 */
export function several<C extends WorkerContext>(those: (context: C) => Promise<readonly One<C>[]>): MakeWorld<C> {
  return async (context, later) => {
    const open = new Map<string, { readonly of: One<C>; readonly world: World; readonly end: () => void }>(), watching = new Set<() => void>(), changed = () => { for (const tell of watching) tell() }
    let last: Promise<readonly string[]> = Promise.resolve([])
    const drop = (name: string): void => { const it = open.get(name); open.delete(name); it?.end(); it?.world.close() }
    /** One after the other, so that nothing is opened twice. */
    const look = async (): Promise<readonly string[]> => {
      const now = await those(context), names = new Set(now.map(it => it.name))
      if (names.size !== now.length || [...names].some(name => name.includes(':'))) throw new Error('What a page calls each of them has to be without a colon, and no two the same')
      for (const [name, { of }] of open) if (!now.some(it => it.name === name && it.context === of.context)) drop(name)
      for (const of of now) {
        if (open.has(of.name)) continue
        const world = await of.world(of.context, later), { app } = of.context
        const ends = [app === context.app ? null : onMoved(app, topics => { if (topics === null || world.concerns(topics)) changed() }), world.watch?.(changed)]
        open.set(of.name, { of, world, end: () => { for (const end of ends) end?.() } })
      }
      return [...names]
    }
    const lacks = (): World['passkey'] => { const all = [...open.values()].flatMap(it => it.world.passkey ?? []); return all.find(it => !it.has) ?? all[0] }
    await (last = look())
    return {
      get passkey() { return lacks() },
      async known() {
        const names = await (last = last.then(look, look))
        const all = await Promise.all(names.map(async name => { const it = await open.get(name)?.world.known().catch(() => null); return it ? [{ name, me: it.me, state: it.state }] : [] }))
        return { me: '', state: all.flat() }
      },
      concerns: topics => [...open.values()].some(it => it.of.context.app === context.app && it.world.concerns(topics)),
      watch(tell) { watching.add(tell); return () => { watching.delete(tell) } },
      async send(id, command, sign, ask) {
        const { name, it } = command as { readonly name: string; readonly it: Data }, to = open.get(name)
        return to ? await to.world.send(id, it, sign, ask) : `${name} isn\u2019t there any more`
      },
      follow(id, command, tell) {
        const { name, it } = command as { readonly name: string; readonly it: Data }
        return open.get(name)?.world.follow?.(id, it, tell) ?? null
      },
      proofs: async () => partsOf([...open.values()].map(it => it.world)),
      close() { for (const name of [...open.keys()]) drop(name); watching.clear() },
    }
  }
}

/** The ledger of a page that has none (`Owner.none`). */
export const noLedger: MakeWorld = () => ({ known: async () => ({ me: '', state: 'nothing' }), concerns: () => false, send: async () => 'This page has no ledger', close() {} })

/** Where a Worker has its app from. `get` gives the same one as long as it is the same app, and null if there is none yet. */
export interface Source {
  get(app: LogApplicationSession): Promise<Loaded | null>
  readonly topic?: string
  /** If other apps are offered for this page: those, and picking one for this device (`chosen` in `local-verify.ts`). Null: the page's own. */
  others?(app: LogApplicationSession): Promise<Others>
  choose?(app: LogApplicationSession, release: string | null): Promise<void>
  /** Holds every app of this page on this device to one law more, a spec as `ui spec` makes it, or by its name no longer to that one. */
  ask?(app: LogApplicationSession, law: Uint8Array | string): Promise<void>
}
export interface Others { readonly others: Readonly<Record<string, { readonly title: string; readonly by: string; readonly at: number }>>; readonly chosen: string | null; /** This person's own, by name. Absent where there can be none. */ readonly laws?: readonly string[] }
/** `code`: the text of the same module, which a browser runs apart. `twin`: the same without shortcuts. */
export const bundled = (lean: AppModule, code: string | null = null, twin: AppModule | null = null): Source => { const it: Loaded = { lean, code, twin }; return { get: async () => it } }

/** All that a page's Worker needs: `export default provedApp(released(…), ofTopic(…))`. `kept`: where this device keeps what its person sent. */
export function provedApp<C extends WorkerContext>(source: Source, makeWorld: MakeWorld<C>, { kept = keptHere }: { readonly kept?: Kept } = {}) {
  return async (context: C) => {
    const { app } = context
    const tabs = new Map<string, Tab>(), waiting = new Map<string, readonly string[]>(), hear = new Set<(message: Shown | Asked | ToldOfSent) => void>(), asked = new Map<string, { readonly tab: string; readonly gives: (answer: unknown) => void; readonly refuses: (why: Error) => void }>()
    let host: AppHost | null = null

    const emitFrame = (id: string, tab: Tab, frame: GuardFrame): void => {
      const { drawn, places, top, sheet, lang } = frame, changed: Record<string, Node> = {}, kept = new Map<string, Node>()
      for (const [at, node] of places) {
        const was = tab.places.get(at)
        if (was && same(was, node)) kept.set(at, was)
        else { changed[at] = node; kept.set(at, node) }
      }
      const gone = [...tab.places.keys()].filter(at => !places.has(at))
      tab.places = kept; tab.top = top
      for (const tell of hear) tell({ tab: id, drawn, answered: tab.answered, top, changed, gone, sheet, lang, langs: tab.controller.guard.langs, trouble: tab.trouble, newer: tab.host !== host })
    }

    /** Shows what comes of it. If the app stopped, then that is what the tab hears, and the others go on. */
    const shows = async (id: string, tab: Tab, frame: Promise<GuardFrame>): Promise<void> => {
      let is: GuardFrame
      try { is = await frame } catch (error) { is = tab.controller.frame; tab.trouble = stopped(error) }
      if (tabs.get(id) === tab) emitFrame(id, tab, is)
    }

    let looking: Promise<void> | null = null, changed = false, over = false
    const refresh = (): Promise<void> => {
      changed = true
      return looking ??= (async () => {
        try {
          while (changed && !over) {
            changed = false
            const known = await world.known()
            if (known && !over) await Promise.all([...tabs].filter(([, tab]) => tab.controller.gone === null).map(([id, tab]) => shows(id, tab, tab.controller.told({ ...known, lang: langFor(tab.controller.guard.langs, tab.reads) }))))
          }
        } finally { looking = null }
      })()
    }
    const dropTab = (id: string): void => {
      const old = tabs.get(id)
      old?.apart.close()
      tabs.delete(id)
      for (const [ask, { tab, refuses }] of asked) if (tab === id) { asked.delete(ask); refuses(new Error('The page was closed before.')) }
    }
    const tab = (id: string, host: AppHost, reads: readonly string[]): void => {
      const apart = host.open(why => {
        controller.stopped(why)
        // Nobody may wait for an answer just now. The tab hears it all the same
        const it = tabs.get(id)
        if (it?.controller === controller) { it.trouble = stopped(new Error(why)); emitFrame(id, it, controller.frame) }
      }), controller = new GuardWorkerController(host.loaded, apart.port, () => { host.stop('It does not answer any more.') })
      dropTab(id)
      tabs.set(id, { host, apart, controller, answered: 0, reads, places: new Map(), top: [], trouble: null })
      for (const old of [...tabs.keys()].slice(0, -TABS)) dropTab(old)
    }
    const look = async (): Promise<void> => {
      let is: Loaded | null
      try { is = await source.get(app) } catch (error) {
        const trouble = `This device can't load the app. ${error instanceof Error ? error.message : String(error)}`
        for (const id of waiting.keys()) for (const tell of hear) tell({ tab: id, drawn: 0, answered: 0, top: [], changed: {}, gone: [], sheet: null, lang: '', langs: [], trouble, newer: false })
        return
      }
      if (is === null || is === host?.loaded) return
      host = new AppHost(is)
      for (const [id, reads] of waiting) tab(id, host, reads)
      waiting.clear()
      if (tabs.size > 0) await refresh()
    }
    /** Who shows what was sent from here, and how many of it. */
    const readers = new Map<string, number>()
    let telling = false, more = false
    const tellSent = async (): Promise<void> => {
      more = true
      if (telling) return
      telling = true
      try {
        while (more && !over) {
          more = false
          for (const [sentOf, most] of readers) {
            const page = await here.page(most)
            // It may show more by now, or nothing any more
            if (readers.get(sentOf) !== most) more = true
            else for (const tell of hear) tell({ sentOf, ...page })
          }
        }
      } finally { telling = false }
    }
    const sent = new Map<string, { readonly command: Data; readonly tab: Tab; readonly tabId: string }>()
    const heard: Heard = async (id, why) => {
      const it = sent.get(id)
      if (!over) await here.answered(id, why, why === null || !it ? null : it.tab.controller.inWords(it.command, why))
      if (!it || over) return
      if (why !== null) sent.delete(id)
      it.tab.trouble = null
      if (tabs.get(it.tabId) === it.tab) await shows(it.tabId, it.tab, it.tab.controller.answered(it.command, why))
      await refresh()
    }
    const askTab = (tab: string): Ask => (kind, of) => new Promise((gives, refuses) => {
      if (!tabs.has(tab)) return refuses(new Error('The page was closed before.'))
      const id = crypto.randomUUID()
      asked.set(id, { tab, gives, refuses })
      for (const tell of hear) tell({ askedOf: tab, id, kind, of })
    })
    const send = async ({ command, sign, sentence }: Extract<GuardStepResult, { kind: 'send' }>, id: string, tab: Tab, count: number): Promise<void> => {
      const answer = () => { tab.answered = Math.max(tab.answered, count) }, operationId = toHex(crypto.getRandomValues(new Uint8Array(16)))
      sent.set(operationId, { command, tab, tabId: id })
      for (const old of [...sent.keys()].slice(0, -SENT)) sent.delete(old)
      tab.trouble = null
      await here.add(operationId, command, sentence)
      let why: string | null
      try { why = await world.send(operationId, command, sign, askTab(id)) } catch (error) {
        answer()
        tab.trouble = `This device could not write that to the log. ${error instanceof Error ? error.message : String(error)}`
        emitFrame(id, tab, tab.controller.frame)
        await here.answered(operationId, tab.trouble, null)
        return
      }
      answer()
      await heard(operationId, why)
    }
    const world = await makeWorld(context, heard), here = new SentHere(app, kept, (id, command, tell) => world.follow?.(id, command, tell) ?? null, () => { tellSent().catch(() => {}) })
    const elsewhere = world.watch?.(() => { if (tabs.size > 0) refresh().catch(() => {}) })
    const stop = onMoved(app, topics => {
      if (waiting.size > 0 || (source.topic !== undefined && topics?.includes(source.topic))) look().catch(() => {})
      // What somebody may do can be in any world, so each is asked again
      if (tabs.size > 0 && (topics === null || world.concerns(topics))) refresh().catch(() => {})
    })
    await look()
    const open = (id: string): Tab => {
      const tab = tabs.get(id)
      if (!tab) throw Object.assign(new Error('This app is not open here'), { code: 'APP_NOT_OPEN' })
      return tab
    }
    const done = async (id: string, tab: Tab, count: number, step: Promise<GuardStepResult>): Promise<boolean> => {
      let is: GuardStepResult = null
      tab.trouble = null
      try { is = await step; if (is?.kind === 'refused') tab.trouble = said(is.why) } catch (error) { tab.trouble = stopped(error) }
      if (is?.kind !== 'send') tab.answered = Math.max(tab.answered, count)
      emitFrame(id, tab, is ? is.frame : tab.controller.frame)
      if (is?.kind === 'send') void send(is, id, tab, count)
      return is !== null && is.kind !== 'refused'
    }
    /** Public content of the log, while an app has it on the screen. */
    const picture = async (id: string, hash: string): Promise<Uint8Array | null> => {
      if (![...open(id).places.values()].some(({ is }) => is.cas === hash)) return null
      const bytes = await app.content.get(hash, { length: PICTURE + 1 })
      return bytes && bytes.length <= PICTURE ? bytes : null
    }
    const methods = {
      /** `reads`: the languages that somebody reads, best first. Which of the owner's they get is worked out here. */
      open: async (id: string, reads?: unknown): Promise<void> => {
        if (!host) { waiting.set(id, readsOf(reads)); return await look() }
        tab(id, host, readsOf(reads))
        await refresh()
      },
      /** From here on they read these. All of the tab is drawn anew, and what stood there before sends nothing any more. */
      speak: async (id: string, reads: unknown): Promise<void> => {
        if (waiting.has(id)) { waiting.set(id, readsOf(reads)); return }
        open(id).reads = readsOf(reads)
        await refresh()
      },
      did: async (id: string, count: number, did: Did): Promise<boolean> => { const tab = open(id); return await done(id, tab, count, tab.controller.did(id, did)) },
      /** The button of a sheet was pressed. */
      confirm: async (id: string, count: number, sheet: string, press: number, read: Read): Promise<boolean> => { const tab = open(id); return await done(id, tab, count, tab.controller.confirm(id, sheet, press, read)) },
      cancel: async (id: string, sheet: string): Promise<void> => { const tab = open(id); tab.trouble = null; emitFrame(id, tab, tab.controller.cancelSheet(id, sheet)) },
      /** Any code may ask for a command. The Guard's sheet says what it is, and only somebody's hand on that sends it. */
      propose: async (id: string, command: Data): Promise<PendingSheet | null> => {
        const tab = open(id), sheet = tab.controller.propose(id, command)
        emitFrame(id, tab, tab.controller.frame)
        return sheet
      },
      /** Once for each thing it was asked for. `why`: there is no answer, and why not. Whoever asked checks what this says. */
      answer: async (id: string, ask: string, answer: unknown, why: string | null): Promise<boolean> => {
        const it = asked.get(ask)
        if (it?.tab !== id) return false
        asked.delete(ask)
        if (why === null) it.gives(answer); else it.refuses(new Error(String(why).slice(0, 200)))
        return true
      },
      passkey: async (id: string): Promise<PasskeyHere | null> => { if (!waiting.has(id)) open(id); return world.passkey ? { creator: world.passkey.creator, has: world.passkey.has } : null },
      usePasskey: async (id: string, publicKey: Uint8Array): Promise<void> => { if (!waiting.has(id)) open(id); await world.passkey?.use(publicKey); await refresh() },
      close: async (id: string): Promise<void> => { dropTab(id); waiting.delete(id); readers.delete(id) },
      /** The last that was sent from this device, whether or not there is an app to show. From here on the tab hears of each change of it (`ToldOfSent`). */
      sent: async (id: string, most: unknown): Promise<SentPage> => {
        const many = Math.min(MOST_SHOWN, Math.max(1, Math.trunc(Number(most)) || 1))
        readers.delete(id); readers.set(id, many)
        for (const old of [...readers.keys()].slice(0, -TABS)) readers.delete(old)
        return await here.page(many)
      },
      /** What is proved of what runs here, and by what it is known (`proofs.ts`). */
      proofs: async (id: string): Promise<readonly Part[]> => {
        const { lean, twin, proofs } = open(id).host.loaded
        return [...await proofs?.() ?? appParts({ module: lean.app.replace(/\.app$/u, ''), release: null, theorems: [], here: false }, twin !== null), ...await partsOf([world])]
      },
      others: async (): Promise<Others> => { return await source.others?.(app) ?? { others: {}, chosen: null } },
      /** For this device alone. It rejects if the app has no proof of what the log asks, and then all stays as it is. The tab has it once it opens the app again. */
      choose: async (release: string | null): Promise<void> => {
        if (!source.choose) throw new Error('This page has no other apps')
        await source.choose(app, release)
        await look()
        await refresh()
      },
      /** It rejects if the app that runs has no proof of that law, and then all stays as it is. */
      ask: async (law: Uint8Array | string): Promise<void> => {
        if (!source.ask) throw new Error('This page can be held to no laws of your own')
        await source.ask(app, law)
        await look()
        await refresh()
      },
    }
    return {
      methods: { 'app.open': methods.open, 'app.speak': methods.speak, 'app.did': methods.did, 'app.confirm': methods.confirm, 'app.cancel': methods.cancel, 'app.propose': methods.propose, 'app.answer': methods.answer, 'app.passkey': methods.passkey, 'app.usePasskey': methods.usePasskey, 'app.picture': picture, 'app.sent': methods.sent, 'app.close': methods.close, 'app.proofs': methods.proofs, 'app.others': methods.others, 'app.choose': methods.choose, 'app.ask': methods.ask },
      access: { 'app.open': 'read', 'app.speak': 'read', 'app.did': 'write', 'app.confirm': 'write', 'app.cancel': 'write', 'app.propose': 'write', 'app.answer': 'write', 'app.passkey': 'read', 'app.usePasskey': 'write', 'app.picture': 'read', 'app.sent': 'read', 'app.close': 'read', 'app.proofs': 'read', 'app.others': 'read', 'app.choose': 'read', 'app.ask': 'read' } as const,
      subscribe(tell: (shown: unknown) => void) { hear.add(tell); return () => { hear.delete(tell) } },
      close() { over = true; stop(); elsewhere?.(); here.close(); world.close(); for (const id of [...tabs.keys()]) dropTab(id) },
    }
  }
}
