/**
 * A live run of a topic: its own reducer, run tick by tick on inputs that go over direct links, unsigned, and shown at once. The log
 * gets one ordinary command for the segments somebody did something in, which the same reducer runs again. Nobody signs, publishes or
 * waits for anything on a tick, and nothing at all is done while no tick, input or correction is due.
 *
 * The reducer takes part with one command (`live` unless named otherwise) whose input is a `LiveCommand`. It has to
 *
 * - refuse one whose `from` is not the tick its state is at (`from` is absent only beside `sum`),
 * - run its rows in order, one input for each seat, so that two commands after one another come to what one with the rows of both
 *   comes to; an input it can't use counts as none and is never refused,
 * - refuse one with a `digest` that its new state doesn't have,
 * - answer `sum` with a `LiveSum` as its `result`, and `out` with a `LiveOut`: neither is ever part of the state, and
 * - go by its state, its config and the rows alone. Live it is told no author, no time, no rights and no other topic.
 *
 * ```js
 * case 'live': {
 *   const { from, runs, digest, out, sum } = tx.payload
 *   if (sum) return { ok: true, keep: true, result: { tick: state.tick, digest: digestOf(state), seats: state.seats } }
 *   if (from !== state.tick) ctx.reject('live_tick')
 *   for (const [count, row] of runs) for (let i = 0; i < count; i++) state = tick(state, row)
 *   if (digest !== undefined && digest !== digestOf(state)) ctx.reject('live_digest')
 *   return { ok: true, state, ...(out && { result: { picture: draw(state) } }) }
 * }
 * ```
 *
 * The state holds no inputs, so it stays as big as the game is: the log has them in its commands. What the topic's state is after
 * such a command is what a late joiner starts from, with the record since from the keeper's link. Big files that are only read are
 * named by their digest in the config or the state.
 *
 * Nothing here gives anybody a right. A frame counts only if it came over a link, from who holds a seat in the log's state and may
 * write to the topic now. What isn't in the log counts for nothing there: whoever sees the log say something else goes on from that.
 */
import type { ContentAddressedStore } from '@chronolog/records'
import type { LogApplicationSession } from './log-application.js'
import type { ModuleProgram } from './log-programs.js'
import { boundReduce, reducerProgram, type LiveProgram } from './live-topic-program.js'
import { LiveClock, LiveRun, type LiveCounts, type LiveMay, type LiveReport, type LiveRunner, type LiveRunOptions, type LiveView } from './live-topic-run.js'
import { connectLiveRun, type LivePort } from './live-topic-worker.js'
import { topicPresenceViewers } from './log-topic-group.js'
import { unknownTopic } from './operation-error.js'

export { type LiveAsk, type LiveCommand, type LiveOut, type LiveProgram, type LiveRows, type LiveRuns, type LiveSum } from './live-topic-program.js'
export type { LiveCounts, LiveFrame, LiveWatch } from './live-topic-run.js'
export { serveLiveTopic, type LivePort } from './live-topic-worker.js'

export interface LiveTopicOptions extends Omit<LiveRunOptions, 'self'> {
  readonly topic: string
  /** The reducer's command (default `live`). */
  readonly command?: string
  /** The reducer declares its commands (`defineReducer`): it is given `{ command, arguments }`. */
  readonly named?: boolean
  /** Ticks in a second (default 30). Everybody has to name the same. */
  readonly hz?: number
  /** Where it runs: a worker that called `serveLiveTopic`. Without one it runs in this thread. */
  readonly worker?: LivePort
  /** Run this instead of calling the reducer: a program that comes to the reducer's states by itself, such as a process with a memory. With a `worker`, one that it was given by name. */
  readonly program?: LiveProgram | { readonly name: string; readonly args?: unknown }
  /** Something went wrong beside a tick: a stretch the log refused, or one that is too much work for one command. The run goes on. */
  readonly onFault?: (error: Error) => void
  readonly signal?: AbortSignal
}

export interface LiveOutput<P = unknown> {
  /** What to show now. */
  readonly picture: P
  /** What happened in ticks that ran for the first time, such as sounds. */
  readonly events: readonly unknown[]
}

export interface LiveTopic<P = unknown> extends Omit<LiveView, 'counts'> {
  /** This device's seat, or -1: it watches. */
  readonly seat: number
  readonly counts: LiveCounts & { readonly steps: number; readonly frames: number; readonly commands: number; readonly refused: number }
  /**
   * Call it as often as the page draws. It goes on by the ticks that are due with this device's input, takes what was heard, and
   * tells the others. Null: nothing was due, or nothing changed.
   */
  step(input: unknown): Promise<LiveOutput<P> | null>
  /** Put in the log what there is so far, without waiting for the end of the segment. It returns though the run goes on meanwhile. */
  seal(): Promise<void>
  /** Stop. What isn't in the log is gone here unless `seal` came first. */
  close(): void
}

const EVERY = Number.MAX_SAFE_INTEGER
/** Frames in a second at most, and so many at once after a lull: the last of them is kept for something newly done. */
const FRAMES = 18, BURST = 3
/** While others are there and nothing is new, so often. */
const STILL_HERE_MS = 1000
const WATCH_MS = 10_000
/** So many frames wait for the next step. A page that isn't drawn takes none; the oldest go then, and the keeper sends what this device lacks. */
const MAX_HEARD = 1024

/** What was played is kept on this device so often, until the log has it (`LiveKept`). */
const KEEP_MS = 250

/**
 * Open a live run of `topic` from its state in the log, and from what this device played since, if its page ended before that was in the
 * log. Everybody who takes part opens one with the same options.
 */
export async function openLiveTopic<P = unknown>(app: LogApplicationSession, options: LiveTopicOptions): Promise<LiveTopic<P>> {
  const { topic, command = 'live', named, hz = 30, worker, program: own, onFault, signal, ...rest } = options
  const { session } = app, domain = session.domainOf(topic)
  if (!session.hasTopic(topic)) throw unknownTopic(topic)
  await session.arrived([domain], signal)
  const maxFuel = session.factFuel(domain), segment = options.segment ?? 600
  const runOptions: LiveRunOptions = { ...rest, self: app.id }, now = (): number => performance.now()
  /** The topic's state as a query sees it, which a device that has just opened may still have to load. */
  const logged = async (): Promise<unknown> => {
    await session.flushDeferredFolds(domain)
    const engine = session.getEngine(domain).ahead
    await engine.hydrateTopics([topic])
    return engine.getTopicState(topic)
  }
  /** What a run in a worker reads: what is here, and the rest from whoever has it. So nobody has to bring all of a program's files before it opens. */
  const content: Pick<ContentAddressedStore, 'getStoredMany'> = {
    async getStoredMany(asked) {
      const got = await app.cas.getStoredMany(asked), lacking = asked.filter((_, i) => got[i] === null)
      if (lacking.length === 0) return got
      // (What nobody gives is missing, and the program says so)
      await session.fetchForTopic(topic, [...new Set(lacking.map(({ hash }) => hash))]).catch(() => undefined)
      const came = await app.cas.getStoredMany(lacking)
      let at = 0
      return got.map(node => node ?? came[at++] ?? null)
    },
  }
  const stop = new AbortController()
  const fault = (cause: unknown): void => { if (!stop.signal.aborted) onFault?.(cause instanceof Error ? cause : new Error(String(cause))) }

  // A command of the log has to fit what one may cost: a long idle stretch then takes several
  let fuelPerTick = 0, heavy = false
  const spent = (fuel: number): void => {
    fuelPerTick = Math.max(fuelPerTick, fuel)
    if (heavy || fuelPerTick * segment <= maxFuel) return
    heavy = true
    fault(new Error(`LIVE_SEGMENT_TOO_HEAVY: ${segment} ticks of ${topic} take more than the ${maxFuel} fuel of one command`))
  }
  const most = (): number => fuelPerTick === 0 ? EVERY : Math.max(1, Math.floor(maxFuel * 0.9 / fuelPerTick))
  const bound = (): ModuleProgram => {
    const program = session.programOf(topic)
    if (program === undefined || !('reduce' in program)) throw new Error(`LIVE_TOPIC_UNBOUND:${topic}`)
    return program
  }
  const at = { domain, topic, label: session.getEngine(domain).label, command, ...(named === undefined ? {} : { named }), maxFuel }
  let run: LiveRunner, view: LiveView
  const kept = await session.keptLive(topic)
  let known = await logged()
  if (worker !== undefined) {
    const named = own as { readonly name: string; readonly args?: unknown } | undefined
    const source = named === undefined ? { binding: session.bindings().find(b => b.domain === domain && b.topics.includes(topic)) ?? bound().binding, logId: session.logId, at } : { program: named.name, args: named.args }
    ;({ run, view } = await connectLiveRun(worker, source, runOptions, known, content, spent, kept))
  } else {
    const here = await LiveRun.open(own as LiveProgram | undefined ?? reducerProgram(boundReduce(bound, at, spent)), runOptions, known, kept)
    run = here
    view = here.view()
  }
  stop.signal.addEventListener('abort', () => { run.close() }, { once: true })
  if (signal?.aborted === true) { stop.abort(); signal.throwIfAborted() }
  signal?.addEventListener('abort', () => { stop.abort() }, { once: true, signal: stop.signal })

  // What each may do, asked again whenever the log's authority changed
  let version = session.authority?.version
  const rights = new Map<string, LiveMay>(), silenced: string[] = []
  const mayOf = (author: string): LiveMay => {
    let may = rights.get(author)
    if (may === undefined) {
      const can = (word: string): boolean => session.authority?.can(author, word, `topic:${topic}`, EVERY) ?? false
      rights.set(author, may = { write: can('write'), read: can('read') })
    }
    return may
  }
  const checkRights = (): void => {
    if (session.authority?.version === version) return
    version = session.authority?.version
    rights.clear()
    for (const id of view.seats) if (id !== null && !mayOf(id).write) { silenced.push(id); clock.forget(id) }
  }

  const clock = new LiveClock({ hz, delay: options.delay ?? 2, window: options.window ?? 14 }, view.tick, now())
  const seat = (): number => view.seats.indexOf(app.id)
  let heard: (readonly [string, unknown, LiveMay])[] = []
  const signals = app.signals.subscribe({ topics: [topic], signal: stop.signal })
  void (async () => {
    for await (const { via, authorId, payload } of signals) {
      const live = (payload as { live?: unknown } | null)?.live
      // Only a link says by itself who is at its other end
      if (live === undefined || via !== 'peer') continue
      checkRights()
      const may = mayOf(authorId)
      if (may.write && view.seats.includes(authorId)) clock.hear(authorId, live, now())
      heard.push([authorId, live, may])
      if (heard.length > MAX_HEARD) heard.splice(0, MAX_HEARD / 2)
    }
  })().catch(fault)

  // Frames: only while somebody else is there, only so often, and only if there is something to say
  const counts = { steps: 0, frames: 0, commands: 0, refused: 0 }
  let toldAt = -Infinity, told = '', lacks = true, keptAt = -Infinity, credit = BURST, creditAt = now()
  /** What this device did in its last tick, and whether it did something else since the last frame: that goes out at once, as the page may be gone before the next one. */
  let did = JSON.stringify(options.neutral), news = false
  /** The next step has something to show, whatever is due. */
  let fresh = true
  const others = (): boolean => topicPresenceViewers(app.presence.list(), topic).some(entry => entry.device !== app.id)
  const send = (live: unknown, to?: string): void => {
    counts.frames += 1
    app.signals.send(topic, { live }, { linksOnly: true, ttlMs: 5000, ...(to === undefined ? {} : { to }) }).catch(fault)
  }

  let following: Promise<void> = Promise.resolve()
  let due = false
  const follow = (): void => {
    if (due) return
    due = true
    following = following.then(async () => {
      due = false
      const state = await logged()
      if (stop.signal.aborted || state === known) return
      known = state
      const { rebased } = view.counts
      view = await run.logged(state)
      // It stands elsewhere now, which has to be shown though no tick is due and nobody is heard
      if (view.counts.rebased > rebased) fresh = true
    }).catch(fault)
  }
  stop.signal.addEventListener('abort', app.onChange(follow, { topics: [topic] }), { once: true })
  // What the log took while this opened was told to nobody
  follow()

  let sealing: Promise<void> | null = null, refusals = 0, notBefore = 0
  const seal = async (all: boolean): Promise<void> => {
    // With `all`: what there was when this began. While somebody else plays there is always more, so it can't go on until there is none
    let asked: number | undefined
    for (;;) {
      const part = await run.sealing(all, most()), before = view.sealed
      if (part === null || stop.signal.aborted) return
      const { kept, until, ...input } = part
      asked ??= until
      session.keepLive(topic, kept)
      const { outcome, rejectionCode, lacks } = await (await app.write(topic, command, named === true ? { command, arguments: input } : input)).materialized({ signal: stop.signal })
      if (outcome === 'accepted') { counts.commands += 1; refusals = 0 }
      else {
        // The topic went on otherwise: this run follows it, and tries again from there a little later
        counts.refused += 1
        notBefore = view.tick + Math.ceil(segment / 8) * 2 ** Math.min(refusals++, 6)
        fault(Object.assign(new Error(`LIVE_SEAL_REFUSED:${rejectionCode ?? ''}`), lacks === undefined ? {} : { lacks }))
      }
      follow()
      await following
      if (outcome !== 'accepted' || view.sealed <= before || all && view.sealed >= asked) return
    }
  }
  const sealOnce = (all: boolean): Promise<void> => {
    if (sealing !== null) return all ? sealing.then(() => sealOnce(true)) : sealing
    sealing = seal(all).finally(() => { sealing = null })
    return sealing
  }

  let busy: Promise<unknown> | null = null
  const take = async (input: unknown): Promise<LiveOutput<P> | null> => {
    const at = now()
    checkRights()
    const ticks = clock.due(view.tick, at, seat() >= 0), company = others()
    const watches = seat() < 0
    if (watches && company && (at - toldAt > WATCH_MS || (lacks && at - toldAt > STILL_HERE_MS))) { toldAt = at; lacks = false; send({ v: 1, w: 1 }) }
    credit = Math.min(BURST, credit + (at - creditAt) * FRAMES / 1000)
    creditAt = at
    if (ticks > 0 && !watches) {
      const does = JSON.stringify(input)
      news ||= does !== did
      did = does
    }
    const tell = !watches && company && credit >= (news ? 1 : 2)
    if (!fresh && ticks === 0 && heard.length === 0 && silenced.length === 0 && !(tell && (news || at - toldAt > STILL_HERE_MS))) return null
    fresh = false
    counts.steps += 1
    const came = heard
    heard = []
    const report: LiveReport = await run.step({ now: at, ticks, input, heard: came, silenced: silenced.splice(0), alone: !company, tell, keep: !watches && at - keptAt >= KEEP_MS, most: most() })
    view = report
    if (report.kept !== undefined && !stop.signal.aborted) { keptAt = at; session.keepLive(topic, report.kept) }
    lacks ||= report.lacks
    if (report.frames !== undefined) {
      const { all, to } = report.frames, says = JSON.stringify([report.tick, report.closed])
      if (says !== told || to.length > 0 || at - toldAt > STILL_HERE_MS) { told = says; toldAt = at; credit -= 1; send(all) }
      news = false
      for (const [author, frame] of to) send(frame, author)
    }
    if (report.keeps && report.sealable && sealing === null && report.tick >= notBefore) sealOnce(false).catch(fault)
    return report.out === undefined ? null : { picture: report.out.picture as P, events: report.out.events }
  }
  return {
    get tick() { return view.tick },
    get closed() { return view.closed },
    get sealed() { return view.sealed },
    get seats() { return view.seats },
    get keeps() { return view.keeps },
    get seat() { return seat() },
    get counts() { return { ...view.counts, ...counts } },
    async step(input) {
      stop.signal.throwIfAborted()
      // One step at a time: a call meanwhile has nothing due that this one doesn't take
      if (busy !== null) return null
      const done = take(input)
      busy = done
      try { return await done } finally { busy = null }
    },
    async seal() { await sealOnce(true) },
    close() { stop.abort() },
  }
}
