/**
 * The Guard's side of an app that runs apart. It has the state that the owner's rules go by, what was drawn of it, the owner's sentences on what sends, and the sheets. All that
 * comes from the app (`app-side.ts`) is a drawing or a wish: an app that is broken can draw nonsense and stop, but it can't send, nor say what a command means.
 */
import type { AppModule, Event, Node, Read, Reason, Sentence } from './app.js'
import type { AppRawDrawing, AppToGuard, GuardToApp, PortLike } from './app-side.js'
import { CommandGuard, type Decision, type PendingSheet, type Reading, type Refusal, type Sign } from './guard.js'
import type { Data } from './translate.js'

const SEEN = 256
/** After so long without an answer an app isn't slow, but stuck. */
const PATIENCE_MS = 20_000

export interface GuardFrame {
  readonly drawn: number
  readonly places: ReadonlyMap<string, Node>
  readonly top: readonly string[]
  readonly sheet: PendingSheet | null
  /** What it was drawn in. */
  readonly lang: string
}

export type GuardStepResult =
  | { readonly kind: 'local'; readonly frame: GuardFrame }
  | { readonly kind: 'send'; readonly command: Data; readonly sign: Sign; readonly sentence: Sentence; readonly frame: GuardFrame }
  | { readonly kind: 'sheet'; readonly sheet: PendingSheet; readonly frame: GuardFrame }
  | { readonly kind: 'refused'; readonly why: Refusal; readonly frame: GuardFrame }
  | null

/** What a tab says of a gesture. `name`: the handler that heard it. `drawn`: the drawing that somebody saw. `press`: which press of their hand it was. `read`: what stood where they acted, for what sends. */
export interface Did { readonly at: string; readonly name: string; readonly event: Event; readonly drawn: number; readonly press: number; readonly read: Read | null }

/**
 * Isolated **Guard Worker** host connected to a separate App Worker over `appPort`.
 * The Guard owns:
 * - authoritative state history (`drawn -> Known`)
 * - Guard-filled `node.sending` sentences (`drawn -> Map<at, Sentence>`)
 * - Rattle-proved `CommandGuard` (`guard.wasm`)
 * - pending Top-Layer confirmation sheets (`PendingSheet`)
 */
export class GuardWorkerController {
  readonly guard: CommandGuard
  #reqId = 0
  #rev = 0
  #drawn = 0
  #currentKnown: Reading | null = null
  #lastFrame: GuardFrame = { drawn: 0, places: new Map(), top: [], sheet: null, lang: '' }
  readonly #history = new Map<number, { readonly known: Reading; readonly rendered: ReadonlyMap<string, Sentence> }>()
  readonly #waiting = new Map<number, { readonly answer: (msg: AppToGuard) => void; readonly fail: (error: Error) => void }>()
  #gone: string | null = null
  #pendingSheet: { readonly sheet: PendingSheet; readonly pendingId: number | null } | null = null
  /** Strict FIFO serialization across async App Worker RPCs so concurrent clicks never race `Model` transitions (`no_second`). */
  #serial: Promise<unknown> = Promise.resolve()

  #enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.#serial.then(fn, fn)
    this.#serial = run.then(() => undefined, () => undefined)
    return run
  }

  /** `stuck`: is told if the app doesn't answer any more. */
  constructor({ lean, twin }: { readonly lean: AppModule; readonly twin: AppModule | null }, private readonly appPort: PortLike, private readonly stuck: () => void = () => { this.stopped('The app does not answer any more') }, private readonly patience = PATIENCE_MS) {
    this.guard = new CommandGuard(lean, twin)
    appPort.addEventListener('message', (event: MessageEvent<AppToGuard>) => {
      const msg = event.data, it = this.#waiting.get(msg.id)
      this.#waiting.delete(msg.id)
      if (msg.type === 'failed') it?.fail(new Error(msg.why)); else it?.answer(msg)
    })
    appPort.start?.()
  }

  /** The app is gone. Nothing comes from it any more, and nobody waits for it. */
  stopped(why: string): void {
    this.#gone ??= why
    const all = [...this.#waiting.values()]
    this.#waiting.clear()
    for (const { fail } of all) fail(new Error(why))
  }
  get gone(): string | null { return this.#gone }

  get frame(): GuardFrame { return this.#lastFrame }
  get pendingSheet(): PendingSheet | null { return this.#pendingSheet?.sheet ?? null }

  #rpc(msg: GuardToApp & { readonly id: number }): Promise<AppToGuard> {
    return new Promise((resolve, reject) => {
      if (this.#gone !== null) { reject(new Error(this.#gone)); return }
      const late = setTimeout(this.stuck, this.patience)
      this.#waiting.set(msg.id, { answer: is => { clearTimeout(late); resolve(is) }, fail: error => { clearTimeout(late); reject(error) } })
      this.appPort.postMessage(msg)
    })
  }

  /** Stamp an untrusted App Worker drawing with Guard-computed `means` sentences and record authoritative history. */
  #stamp(raw: AppRawDrawing): GuardFrame {
    const known = this.#currentKnown!
    const sends = new Map<string, Node['sending']>(), rendered = new Map<string, Sentence>(), whys = new Map<string, Reason>()
    for (const { at, kind, command } of raw.staticSends) {
      const sentence = this.guard.means(known, command)
      // The Guard asks for a sheet by itself, whatever place the app has for the command
      const is = sentence && (sentence.kind === kind || sentence.kind === 'sheet') ? { kind: sentence.kind, sentence } : null
      sends.set(at, is)
      if (is && is.kind !== 'sheet') rendered.set(at, is.sentence)
      const why = sentence ? null : this.guard.why(known, command)
      if (why !== null) whys.set(at, why)
    }
    const places = new Map<string, Node>()
    // Whatever an app itself says of `sending` and `why` goes. A field that sends on Enter can be written in all the same: the reason stands beside the button
    for (const [at, { el, is, on, inside }] of raw.places) {
      const why = on.some(([name, how]) => how === 'sendHere' && name === 'onClick') ? whys.get(at) : undefined
      places.set(at, { el, is, on, inside, ...(sends.has(at) ? { sending: sends.get(at)! } : {}), ...(why === undefined ? {} : { why }) })
    }
    const drawn = ++this.#drawn
    this.#history.set(drawn, { known, rendered })
    this.#history.delete(drawn - SEEN)
    this.#lastFrame = { drawn, places, top: raw.top, sheet: this.pendingSheet, lang: known.lang }
    return this.#lastFrame
  }

  told(known: Reading): Promise<GuardFrame> {
    return this.#enqueue(async () => {
      this.#currentKnown = known
      const id = ++this.#reqId, rev = ++this.#rev
      const reply = await this.#rpc({ type: 'state', id, rev, known })
      if (reply.type !== 'drawn') throw new Error(`Unexpected App Worker reply to state: ${reply.type}`)
      return this.#stamp(reply.drawing)
    })
  }

  answered(command: Data, why: string | null): Promise<GuardFrame> {
    return this.#enqueue(async () => {
      const id = ++this.#reqId
      const reply = await this.#rpc({ type: 'answered', id, command, why })
      if (reply.type !== 'drawn') throw new Error(`Unexpected App Worker reply to answered: ${reply.type}`)
      return this.#stamp(reply.drawing)
    })
  }

  /** `CommandGuard.inWords`, by what is known now. */
  inWords(command: Data, said: string): Reason | null { return this.#currentKnown && this.guard.inWords(this.#currentKnown, command, said) }

  #refused(why: Refusal): GuardStepResult { return { kind: 'refused', why, frame: this.#lastFrame } }

  did(tab: string, { at, name, event, drawn, press, read }: Did): Promise<GuardStepResult> {
    return this.#enqueue(async () => {
      if (!this.#currentKnown) return null
      const reply = await this.#rpc({ type: 'gesture', id: ++this.#reqId, at, name, event })
      if (reply.type === 'gesture.local') return { kind: 'local', frame: this.#stamp(reply.drawing) }
      if (reply.type !== 'gesture.send') return null
      const { command, pendingId } = reply, saw = this.#history.get(drawn)
      // Only what sends has to be what somebody saw, and nobody remembers that any more
      if (!saw) { this.#forget(pendingId); return this.#refused({ reason: 'changed' }) }
      const is = this.guard.check({ by: { tab, press, at }, now: this.#currentKnown, then: saw.known, stood: reply.placeKind === 'action' && event[0] === 'here' ? saw.rendered.get(at) : undefined, kind: reply.placeKind, command, seen: read })
      if (is.go === 'send') return await this.#go(is, pendingId)
      if (is.go === 'sheet') {
        if (this.#pendingSheet?.pendingId != null) this.#forget(this.#pendingSheet.pendingId)
        this.#pendingSheet = { sheet: is.sheet, pendingId }
        return { kind: 'sheet', sheet: is.sheet, frame: this.#lastFrame = { ...this.#lastFrame, sheet: is.sheet } }
      }
      this.#forget(pendingId)
      return this.#refused(is.why)
    })
  }

  #forget(pendingId: number): void { this.appPort.postMessage({ type: 'discard', pendingId } satisfies GuardToApp) }
  /** The app hears that its command goes out, and draws what comes of that for itself. */
  async #go({ command, sign, sentence }: Extract<Decision, { go: 'send' }>, pendingId: number | null): Promise<GuardStepResult> {
    const done = pendingId === null ? null : await this.#rpc({ type: 'commit', id: ++this.#reqId, pendingId })
    return { kind: 'send', command, sign, sentence, frame: done?.type === 'drawn' ? this.#stamp(done.drawing) : this.#lastFrame = { ...this.#lastFrame, sheet: this.pendingSheet } }
  }

  /** A command that no place of the app stands for (`CommandGuard.propose`). */
  propose(tab: string, command: Data): PendingSheet | null {
    if (!this.#currentKnown) return null
    const sheet = this.guard.propose(tab, this.#currentKnown, command)
    if (!sheet) return null
    if (this.#pendingSheet?.pendingId != null) this.#forget(this.#pendingSheet.pendingId)
    this.#pendingSheet = { sheet, pendingId: null }
    this.#lastFrame = { ...this.#lastFrame, sheet }
    return sheet
  }

  confirm(tab: string, id: string, press: number, read: Read | null): Promise<GuardStepResult> {
    return this.#enqueue(async () => {
      const it = this.#pendingSheet
      if (!it || it.sheet.id !== id || !this.#currentKnown) return null
      const is = this.guard.confirm({ by: { tab, press, at: id }, id, now: this.#currentKnown, seen: read })
      if (is.go === 'send') { this.#pendingSheet = null; return await this.#go(is, it.pendingId) }
      // Somebody who couldn't read all of it can try again. If it isn't what it was, the sheet goes
      if (is.go === 'no' && is.why.reason === 'changed') this.cancelSheet(tab, id)
      return is.go === 'no' ? this.#refused(is.why) : null
    })
  }

  cancelSheet(tab: string, sheetId: string): GuardFrame {
    const pending = this.#pendingSheet
    if (pending?.sheet.id === sheetId) {
      this.#pendingSheet = null
      if (pending.pendingId !== null) this.appPort.postMessage({ type: 'discard', pendingId: pending.pendingId } satisfies GuardToApp)
    }
    this.guard.cancel(tab, sheetId)
    this.#lastFrame = { ...this.#lastFrame, sheet: this.pendingSheet }
    return this.#lastFrame
  }
}
