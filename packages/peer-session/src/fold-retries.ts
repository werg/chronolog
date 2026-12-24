/**
 * When a fold that stopped is tried again without anybody asking (`LogSession.interruptedFolds`).
 *
 * One that lacks content goes on as soon as that is written to the store, whoever puts it there. Until then this device asks
 * for it again and again, in the end every two minutes: nothing tells when somebody else has it. A fault of the runtime is another matter. The step it happened in may take a minute and all of a phone's cores, and end the same way. So
 * such a step runs only while the page is visible, and after three times it rests, whatever else is folded meanwhile: the waits are long
 * from then on, unless something changed (its program, a claim by somebody else, content) or somebody asks for it.
 * A missing key and a step that waits for a claim say themselves when they came.
 */
import type { FoldInterruptedError } from '@chronolog/kernel'

const FIRST_MS = 500, LONGEST_MS = 2 * 60_000
/** How often a step that ends in a fault runs before it rests. */
export const FAULT_TRIES = 3
const REST_MS = 5 * 60_000, LONGEST_REST_MS = 60 * 60_000
/** A page that nobody looks at when a rest is over is looked at again after this. */
const HIDDEN_MS = 30_000

interface Fault {
  readonly domain: string
  /** The programs of the entry then. */
  readonly bound: string
  readonly error: FoldInterruptedError
  tries: number
  rest: ReturnType<typeof setTimeout> | null
}

export interface FoldRetriesHost {
  readonly visible: () => boolean
  /** Call `came` once one of these nodes is written to the store. The returned function ends the wait. */
  readonly whenWritten: (hashes: readonly string[], came: () => void) => () => void
  /** Fold these again. */
  readonly goOn: (domains: readonly string[]) => Promise<unknown>
}

export class FoldRetries {
  readonly #host: FoldRetriesHost
  /** By domain, what its fold stopped at, and the end of its wait for the content it lacks. */
  readonly #stopped = new Map<string, { readonly error: FoldInterruptedError; readonly end: () => void }>()
  /** How long the last try took that missing content set off. */
  readonly #tookMs = new Map<string, number>()
  /** By entry, the fault its programs ended in the last time. */
  readonly #faults = new Map<string, Fault>()
  #timer: ReturnType<typeof setTimeout> | null = null
  #waitMs = FIRST_MS
  #closed = false

  constructor(host: FoldRetriesHost) { this.#host = host }

  /** The programs of an entry are about to run. Throws the fault they ended in before, while they rest. */
  begin(factId: string, bound: () => string): void {
    const fault = this.#faults.get(factId)
    if (fault === undefined) return
    if (fault.bound !== bound()) this.folded(factId)
    else if (fault.rest !== null || !this.#host.visible()) throw fault.error
  }

  /** The programs of an entry ended in a fault. */
  failed(domain: string, error: FoldInterruptedError, bound: string): void {
    const factId = error.factId!, before = this.#faults.get(factId)
    // It did not run (`begin`)
    if (before !== undefined && error.cause === before.error) return
    if (before?.rest != null) clearTimeout(before.rest)
    const fault: Fault = { domain, bound, error, tries: (before?.tries ?? 0) + 1, rest: null }
    this.#faults.set(factId, fault)
    if (fault.tries >= FAULT_TRIES) this.#rest(fault, Math.min(REST_MS * 2 ** (fault.tries - FAULT_TRIES), LONGEST_REST_MS))
  }

  /** Whether the entry's programs rest. */
  rests(factId: string | undefined): boolean { return factId !== undefined && this.#faults.get(factId)?.rest != null }

  /** An entry is folded, or its programs are others now. */
  folded(factId: string): void {
    const rest = this.#faults.get(factId)?.rest
    if (rest != null) clearTimeout(rest)
    this.#faults.delete(factId)
  }

  /** The fold of `domain` ended: at `error`, or null once it holds everything. */
  ended(domain: string, error: FoldInterruptedError | null): void {
    const stopped = this.#stopped.get(domain), before = stopped?.error
    stopped?.end()
    this.#stopped.delete(domain)
    if (error === null) { this.#tookMs.delete(domain); this.lift(domain); return }
    if (this.#closed) return
    // It got further before it stopped again
    if (before?.factId !== error.factId || before?.reason !== error.reason) this.#waitMs = FIRST_MS
    // Any fold is a try, a sync's too: the wait begins again
    if (this.#timer !== null) clearTimeout(this.#timer)
    this.#timer = null
    this.#stopped.set(domain, { error, end: error.missing.length === 0 ? () => undefined : this.#host.whenWritten(error.missing, () => { this.#came(domain, error) }) })
    this.#soon()
  }

  /** What may have caused the faults of `domain` is another now, or somebody asks for it: nothing of it rests. */
  lift(domain: string): void {
    for (const [factId, fault] of [...this.#faults]) if (fault.domain === domain) this.folded(factId)
  }

  /** Another tab wrote to the store: what a fold lacks may be there. */
  async look(here: (hash: string) => Promise<boolean>): Promise<void> {
    for (const [domain, { error }] of [...this.#stopped]) if ((await Promise.all(error.missing.map(here))).includes(true)) this.#came(domain, error)
  }

  /** Somebody new may have what is missing: try now. */
  async now(): Promise<void> {
    if (this.#timer !== null) clearTimeout(this.#timer)
    this.#timer = null
    const due = this.#due()
    if (due.length > 0) await this.#host.goOn(due)
    this.#soon()
  }

  /**
   * What the fold of `domain` lacked is here. Of a tree that comes node by node the next one may be missing still, and each try
   * runs the step from its start: at most half of the time goes into tries.
   */
  #came(domain: string, error: FoldInterruptedError): void {
    later(this.#tookMs.get(domain) ?? 0, () => {
      if (this.#closed || this.#stopped.get(domain)?.error !== error) return
      const from = performance.now()
      void this.#host.goOn([domain]).catch(() => undefined).then(() => { if (this.#stopped.has(domain)) this.#tookMs.set(domain, performance.now() - from) })
    })
  }

  close(): void {
    this.#closed = true
    for (const { end } of this.#stopped.values()) end()
    if (this.#timer !== null) clearTimeout(this.#timer)
    for (const factId of [...this.#faults.keys()]) this.folded(factId)
  }

  #due(): string[] {
    return [...this.#stopped].flatMap(([domain, { error: { reason, factId } }]) =>
      (reason === 'missing-content' || (reason === 'host-fault' && !this.rests(factId) && this.#host.visible()) ? [domain] : []))
  }

  #soon(): void {
    if (this.#timer !== null || this.#closed || ![...this.#stopped.values()].some(({ error: { reason, factId } }) => reason === 'missing-content' || (reason === 'host-fault' && !this.rests(factId)))) return
    this.#timer = later(this.#waitMs, () => { void this.now().catch(() => undefined) })
    this.#waitMs = Math.min(2 * this.#waitMs, LONGEST_MS)
  }

  #rest(fault: Fault, ms: number): void {
    if (this.#closed) return
    fault.rest = later(ms, () => {
      if (!this.#host.visible()) { this.#rest(fault, HIDDEN_MS); return }
      fault.rest = null
      void this.#host.goOn([fault.domain]).catch(() => undefined)
    })
  }
}

function later(ms: number, run: () => void): ReturnType<typeof setTimeout> {
  const timer = setTimeout(run, ms)
  ;(timer as { unref?: () => void }).unref?.()
  return timer
}
