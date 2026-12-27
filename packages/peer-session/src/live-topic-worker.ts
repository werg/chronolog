/**
 * A live run in a thread of its own: the program and the run (live-topic-run.ts) stand there together, so a correction, however many
 * ticks it runs again, is no message. A step is one message and its answer. The session, its links and the log stay where they are.
 *
 * The worker's own script calls `serveLiveTopic(self)`. It runs a bound reducer from the binding, and asks the page for content that
 * it reads. Programs that keep a memory of their own (a process of the OS) are given by name.
 */
import { ContentAddressedStore, MemoryBytesStore, type CasPartition } from '@chronolog/records'
import type { FactLabel } from '@chronolog/kernel'
import type { BindRegister } from './datalog-authority.js'
import { createModuleProgram } from './log-programs.js'
import { bindingProgramHash } from './named-bytes.js'
import { boundReduce, reducerProgram, type LiveProgram } from './live-topic-program.js'
import { LiveRun, type LiveRunner, type LiveRunOptions, type LiveSealing, type LiveReport, type LiveView } from './live-topic-run.js'

/** A `Worker`, a `MessagePort`, or a worker's own global. */
export interface LivePort {
  postMessage(message: unknown): void
  addEventListener(type: 'message', listener: (event: { readonly data: unknown }) => void): void
  removeEventListener(type: 'message', listener: (event: { readonly data: unknown }) => void): void
  start?(): void
}

/** What the worker runs: the topic's reducer, or a program of its own by name. */
export type LiveSource =
  | { readonly binding: BindRegister; readonly logId: string; readonly at: { readonly domain: string; readonly topic: string; readonly label: FactLabel; readonly command: string; readonly maxFuel: number } }
  | { readonly program: string; readonly args?: unknown }

type Call = 'open' | 'step' | 'logged' | 'sealing' | 'close'
interface Asked { readonly live: Call; readonly id: number; readonly args: readonly unknown[] }
interface Answer { readonly liveAnswer: number; readonly value?: unknown; readonly error?: string }

/** One side's questions to the other. */
class Questions {
  #next = 0
  readonly #open = new Map<number, { readonly done: (value: unknown) => void; readonly failed: (error: Error) => void }>()
  constructor(readonly name: 'liveAnswer' | 'contentAnswer') {}
  ask(post: (id: number) => void): Promise<unknown> {
    const id = this.#next++
    return new Promise((done, failed) => { this.#open.set(id, { done, failed }); post(id) })
  }
  /** Whether `data` was an answer. */
  take(data: unknown): boolean {
    const answer = data as Record<string, unknown> | null, id = answer?.[this.name]
    if (typeof id !== 'number') return false
    const waits = this.#open.get(id)
    this.#open.delete(id)
    if (typeof answer!['error'] === 'string') waits?.failed(new Error(answer!['error']))
    else waits?.done(answer!['value'])
    return true
  }
  fail(error: Error): void { for (const { failed } of this.#open.values()) failed(error); this.#open.clear() }
}

const messageOf = (cause: unknown): string => cause instanceof Error ? cause.message : String(cause)

/** The worker's side. `programs` are those a page may name instead of its topic's reducer. `cas` is the page's content, from which a program loads what it needs. */
export function serveLiveTopic(port: LivePort, programs: Readonly<Record<string, (args: unknown, cas: ContentAddressedStore) => Promise<LiveProgram> | LiveProgram>> = {}): void {
  let run: LiveRun | null = null, spent = 0
  const content = new Questions('contentAnswer')
  /** Content of the page, kept here once asked for. Each node is checked against its hash as it comes. */
  const given = new MemoryBytesStore(), giving = new ContentAddressedStore({ store: given })
  class Asking extends MemoryBytesStore {
    override async get(key: string): Promise<Uint8Array | null> {
      const [, part, hash] = /(pub|priv)\/([0-9a-f]{64})$/u.exec(key) ?? []
      // What else a store holds is about itself: with the other one's count of its writes it could never write
      const here = await super.get(key) ?? (hash === undefined ? null : await given.get(key))
      if (here !== null || hash === undefined) return here
      const partition: CasPartition = part === 'pub' ? 'public' : 'private'
      const raw = await content.ask(id => { port.postMessage({ liveContent: hash, partition, id }) }) as Uint8Array | null
      if (raw === null) return null
      await giving.putRaw(hash, raw, partition)
      return given.get(key)
    }
  }
  const open = async (what: LiveSource, options: LiveRunOptions, state: unknown): Promise<LiveView> => {
    let program: LiveProgram
    if ('program' in what) {
      if (!Object.hasOwn(programs, what.program)) throw new Error(`LIVE_PROGRAM_UNKNOWN:${what.program}`)
      program = await programs[what.program]!(what.args, new ContentAddressedStore({ store: new Asking() }))
    } else {
      // Only a worker that runs one needs it, and a page loads this file too
      const { binding, logId, at } = what, { QuickJsSandbox } = await import('@chronolog/materializer')
      const bound = createModuleProgram({ ...binding, programHash: bindingProgramHash(binding) }, { logId, cas: new ContentAddressedStore({ store: new Asking() }), sandbox: new QuickJsSandbox() })
      program = reducerProgram(boundReduce(() => bound, at, fuel => { spent = Math.max(spent, fuel) }))
    }
    run?.close()
    run = await LiveRun.open(program, options, state)
    return run.view()
  }
  const calls: Record<Call, (...args: never[]) => unknown> = {
    open,
    step: async (step: Parameters<LiveRun['step']>[0]) => ({ report: await run!.step(step), spent }),
    logged: (state: unknown) => run!.logged(state),
    sealing: (all: boolean, most?: number) => run!.sealing(all, most),
    close: () => { run?.close(); run = null; port.removeEventListener('message', listen) },
  }
  const listen = ({ data }: { readonly data: unknown }): void => {
    if (content.take(data)) return
    const asked = data as Partial<Asked> | null
    if (typeof asked?.live !== 'string' || !Object.hasOwn(calls, asked.live)) return
    const { live, id, args } = asked as Asked
    void Promise.resolve().then(() => (calls[live] as (...a: readonly unknown[]) => unknown)(...args)).then(
      value => { port.postMessage({ liveAnswer: id, value } satisfies Answer) },
      (error: unknown) => { port.postMessage({ liveAnswer: id, error: messageOf(error) } satisfies Answer) })
  }
  port.addEventListener('message', listen)
  port.start?.()
}

/** The session's side: a run in a worker, used as one that is here. It reads content from `cas`. */
export async function connectLiveRun(port: LivePort, what: LiveSource, options: LiveRunOptions, state: unknown, cas: ContentAddressedStore, spent?: (fuelPerTick: number) => void): Promise<{ readonly run: LiveRunner; readonly view: LiveView }> {
  const questions = new Questions('liveAnswer')
  const listen = ({ data }: { readonly data: unknown }): void => {
    if (questions.take(data)) return
    const wants = data as { readonly liveContent?: unknown; readonly partition?: unknown; readonly id?: unknown } | null
    if (typeof wants?.liveContent !== 'string') return
    cas.getRaw(wants.liveContent, wants.partition === 'public' ? 'public' : 'private').then(value => { port.postMessage({ contentAnswer: wants.id, value }) }, (error: unknown) => { port.postMessage({ contentAnswer: wants.id, error: messageOf(error) }) })
  }
  port.addEventListener('message', listen)
  port.start?.()
  const call = (live: Call, ...args: readonly unknown[]): Promise<unknown> => questions.ask(id => { port.postMessage({ live, id, args } satisfies Asked) })
  const view = await call('open', what, options, state) as LiveView
  return {
    view,
    run: {
      async step(step) {
        const answer = await call('step', step) as { readonly report: LiveReport; readonly spent: number }
        if (answer.spent > 0) spent?.(answer.spent)
        return answer.report
      },
      logged: state => call('logged', state) as Promise<LiveView>,
      sealing: (all, most) => call('sealing', all, most) as Promise<LiveSealing | null>,
      close() {
        call('close').catch(() => undefined)
        port.removeEventListener('message', listen)
        questions.fail(new Error('LIVE_CLOSED'))
      },
    },
  }
}
