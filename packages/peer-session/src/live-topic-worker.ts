/**
 * A live run in a thread of its own: the program and the run (live-topic-run.ts) stand there together, so a correction, however many
 * ticks it runs again, is no message. A step is one message and its answer. The session, its links and the log stay where they are.
 *
 * The worker's own script calls `serveLiveTopic(self)`. It runs a bound reducer from the binding, and asks the page for content that
 * it reads. Programs that keep a memory of their own (a process of the OS) are given by name.
 */
import { ContentAddressedStore, giveContent, PortBytesStore } from '@chronolog/records'
import type { FactLabel } from '@chronolog/kernel'
import type { BindRegister } from './authority-registers.js'
import { createModuleProgram } from './log-programs.js'
import { bindingProgramHash } from './named-bytes.js'
import { boundReduce, reducerProgram, type LiveProgram } from './live-topic-program.js'
import { LiveRun, type LiveKept, type LiveRunner, type LiveRunOptions, type LiveSealing, type LiveReport, type LiveView } from './live-topic-run.js'

/** A `Worker`, a `MessagePort`, or a worker's own global. */
export interface LivePort {
  postMessage(message: unknown, transfer?: Transferable[]): void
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
  ask(post: (id: number) => void): Promise<unknown> {
    const id = this.#next++
    return new Promise((done, failed) => { this.#open.set(id, { done, failed }); post(id) })
  }
  /** Whether `data` was an answer. */
  take(data: unknown): boolean {
    const answer = data as Record<string, unknown> | null, id = answer?.['liveAnswer']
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
  let sandbox: { dispose(): void } | null = null
  /** Content of the page, which a program reads through a store of its own: what it read it holds, checked, for as long as it runs. */
  let asking: PortBytesStore | null = null
  const contentOfPage = (): ContentAddressedStore => {
    asking?.close(new Error('LIVE_CLOSED'))
    asking = new PortBytesStore(port)
    // What a program writes is read here and nowhere else
    const cas = new ContentAddressedStore({ store: asking, compressWrites: false })
    cas.retainReads()
    return cas
  }
  const open = async (what: LiveSource, options: LiveRunOptions, state: unknown, kept?: LiveKept): Promise<LiveView> => {
    let program: LiveProgram
    sandbox?.dispose()
    sandbox = null
    if ('program' in what) {
      if (!Object.hasOwn(programs, what.program)) throw new Error(`LIVE_PROGRAM_UNKNOWN:${what.program}`)
      program = await programs[what.program]!(what.args, contentOfPage())
    } else {
      // Only a worker that runs one needs it, and a page loads this file too
      const { binding, logId, at } = what, { QuickJsSandbox } = await import('@chronolog/materializer/quickjs-sandbox')
      const nextSandbox = new QuickJsSandbox()
      sandbox = nextSandbox
      const bound = createModuleProgram({ ...binding, programHash: bindingProgramHash(binding) }, { logId, cas: contentOfPage(), sandbox: nextSandbox })
      program = reducerProgram(boundReduce(() => bound, at, fuel => { spent = Math.max(spent, fuel) }))
    }
    run?.close()
    run = await LiveRun.open(program, options, state, kept)
    return run.view()
  }
  const calls: Record<Call, (...args: never[]) => unknown> = {
    open,
    step: async (step: Parameters<LiveRun['step']>[0]) => ({ report: await run!.step(step), spent }),
    logged: (state: unknown) => run!.logged(state),
    sealing: (all: boolean, most?: number) => run!.sealing(all, most),
    close: () => { run?.close(); run = null; sandbox?.dispose(); sandbox = null; asking?.close(new Error('LIVE_CLOSED')); port.removeEventListener('message', listen) },
  }
  const listen = ({ data }: { readonly data: unknown }): void => {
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
export async function connectLiveRun(port: LivePort, what: LiveSource, options: LiveRunOptions, state: unknown, cas: Pick<ContentAddressedStore, 'getStoredMany'>, spent?: (fuelPerTick: number) => void, kept?: LiveKept): Promise<{ readonly run: LiveRunner; readonly view: LiveView }> {
  const questions = new Questions(), giving = giveContent(port, cas)
  const listen = ({ data }: { readonly data: unknown }): void => {
    questions.take(data)
  }
  const leave = (): void => { port.removeEventListener('message', listen); giving() }
  port.addEventListener('message', listen)
  port.start?.()
  const call = (live: Call, ...args: readonly unknown[]): Promise<unknown> => questions.ask(id => { port.postMessage({ live, id, args } satisfies Asked) })
  const view = await call('open', what, options, state, kept).catch((error: unknown) => { leave(); throw error }) as LiveView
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
        leave()
        questions.fail(new Error('LIVE_CLOSED'))
      },
    },
  }
}
