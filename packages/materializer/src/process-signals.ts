/**
 * What the signals between the processes of a job do (docs/WASI_PROCESSES.md, "Signals"), the same in a one-shot run and in a
 * long-running job: who takes them itself, who stops, goes on or ends, and what a terminal sends when somebody goes.
 */
import { isStop, SIGCONT, SIGSTOP, type ProcessSchedule } from './process-schedule.js'
import type { Terminal } from './wasi-tty.js'

export const SIGHUP = 1
/** The signals that end a process whose program trapped, and one whose call stack ran out. */
export const SIGILL = 4, SIGSEGV = 11, SIGKILL = 9
/** The signal of a process whose shared memory has no room in its file. */
export const SIGBUS = 7
export const SIGCHLD = 17
/** The signal that stops a program which used its fuel budget, as `RLIMIT_CPU` does on Linux. */
export const SIGXCPU = 24
export const SIGWINCH = 28
/** The signals that end nothing by default: SIGCHLD, SIGCONT, SIGURG, SIGWINCH and the stop signals. */
export const SIGNALS_NOT_ENDING: ReadonlySet<number> = new Set([17, 18, 19, 20, 21, 22, 23, 28])
/** SIGKILL and SIGSTOP, which no process takes itself. */
export const SIGNALS_NOT_CAUGHT = 1n << 8n | 1n << 18n

const INVAL = 28, SRCH = 71

/** What the host knows of a process that lives. */
export interface SignalledProcess {
  /** The signals it takes itself (`sig_catch`, bit n-1 for signal n), and those that wait for its `sig_next`. */
  readonly caught: bigint
  pending: number[]
}

export interface SignalsHost {
  readonly of: (pid: number) => SignalledProcess
  /** Ends another process than the one that runs. */
  readonly ends: (pid: number, signal: number) => void
  /** `pid`, whose turn it is, ends in the middle of its call. */
  readonly leaves: (pid: number, signal: number) => never
  /** `pid`, whose turn it is, is stopped: it goes on from its call, and leaves its turn at the next place where it may. */
  readonly stops: (pid: number) => void
  /** A process is about to be stopped, or a signal that is queued to be dropped. */
  readonly halts?: () => void
}

export class JobSignals {
  /** Who runs and has got a signal that ends it, which it does once its call is over (`settle`). */
  #owes: { readonly pid: number; readonly signal: number } | null = null

  /** `hungUp`: the terminals whose masters are closed, about whom nobody has heard yet. */
  constructor(private readonly schedule: ProcessSchedule, private readonly host: SignalsHost, private readonly terminals: () => Iterable<Terminal>, private readonly hungUp: Terminal[]) {}

  /** Whether `pid` takes `signal` itself. */
  takes(pid: number, signal: number): boolean { return (this.host.of(pid).caught >> BigInt(signal - 1) & 1n) !== 0n }

  /** `proc_kill` of `from`: an errno. */
  kill(from: number, to: number, signal: number): number {
    if (signal < 0 || signal > 64) return INVAL
    const targets = this.schedule.targets(from, to)
    if (targets === null) return SRCH
    if (signal !== 0) this.each(targets, signal)
    return this.settle(from, 0)
  }

  /** Sends a signal to all of a process group. */
  group(group: number, signal: number): void { this.each(this.schedule.members(group), signal) }
  /** One may end with what another got. */
  private each(pids: readonly number[], signal: number): void { for (const pid of pids) if (this.schedule.live(pid)) this.send(pid, signal) }

  send(pid: number, signal: number): void {
    const { schedule } = this, p = this.host.of(pid)
    if (signal === SIGCONT) {
      this.drop(p, isStop)
      const ending = schedule.continue(pid)
      if (ending !== null) this.child(pid)
      if (ending) return this.end(pid, ending)
    } else if (isStop(signal)) this.drop(p, queued => queued === SIGCONT)
    if (this.takes(pid, signal)) {
      if (!p.pending.includes(signal)) p.pending.push(signal)
      // Its wait ends: the call is made again, and answers `AGAIN` if it has nothing to deliver
      schedule.interrupt(pid)
    } else if (isStop(signal)) {
      // Nobody would continue those of an orphaned group
      if (signal !== SIGSTOP && schedule.orphaned(schedule.placeOf(pid)!.group)) return
      this.host.halts?.()
      if (schedule.stop(pid, signal)) this.child(pid)
    } else if (!SIGNALS_NOT_ENDING.has(signal)) {
      if (signal !== SIGKILL && schedule.stoppedBy(pid) !== 0) schedule.endsLater(pid, signal)
      else this.end(pid, signal)
    }
  }

  private drop(p: SignalledProcess, which: (signal: number) => boolean): void {
    if (!p.pending.some(which)) return
    this.host.halts?.()
    p.pending = p.pending.filter(signal => !which(signal))
  }

  private end(pid: number, signal: number): void {
    if (this.schedule.running === pid) this.#owes ??= { pid, signal }
    else this.host.ends(pid, signal)
  }

  /** The parent of `pid` hears that it was stopped, goes on or has ended. One that waited for it has it by now, and no signal in place of it. */
  child(pid: number, parent = this.schedule.parentOf(pid)): void { if (this.schedule.live(parent)) this.send(parent, SIGCHLD) }

  /**
   * `pid`, which was in `session`, has ended. The terminal of a session that it led is nobody's any more, and its foreground is hung up; so
   * are the process groups `orphans` with processes that nobody is left to continue.
   */
  ended(pid: number, session: number, orphans: readonly number[]): void {
    if (session === pid) for (const terminal of this.terminals()) if (terminal.session === pid) {
      this.group(terminal.group, SIGHUP)
      terminal.leave()
    }
    this.hang(orphans.flatMap(group => this.schedule.members(group)))
    this.hangUps()
  }

  /** The foreground of a terminal whose master is closed, and who leads its session, are hung up. */
  hangUps(): void {
    for (let terminal = this.hungUp.shift(); terminal !== undefined; terminal = this.hungUp.shift()) {
      const { session, group } = terminal
      terminal.hangUp()
      this.hang([...new Set([...this.schedule.live(session) ? [session] : [], ...this.schedule.members(group)])])
    }
  }
  private hang(pids: readonly number[]): void { for (const signal of [SIGHUP, SIGCONT]) this.each(pids, signal) }

  /**
   * The call of `pid`, which runs, is over with `answer`. It does not return where the call has ended the process, and the process leaves its
   * turn soon where the call has stopped it.
   */
  settle(pid: number, answer: number): number {
    if (this.hungUp.length > 0) this.hangUps()
    const signal = this.owes(pid)
    if (signal !== 0) this.host.leaves(pid, signal)
    if (this.schedule.stoppedBy(pid) !== 0) this.host.stops(pid)
    return answer
  }
  /** The signal that `pid` still has to end by, or 0. */
  owes(pid: number): number {
    if (this.#owes?.pid !== pid) return 0
    const { signal } = this.#owes
    this.#owes = null
    return signal
  }
}
