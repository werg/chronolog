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
/** Those of them that stop nothing either. */
const DROPPED = 1n << 16n | 1n << 17n | 1n << 22n | 1n << 27n
/** SIGKILL and SIGSTOP, which no process takes itself. */
const SIGNALS_NOT_CAUGHT = 1n << 8n | 1n << 18n

const INVAL = 28, SRCH = 71
const bit = (signal: number): bigint => 1n << BigInt(signal - 1)
/** Every signal but those that no process takes, blocks or ignores. */
const MAY_CHANGE = (1n << 64n) - 1n & ~SIGNALS_NOT_CAUGHT

/** What a process does with signals, bit n-1 for signal n, and those that have come and wait, the oldest first. */
export class ProcessSignals {
  /** Those it takes itself, and those that do nothing (`sig_catch`). */
  caught = 0n
  ignored = 0n
  /** Of each thread that blocks any: which (`sig_mask`). */
  readonly blocked = new Map<number, bigint>()
  pending: number[] = []
  /** The number of the last event by which one of them came, for epolls that watch a signalfd (`PipeBell`). */
  came = 0

  /** Those of a process that the thread `tid` forks. */
  forked(tid: number, pid: number): ProcessSignals {
    const next = this.started(tid, pid)
    next.caught = this.caught
    return next
  }
  /** Those of a program that the thread `tid` starts in a process of its own. */
  started(tid: number, pid: number): ProcessSignals {
    const next = new ProcessSignals()
    next.ignored = this.ignored
    next.block(pid, this.blockedBy(tid))
    return next
  }
  /** Those of a program that takes the place of the one whose thread `tid` starts it: what waits goes on waiting. */
  replaced(tid: number, pid: number): ProcessSignals {
    const next = this.started(tid, pid)
    next.pending = [...this.pending]
    return next
  }

  blockedBy(tid: number): bigint { return this.blocked.get(tid) ?? 0n }
  /** SIGKILL and SIGSTOP are left out without a word, as on Linux. */
  block(tid: number, signals: bigint): void {
    const may = signals & MAY_CHANGE
    if (may === 0n) this.blocked.delete(tid)
    else this.blocked.set(tid, may)
  }
  /** Those that have come and wait, as a mask. */
  get waiting(): bigint { return this.pending.reduce((all, signal) => all | bit(signal), 0n) }
  /** The oldest signal that is there for the thread `tid` to take, or 0. */
  next(tid: number): number { return this.pending.find(signal => (this.caught & ~this.blockedBy(tid) & bit(signal)) !== 0n) ?? 0 }

  /** Whether it is as every run begins. */
  get plain(): boolean { return this.caught === 0n && this.ignored === 0n && this.blocked.size === 0 && this.pending.length === 0 && this.came === 0 }
  snapshot(): StoredSignals {
    const { caught, ignored, blocked, pending, came } = this
    return { ...(caught === 0n ? {} : { caught: caught.toString(16) }), ...(ignored === 0n ? {} : { ignored: ignored.toString(16) }),
      ...(blocked.size === 0 ? {} : { blocked: [...blocked].sort(([a], [b]) => a - b).map(([tid, signals]) => [tid, signals.toString(16)] as const) }),
      ...(pending.length === 0 ? {} : { pending: [...pending] }), ...(came === 0 ? {} : { came }) }
  }
  static restore({ caught, ignored, blocked, pending, came = 0 }: StoredSignals): ProcessSignals {
    const signals = new ProcessSignals(), read = (hex: string | undefined): bigint => {
      if (hex !== undefined && !/^[1-9a-f][0-9a-f]{0,15}$/u.test(hex)) throw new Error('WASI_SIGNALS_CHECKPOINT')
      return BigInt(`0x${hex ?? '0'}`) & MAY_CHANGE
    }
    signals.caught = read(caught)
    signals.ignored = read(ignored)
    for (const [tid, mask] of blocked ?? []) signals.block(tid, read(mask))
    signals.pending = [...pending ?? []]
    signals.came = came
    return signals
  }
}
/** `ProcessSignals` in a checkpoint, the masks as hexadecimal numbers. What is not there is nothing. */
export interface StoredSignals {
  readonly caught?: string
  readonly ignored?: string
  readonly blocked?: readonly (readonly [tid: number, signals: string])[]
  readonly pending?: readonly number[]
  readonly came?: number
}

export interface SignalsHost {
  readonly of: (pid: number) => ProcessSignals
  /** Ends another process than the one that runs. */
  readonly ends: (pid: number, signal: number) => void
  /** `pid`, whose turn it is, ends in the middle of its call. */
  readonly leaves: (pid: number, signal: number) => never
  /** `pid`, whose turn it is, is stopped: it goes on from its call, and leaves its turn at the next place where it may. */
  readonly stops: (pid: number) => void
  /** A signal waits for the process that has these, and did not before. */
  readonly waits: (signals: ProcessSignals) => void
  /** Of what came from outside, `pid` is told nothing any more of `signals`. */
  readonly forgets?: (pid: number, signals: bigint) => void
  /** A process is about to be stopped, or a signal to stop or go on to be taken back. */
  readonly halts?: () => void
}

export class JobSignals {
  /** Who runs and has got a signal that ends it, which it does once its call is over (`settle`). */
  #owes: { readonly pid: number; readonly signal: number } | null = null

  /** `hungUp`: the terminals whose masters are closed, about whom nobody has heard yet. */
  constructor(private readonly schedule: ProcessSchedule, private readonly host: SignalsHost, private readonly terminals: () => Iterable<Terminal>, private readonly hungUp: Terminal[]) {}

  /** Whether nothing comes to the thread that runs, of `pid`, of `signal`: it ignores that or blocks it. */
  deaf(pid: number, signal: number): boolean {
    const p = this.host.of(pid)
    return ((p.ignored | p.blockedBy(this.schedule.thread ?? pid)) & bit(signal)) !== 0n
  }

  /** `sig_catch` of `pid`: the signals it takes itself from now on, and those it ignores. */
  dispose(pid: number, caught: bigint, ignored: bigint): number {
    const p = this.host.of(pid), before = p.caught | ~p.ignored & ~DROPPED
    p.caught = caught & MAY_CHANGE
    p.ignored = ignored & MAY_CHANGE & ~caught
    // One that now does nothing is forgotten, also where it is blocked
    const deaf = before & ~(p.caught | ~p.ignored & ~DROPPED)
    p.pending = p.pending.filter(signal => (deaf & bit(signal)) === 0n)
    this.host.forgets?.(pid, deaf)
    this.look(pid)
    return this.settle(pid, 0)
  }

  /** `sig_state`: the signals of `pid` that wait, and those that it ignores. */
  state(pid: number): readonly [waiting: bigint, ignored: bigint] {
    const { waiting, ignored } = this.host.of(pid)
    return [waiting, ignored]
  }
  /** `sig_mask` of the thread that runs: the signals it blocked before. */
  mask(pid: number, how: number, signals: bigint): bigint {
    const p = this.host.of(pid), tid = this.schedule.thread ?? pid, before = p.blockedBy(tid)
    p.block(tid, how === 0 ? before | signals : how === 1 ? before & ~signals : signals)
    this.look(pid)
    return before
  }
  /** The thread `tid` of `pid` has begun: it blocks what the one that started it does. */
  begins(pid: number, tid: number): void {
    const p = this.host.of(pid)
    p.block(tid, p.blockedBy(this.schedule.thread ?? pid))
  }
  /** The thread `tid` of `pid` has ended. */
  leaves(pid: number, tid: number): void {
    if (this.host.of(pid).blocked.delete(tid)) this.look(pid)
  }

  /** Whether all threads of `pid` block `signal`: then it waits, whatever would become of it. */
  private held(pid: number, p: ProcessSignals, signal: number): boolean {
    return p.blocked.size > 0 && this.schedule.threadsOf(pid).every(tid => (p.blockedBy(tid) & bit(signal)) !== 0n)
  }
  /** Whether `pid` has said what becomes of `signal`: it takes it itself, ignores it or holds it back. */
  settled(pid: number, signal: number): boolean {
    const p = this.host.of(pid)
    return signal > 0 && signal < 65 && (((p.caught | p.ignored) & bit(signal)) !== 0n || this.held(pid, p, signal))
  }
  /** What waits for `pid` and is held no more comes now, if the process does not take it itself. */
  look(pid: number): void {
    const p = this.host.of(pid)
    for (const signal of [...p.pending]) {
      if (!this.schedule.live(pid) || !p.pending.includes(signal) || (p.caught & bit(signal)) !== 0n || this.held(pid, p, signal)) continue
      p.pending.splice(p.pending.indexOf(signal), 1)
      this.acts(pid, p, signal)
    }
  }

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
      this.takesBack(p, isStop)
      const ending = schedule.continue(pid)
      if (ending !== null) this.child(pid)
      if (ending) return this.end(pid, ending)
    } else if (isStop(signal)) this.takesBack(p, queued => queued === SIGCONT)
    if (signal !== SIGKILL && signal !== SIGSTOP && this.held(pid, p, signal)) this.waits(p, signal)
    else if ((p.caught & bit(signal)) !== 0n) {
      this.waits(p, signal)
      // Its wait ends: the call is made again, and answers `AGAIN` if it has nothing to deliver
      schedule.interrupt(pid, tid => (p.blockedBy(tid) & bit(signal)) === 0n)
    } else this.acts(pid, p, signal)
  }

  private waits(p: ProcessSignals, signal: number): void {
    if (p.pending.includes(signal)) return
    p.pending.push(signal)
    this.host.waits(p)
  }

  /** What `signal` does to `pid`, which neither holds it back nor takes it itself. */
  private acts(pid: number, p: ProcessSignals, signal: number): void {
    const { schedule } = this
    if ((p.ignored & bit(signal)) !== 0n) return
    if (isStop(signal)) {
      // Nobody would continue those of an orphaned group
      if (signal !== SIGSTOP && schedule.orphaned(schedule.placeOf(pid)!.group)) return
      this.host.halts?.()
      if (schedule.stop(pid, signal)) this.child(pid)
    } else if (!SIGNALS_NOT_ENDING.has(signal)) {
      if (signal !== SIGKILL && schedule.stoppedBy(pid) !== 0) schedule.endsLater(pid, signal)
      else this.end(pid, signal)
    }
  }

  /** A signal to stop takes back one to go on, and the other way round. */
  private takesBack(p: ProcessSignals, which: (signal: number) => boolean): void {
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
