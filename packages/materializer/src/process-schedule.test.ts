import { describe, expect, it } from 'vitest'
import { NEWS_CONTINUED, NEWS_STOPPED, PROCESS_PIPE_ATOMIC, PROCESS_PIPE_CAPACITY, PROCESS_WORK_PER_SECOND, ProcessSchedule, RunTime, type ProcessScheduleState } from './process-schedule.js'

const run = (pid: number, tid = pid) => ({ kind: 'run', pid, tid })
const child = (s: ProcessSchedule, parent: number): number => {
  const pid = s.start(parent, { fork: true })
  if (typeof pid !== 'number') throw new Error(pid)
  return pid
}
const exit = (exitCode: number) => ({ exitCode, signal: null })

/** The state of `s` when the turn of `pid` is cut, which then goes on. */
function cutAt(s: ProcessSchedule, pid: number, used = 0): ProcessScheduleState {
  s.cut(pid, used)
  const state = s.snapshot()
  s.next()
  s.taken(pid)
  return state
}

describe('the schedule of a job', () => {
  it('runs a child first, then its parent, then who has waited, by PID', () => {
    const s = new ProcessSchedule()
    expect(s.next()).toEqual(run(1))
    const pipe = s.pipe(1), a = child(s, 1)
    expect(s.next()).toEqual(run(a))
    expect(s.read(a, pipe, 10, true)).toBeNull()
    expect(s.next()).toEqual(run(1))
    const b = child(s, 1)
    expect(s.read(b, pipe, 10, true)).toBeNull()
    expect(s.next()).toEqual(run(1))
    expect(s.mayWrite(1, pipe, 3, true)).toBe(3)
    s.put(pipe, new Uint8Array(3))
    s.pass(1)
    expect([a, b, ...s.ready]).toEqual([2, 3, 2, 3, 1])
    // The first takes the bytes, and the second waits again
    expect([s.next(), s.read(2, pipe, 10, true)!.length, s.pass(2), s.next(), s.read(3, pipe, 10, true)]).toEqual([run(2), 3, undefined, run(3), null])
    expect(s.ready).toEqual([1, 2])
  })

  it('goes on with the others when the first process has ended, and ends as it did', () => {
    const s = new ProcessSchedule()
    s.next()
    const a = child(s, 1)
    s.pass(a)
    expect(s.next()).toEqual(run(1))
    s.end(1, exit(7))
    expect(s.next()).toEqual(run(a))
    s.end(a, exit(3))
    expect(s.next()).toEqual({ kind: 'done', ...exit(7) })
  })

  it('tells a wait that nothing can end from the end of the job', () => {
    const s = new ProcessSchedule()
    s.next()
    const pipe = s.pipe(1), a = child(s, 1)
    s.read(a, pipe, 1, true)
    s.next()
    expect(s.reap(1, a, true)).toBeNull()
    expect(s.next()).toEqual({ kind: 'deadlock' })
    // The same with the first process gone, which held the only other write end: the child reads the end of the pipe
    const other = new ProcessSchedule()
    other.next()
    const p = other.pipe(1), b = child(other, 1)
    other.close(b, { pipe: p, end: 'write' })
    other.read(b, p, 1, true)
    other.next()
    other.end(1, exit(0))
    expect(other.next()).toEqual(run(b))
    expect(other.read(b, p, 1, true)).toEqual(new Uint8Array(0))
  })

  it('writes up to 4 KiB whole or not at all, more in parts, and wakes a writer once its bytes fit', () => {
    const s = new ProcessSchedule()
    s.next()
    const pipe = s.pipe(1)
    expect(s.mayWrite(1, pipe, PROCESS_PIPE_CAPACITY + 5, true)).toBe(PROCESS_PIPE_CAPACITY)
    s.put(pipe, new Uint8Array(PROCESS_PIPE_CAPACITY - 10))
    expect(s.mayWrite(1, pipe, 11, false)).toBe(0)
    expect(s.mayWrite(1, pipe, 10, false)).toBe(10)
    const a = child(s, 1)
    expect(s.mayWrite(a, pipe, PROCESS_PIPE_ATOMIC, true)).toBe(0)
    s.next()
    expect(s.read(1, pipe, 100, true)!.length).toBe(100)
    expect(s.ready).toEqual([])
    s.read(1, pipe, PROCESS_PIPE_ATOMIC, true)
    expect(s.ready).toEqual([a])
    // One whose program cannot stop writes on instead of waiting, if another process could read it
    expect(s.mayWrite(1, pipe, 1_000_000, false, true)).toBe(10 + 100 + PROCESS_PIPE_ATOMIC)
    expect(s.mayWrite(1, pipe, 1_000_000, true, true)).toBe(1_000_000)
    s.close(a, { pipe, end: 'read' })
    expect(s.mayWrite(1, pipe, 1_000_000, true, true)).toBe(10 + 100 + PROCESS_PIPE_ATOMIC)
  })

  it('has an end of a pipe closed only with the last descriptor of the last process', () => {
    const s = new ProcessSchedule()
    s.next()
    const pipe = s.pipe(1), write = { pipe, end: 'write' } as const
    s.open(1, write)
    const a = child(s, 1)
    s.read(a, pipe, 1, true)
    s.next()
    s.close(1, write)
    s.close(1, write)
    expect(s.state(pipe).writers).toBe(true) // the child's own
    s.end(1, exit(0))
    expect(s.next()).toEqual({ kind: 'done', ...exit(0) })
  })

  it('lets a parent ask once how a child ended, and keeps no record of who is gone', () => {
    const s = new ProcessSchedule()
    s.next()
    for (let i = 0; i < 100; i++) {
      const a = child(s, 1)
      s.end(a, { exitCode: 0, signal: 9 })
      s.next()
      expect([s.reap(1, a, true), s.reap(1, a, true)]).toEqual([{ exitCode: 0, signal: 9 }, 'ECHILD'])
    }
    expect(s.size).toBe(1)
    // One that ends before its own child, and that child, which nobody waits for
    const b = child(s, 1), c = child(s, b)
    s.pass(c)
    s.next()
    s.end(b, exit(0))
    expect([s.next(), s.reap(1, c, true), s.reap(1, b, true)]).toEqual([run(1), 'ECHILD', exit(0)])
    expect(s.size).toBe(2)
    s.pass(1)
    expect(s.next()).toEqual(run(c))
    s.end(c, exit(0))
    expect(s.size).toBe(1)
  })

  it('ends the youngest process when the job holds more memory than it may, and starts none past its limits', () => {
    const s = new ProcessSchedule({ memory: 100, processes: 3 })
    s.next()
    expect(s.holds(1, 40)).toBeNull()
    const a = child(s, 1)
    s.next()
    expect([s.memory, s.start(a, { fork: true })]).toEqual([80, 'ENOMEM'])
    const b = s.start(a, { ends: [] }) as number
    expect([b, s.start(b, { ends: [] })]).toEqual([3, 'EAGAIN'])
    expect(s.holds(b, 30)).toBe(b)
    s.end(b, { exitCode: 0, signal: 9 })
    expect([s.over(), s.memory, s.next()]).toEqual([null, 80, run(a)])
    expect(s.holds(a, 100)).toBe(a)
    s.end(a, { exitCode: 0, signal: 9 })
    expect(s.holds(1, 100)).toBeNull()
  })

  it('keeps the place of a process below the one the host runs, and says so when only it could go on', () => {
    const s = new ProcessSchedule()
    s.next()
    const a = child(s, 1)
    s.next()
    expect(s.next(new Set([1]))).toEqual(run(a))
    const pipe = s.pipe(a)
    s.read(a, pipe, 1, true)
    expect(s.next(new Set([1]))).toEqual({ kind: 'deadlock' })
    expect(s.next()).toEqual(run(1))
  })

  it('goes on from a snapshot as if it had not stopped', () => {
    const s = new ProcessSchedule()
    s.next()
    const pipe = s.pipe(1), reader = child(s, 1)
    s.read(reader, pipe, 10, true)
    s.next()
    const ended = child(s, 1)
    s.end(ended, exit(4))
    s.next()
    expect(() => s.snapshot()).toThrow('PROCESS_SCHEDULE_RUNNING:1')
    expect(s.mayWrite(1, pipe, 3, true)).toBe(3)
    s.put(pipe, new Uint8Array([1, 2]))
    s.put(pipe, new Uint8Array([3]))
    s.holds(1, 65_536)
    s.pass(1)
    const state = s.snapshot(), again = ProcessSchedule.restore(state)
    expect(again.snapshot()).toEqual(state)
    for (const at of [s, again]) {
      expect(at.memory).toBe(65_536)
      expect(at.next()).toEqual(run(reader))
      expect(at.read(reader, pipe, 10, true)).toEqual(new Uint8Array([1, 2, 3]))
      // It holds the write end too, as a copy does: the pipe has not ended
      expect(at.read(reader, pipe, 10, true)).toBeNull()
      expect(at.next()).toEqual(run(1))
      expect(at.reap(1, ended, true)).toEqual(exit(4))
      expect(child(at, 1)).toBe(4)
    }
  })

  it('is idle while a process waits for something outside the job, and wakes only who is told', () => {
    const s = new ProcessSchedule()
    s.next()
    const pipe = s.pipe(1), reader = child(s, 1)
    s.waitFor(reader, [{ pipe, end: 'read' }], { stdin: true, until: 500 })
    s.next()
    s.waitFor(1, [], { http: 'a' })
    expect(s.next()).toEqual({ kind: 'idle' })
    expect(s.outside()).toEqual([{ pid: 1, tid: 1, outside: { http: 'a' } }, { pid: reader, tid: reader, outside: { stdin: true, until: 500 } }])
    expect(ProcessSchedule.restore(s.snapshot()).outside()).toEqual(s.outside())
    s.wake(1)
    expect(s.next()).toEqual(run(1))
    // The pipe it waits for as well wakes it too
    s.put(pipe, new Uint8Array(1))
    expect(s.ready).toEqual([reader])
    // A signal that is there ends a wait before it has begun
    s.waitFor(1, [], { event: true })
    s.unblock(1)
    expect(s.next()).toEqual(run(1))
  })

  it('goes on after the first process for one whose wait ends by itself, not for one that waits for somebody', () => {
    for (const [outside, kind] of [[{ until: 5 }, 'idle'], [{ http: 'a' }, 'idle'], [{ stdin: true }, 'done'], [{ event: true }, 'done']] as const) {
      const s = new ProcessSchedule()
      s.next()
      s.waitFor(child(s, 1), [], outside)
      s.next()
      s.end(1, exit(2))
      expect(s.next()).toMatchObject({ kind })
    }
  })

  it('keeps process groups and sessions', () => {
    const s = new ProcessSchedule()
    s.next()
    const job = child(s, 1)
    expect(s.setpgid(job, job, job)).toBeNull()
    const part = child(s, job)
    expect([s.placeOf(part), s.members(job), s.members(1)]).toEqual([{ group: job, session: 1 }, [job, part], [1]])
    expect(ProcessSchedule.restore({ ...cutAt(s, part) }).members(job)).toEqual([job, part])
    // A process that is not its child; one that leads a group
    expect([s.setpgid(part, job, part), s.setsid(job)]).toEqual(['ESRCH', 'EPERM'])
    expect(s.setsid(part)).toBeNull()
    expect([s.placeOf(part), s.within(1, part), s.within(part, part), s.setpgid(1, job, part)]).toEqual([{ group: part, session: part }, false, true, 'EPERM'])
  })

  it('starts a child in a process group, and says whom a signal is for', () => {
    const s = new ProcessSchedule()
    s.next()
    const own = child(s, 1)
    s.startsIn(own, 0)
    expect([s.mayStartIn(own, own), s.mayStartIn(own, 0), s.mayStartIn(own, -1), s.mayStartIn(own, 99), s.mayStartIn(own, -2)]).toEqual([true, true, true, false, false])
    const other = child(s, own)
    s.startsIn(other, -1)
    expect([s.placeOf(own), s.placeOf(other)]).toEqual([{ group: own, session: 1 }, { group: other, session: other }])
    // A group of another session
    expect(s.mayStartIn(own, other)).toBe(false)
    const third = child(s, other)
    // `other` sends last to itself; who has ended counts until its parent has asked, and takes nothing
    expect([s.targets(other, 0), s.targets(other, -1), s.targets(third, -own), s.targets(1, 99), s.targets(1, -99)]).toEqual([[third, other], [own, third], [own], null, null])
    s.end(third, exit(0))
    expect([s.targets(1, third), s.targets(1, -other), s.placeOf(third)]).toEqual([[], [other], { group: other, session: other }])
  })

  it('passes over a stopped process until it is continued, and tells its parent of both once', () => {
    const s = new ProcessSchedule(), all = { news: NEWS_STOPPED | NEWS_CONTINUED }
    s.next()
    const pipe = s.pipe(1), a = child(s, 1)
    s.read(a, pipe, 1, true)
    s.next()
    const b = child(s, 1)
    // Stopped while it waits: what it waits for comes, and it stays where it is
    expect([s.stop(a, 20), s.stop(a, 19), s.stoppedBy(a)]).toEqual([true, false, 20])
    s.put(pipe, new Uint8Array(1))
    s.pass(b)
    expect([s.ready, s.contended]).toEqual([[1, b], true])
    expect(s.next()).toEqual(run(1))
    // Who does not ask for the news does not get it, nor does one who asks for another kind
    expect([s.firstToTell(1), s.firstToTell(1, { news: NEWS_CONTINUED }), s.firstToTell(1, all)]).toEqual([-1, -1, a])
    expect([s.reap(1, a, false, all), s.reap(1, a, false, all), s.firstToTell(1, all)]).toEqual([{ stopped: 20 }, null, -1])
    const again = ProcessSchedule.restore(cutAt(s, 1))
    for (const at of [s, again]) {
      if (at === again) at.next()
      expect(at.reap(1, a, true, all)).toBeNull()
      expect(at.next()).toEqual(run(b))
      // The first process hears of it; the one that was woken while it was stopped has kept its place before it
      expect([at.continue(a), at.continue(a)]).toEqual([0, null])
      expect(at.ready).toEqual([a, 1])
      at.pass(b)
      expect([at.next(), at.read(a, pipe, 1, true)!.length, at.pass(a), at.next(), at.reap(1, a, false, all)]).toEqual([run(a), 1, undefined, run(1), { continued: true }])
    }
  })

  it('waits for the children of one process group, and for their news only where it asks', () => {
    const s = new ProcessSchedule()
    s.next()
    const own = child(s, 1)
    s.startsIn(own, 0)
    s.pass(own)
    s.next()
    const same = child(s, 1)
    s.pass(same)
    s.next()
    expect([s.firstToTell(1, { group: own }), s.firstToTell(1, { group: 1 }), s.firstToTell(1, { group: 99 })]).toEqual([-1, -1, null])
    expect(s.reap(1, -1, true, { group: 1, news: NEWS_STOPPED })).toBeNull()
    const again = ProcessSchedule.restore(s.snapshot())
    for (const at of [s, again]) {
      at.stop(own, 19)
      expect(at.waits(1)).toBe(true)
      at.stop(same, 19)
      expect([at.waits(1), at.ready]).toEqual([false, [1]])
    }
    // Only stopped ones are left with the first process, and nothing ends that
    s.next()
    expect(s.reap(1, own, true)).toBeNull()
    expect([s.next(), s.contended]).toEqual([{ kind: 'deadlock' }, false])
    // Its end leaves both without anybody who could continue them, and the job is over
    again.next()
    expect(again.orphaned(own)).toBe(false)
    expect(again.end(1, exit(3))).toEqual([own])
    expect([again.orphaned(1), again.next()]).toEqual([true, { kind: 'done', ...exit(3) }])
  })

  it('keeps the signal that ends a stopped process until it is continued', () => {
    const s = new ProcessSchedule()
    s.next()
    const a = child(s, 1)
    s.stop(a, 19)
    s.endsLater(a, 15)
    s.endsLater(a, 2)
    s.pass(a)
    expect([s.next(), ProcessSchedule.restore(cutAt(s, 1)).continue(a), s.continue(a)]).toEqual([run(1), 2, 2])
    s.stop(a, 19)
    s.end(a, { exitCode: 0, signal: 9 })
    expect([s.stoppedBy(a), s.reap(1, a, false, { news: NEWS_STOPPED })]).toEqual([0, { exitCode: 0, signal: 9 }])
  })

  it('goes on with the rest of a turn that the end of a step cut, before all others', () => {
    const s = new ProcessSchedule()
    s.next()
    const one = child(s, 1)
    const again = ProcessSchedule.restore(cutAt(s, one, 7))
    expect(again.next()).toEqual(run(one))
    expect([again.taken(one), again.taken(one)]).toEqual([7, 0])
    again.pass(one)
    expect(again.next()).toEqual(run(1))
    expect(again.taken(1)).toBe(0)
  })

  it('gives the threads of a process turns with the other processes, and wakes those at a word in the order they came', () => {
    const s = new ProcessSchedule()
    s.next()
    const [a, b, c] = [s.startThread(1), s.startThread(1), s.startThread(1)] as [number, number, number]
    // The one that started them goes on, and waits as the last
    expect([a, b, c, s.running, s.thread]).toEqual([2, 3, 4, 1, 1])
    s.pass(1)
    for (const tid of [a, b, c]) { expect(s.next()).toEqual(run(1, tid)); s.waitAt(1, tid === b ? 200 : 100) }
    expect(s.next()).toEqual(run(1))
    expect(s.waits(1)).toBe(false)
    s.waitAt(1, 100)
    expect([s.waits(1), s.next()]).toEqual([true, { kind: 'deadlock' }])

    const one = ProcessSchedule.restore({ ...s.snapshot() })
    expect(one.snapshot()).toEqual(s.snapshot())
    expect(one.snapshot()).toMatchObject({ waiting: [a, b, c, 1], processes: [{ pid: 1, wait: { kind: 'futex', at: 100 }, threads: [{ tid: a }, { tid: b }, { tid: c }] }] })
    one.wake(b)
    expect(one.next()).toEqual(run(1, b))
    // Nobody told it, so it looks and waits again; then it wakes two of the three at the other word
    expect(one.interrupted(1)).toBe(false)
    expect([one.wakeAt(1, 100, 2), one.wakeAt(1, 300, 9)]).toEqual([2, 0])
    one.endThread(1)
    expect(one.next()).toEqual(run(1, a))
    expect([one.interrupted(1), one.interrupted(1)]).toEqual([true, false])
    expect(one.wakeAt(1, 100, 9)).toBe(1)
    one.endThread(1)
    expect(one.next()).toEqual(run(1, c))
    one.endThread(1)
    expect([one.next(), one.threadsOf(1)]).toEqual([run(1), [1]])
    expect(() => one.endThread(1)).toThrow('PROCESS_SCHEDULE_LAST_THREAD')
  })

  it('starts a child from any thread, and tells of its end, of a signal and of a pipe the thread that waits for it', () => {
    const s = new ProcessSchedule()
    s.next()
    const reader = s.startThread(1) as number, parent = s.startThread(1) as number, pipe = s.pipe(1)
    s.pass(1)
    expect([s.next(), s.read(1, pipe, 8, true)]).toEqual([run(1, reader), null])
    expect(s.next()).toEqual(run(1, parent))
    const pid = s.start(1, { fork: true }) as number
    // The copy has the one thread, whose ID is its PID; the thread that started it comes next
    expect([s.running, s.thread, s.threadsOf(pid)]).toEqual([pid, pid, [pid]])
    s.pass(pid)
    expect(s.next()).toEqual(run(1, parent))
    expect(s.reap(1, pid, true)).toBeNull()
    expect(s.next()).toEqual(run(1))
    s.waitAt(1, 64)
    // The first hears of a signal, as on Linux, though others have waited for longer. The next is for one of those
    s.interrupt(1)
    expect(s.next()).toEqual(run(pid))
    s.pass(pid)
    expect([s.next(), s.interrupted(1)]).toEqual([run(1), true])
    s.pass(1)
    expect(s.next()).toEqual(run(pid))
    s.pass(pid)
    expect(s.next()).toEqual(run(1))
    s.waitAt(1, 64)
    expect([s.interruptThread(1, reader), s.interruptThread(1, 99), s.interruptThread(pid, reader)]).toEqual([true, false, false])
    expect(s.next()).toEqual(run(pid))
    s.put(pipe, new Uint8Array(3))
    s.end(pid, exit(5))
    expect(s.next()).toEqual(run(1, reader))
    expect(s.interrupted(1)).toBe(true)
    expect(s.next()).toEqual(run(1, reader))
    s.pass(1)
    expect([s.next(), s.interrupted(1), s.reap(1, pid, true)]).toEqual([run(1, parent), false, exit(5)])
    // Another program in this one's place: the thread is the first and only one
    s.alone(1)
    expect([s.thread, s.threadsOf(1), s.snapshot.length]).toEqual([1, [1], 0])
    s.pass(1)
    expect(s.snapshot().ready).toEqual([1])
  })

  it('counts threads with the processes, and ends a wait at a word by the time', () => {
    const s = new ProcessSchedule({ memory: 100, processes: 3 })
    s.next()
    const tid = s.startThread(1) as number
    child(s, 1)
    expect([s.startThread(3), s.start(3, { ends: [] })]).toEqual(['EAGAIN', 'EAGAIN'])
    s.end(3, exit(0))
    expect(s.next()).toEqual(run(1))
    s.waitAt(1, 8, { due: 500 })
    expect(s.next()).toEqual(run(1, tid))
    s.waitAt(1, 8, { due: 400 })
    expect(s.next()).toEqual(run(1, tid))
    expect([s.timer(1), s.interrupted(1)]).toEqual([{ due: 400, elapsed: true }, false])
    s.awake(1)
    s.endThread(1)
    expect([s.next(), s.timer(1)?.elapsed]).toEqual([run(1), true])
  })

  it('has one time for its clocks and its waits: the work done, and what was slept through when nobody had any', () => {
    let used = 0
    const time = new RunTime(() => used), s = new ProcessSchedule()
    s.next()
    const other = child(s, 1)
    s.sleep(other, [], time.after(1_000_000_000n))
    expect(s.next(undefined, time)).toEqual(run(1))
    // While one computes, a second is the work of a second
    used = PROCESS_WORK_PER_SECOND - 1
    s.pass(1)
    expect([s.next(undefined, time), time.ns]).toEqual([run(1), 999_999_999n])
    used++
    s.pass(1)
    expect([s.next(undefined, time), time.ns]).toEqual([run(1), 1_000_000_000n])
    s.sleep(1, [], time.after(3_600_000_000_000n))
    expect(s.next(undefined, time)).toEqual(run(other))
    s.awake(other)
    s.sleep(other, [], time.after(60_000_000_000n))
    // Nobody has work: an hour goes by at once, a minute first
    expect([s.next(undefined, time), time.ns, time.workNs]).toEqual([run(other), 61_000_000_000n, 1_000_000_000n])
    s.end(other, exit(0))
    expect([s.next(undefined, time), time.ns, time.workNs]).toEqual([run(1), 3_601_000_000_000n, 1_000_000_000n])
    // A year is further than a run can count, and the clock stays where the runtime and the proof both can
    time.reach(time.after(31_536_000_000_000_000n))
    expect([time.now, time.after(10n ** 18n)]).toEqual([2 ** 52, Number.MAX_SAFE_INTEGER])
    used += 5
    expect(time.now).toBe(2 ** 52 + 5)
  })

  it('keeps an end that nobody has yet, over a snapshot too, until it is taken or let go', () => {
    const s = new ProcessSchedule()
    s.next()
    const taken = s.pipe(1), gone = s.pipe(1)
    for (const pipe of [taken, gone]) { s.keep({ pipe, end: 'read' }); s.close(1, { pipe, end: 'read' }) }
    expect([s.state(taken).readers, s.mayWrite(1, taken, 3, true)]).toEqual([true, 3])
    s.put(taken, new Uint8Array(3))
    s.pass(1)
    const state = s.snapshot(), r = ProcessSchedule.restore(state)
    expect(state.kept).toEqual([{ pipe: taken, end: 'read' }, { pipe: gone, end: 'read' }])
    expect(r.snapshot()).toEqual(state)
    expect(() => ProcessSchedule.restore({ ...state, kept: [{ pipe: 9, end: 'read' }] })).toThrow('PROCESS_SCHEDULE_STATE_INVALID')
    r.next()
    r.open(1, { pipe: taken, end: 'read' })
    r.leave({ pipe: taken, end: 'read' })
    r.leave({ pipe: gone, end: 'read' })
    expect([r.read(1, taken, 9, false), r.mayWrite(1, gone, 1, true)]).toEqual([new Uint8Array(3), 'EPIPE'])
    r.pass(1)
    expect(r.snapshot().kept).toBeUndefined()
  })

  it('closes an end for all that hold it, and lets go on who waits at the other or for room for the whole', () => {
    const s = new ProcessSchedule()
    s.next()
    const pipe = s.pipe(1), reader = child(s, 1)
    s.close(reader, { pipe, end: 'write' })
    expect(s.read(reader, pipe, 1, true)).toBeNull()
    expect(s.next()).toEqual(run(1))
    s.shut({ pipe, end: 'write' })
    // Closed again by the descriptor that it was of, which changes nothing
    s.close(1, { pipe, end: 'write' })
    s.pass(1)
    expect(s.next()).toEqual(run(reader))
    expect(s.read(reader, pipe, 1, true)).toEqual(new Uint8Array(0))
    s.end(reader, exit(0))
    s.next()
    const other = s.pipe(1), writer = child(s, 1)
    s.close(writer, { pipe: other, end: 'read' })
    s.put(other, new Uint8Array(PROCESS_PIPE_CAPACITY - 9))
    s.waitForRoom(writer, other, 10)
    s.next()
    expect(s.read(1, other, 1, false)).toHaveLength(1)
    expect(s.waitOf(writer)).toBeNull()
    s.pass(1)
    expect(s.next()).toEqual(run(writer))
    // Looking takes nothing out
    expect([s.read(writer, other, 5, false, true)!.length, s.state(other).length]).toEqual([5, PROCESS_PIPE_CAPACITY - 10])
  })

  it('refuses a state that no schedule can be in', () => {
    const s = new ProcessSchedule()
    s.next()
    s.pipe(1)
    s.pass(1)
    const state = s.snapshot(), [first] = state.processes
    for (const bad of [
      { ...state, ready: [] }, { ...state, ready: [1, 1] }, { ...state, ready: [1, 2] }, { ...state, processes: [] },
      { ...state, processes: [{ ...first!, end: exit(0) }] }, { ...state, pipes: [] }, { ...state, nextPipe: 1 },
      { ...state, processes: [{ ...first!, ends: [] }] }, { ...state, waiting: [1] },
      { ...state, processes: [{ ...first!, stopped: 9 }] }, { ...state, processes: [{ ...first!, ending: 15 }] },
      { ...state, processes: [{ ...first!, news: NEWS_STOPPED }] }, { ...state, processes: [{ ...first!, stopped: 19, news: NEWS_CONTINUED }] },
      { ...state, processes: [{ ...first!, threads: [{ tid: 1, wait: null }] }] }, { ...state, nextPid: 3, processes: [{ ...first!, threads: [{ tid: 2, wait: null }] }] },
    ]) expect(() => ProcessSchedule.restore(bad)).toThrow('PROCESS_SCHEDULE_STATE_INVALID')
  })
})
