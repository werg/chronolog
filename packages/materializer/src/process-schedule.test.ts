import { describe, expect, it } from 'vitest'
import { PROCESS_PIPE_ATOMIC, PROCESS_PIPE_CAPACITY, ProcessSchedule, type ProcessScheduleState } from './process-schedule.js'

const run = (pid: number) => ({ kind: 'run', pid })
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
    // From one that cannot be stopped it takes more than it holds otherwise
    expect(s.mayWrite(1, pipe, 1_000_000, true, 1 << 26)).toBe(1_000_000)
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
    expect(s.outside()).toEqual([{ pid: 1, outside: { http: 'a' } }, { pid: reader, outside: { stdin: true, until: 500 } }])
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

  it('keeps process groups and sessions, and gives the terminal to a group of the first session', () => {
    const s = new ProcessSchedule()
    s.next()
    const job = child(s, 1)
    expect(s.setpgid(job, job, job)).toBeNull()
    const part = child(s, job)
    expect([s.placeOf(part), s.members(job), s.members(1)]).toEqual([{ group: job, session: 1 }, [job, part], [1]])
    expect(s.setTerminal(part, job)).toBeNull()
    expect(s.terminal).toBe(job)
    expect(ProcessSchedule.restore({ ...cutAt(s, part) }).members(job)).toEqual([job, part])
    // Nobody is in that group; a process that is not its child; one that leads a group
    expect([s.setTerminal(part, 99), s.setpgid(part, job, part), s.setsid(job)]).toEqual(['EPERM', 'ESRCH', 'EPERM'])
    expect(s.setsid(part)).toBeNull()
    expect([s.placeOf(part), s.setTerminal(part, part), s.setpgid(1, job, part)]).toEqual([{ group: part, session: part }, 'ENOTTY', 'EPERM'])
  })

  it('goes on with the rest of a turn that the end of a step cut, before all others', () => {
    const s = new ProcessSchedule()
    s.next()
    const one = child(s, 1)
    const again = ProcessSchedule.restore(cutAt(s, one, 7))
    expect(again.next()).toEqual({ kind: 'run', pid: one })
    expect([again.taken(one), again.taken(one)]).toEqual([7, 0])
    again.pass(one)
    expect(again.next()).toEqual({ kind: 'run', pid: 1 })
    expect(again.taken(1)).toBe(0)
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
      { ...state, processes: [{ ...first!, ends: [] }] },
    ]) expect(() => ProcessSchedule.restore(bad)).toThrow('PROCESS_SCHEDULE_STATE_INVALID')
  })
})
