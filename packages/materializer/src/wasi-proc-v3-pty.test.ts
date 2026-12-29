// Pseudo-terminals and stopped processes (docs/WASI_PROCESSES.md, "Terminals" and "Signals"): what a program sees is the same in a
// one-shot run, in a long-running job in one step and in many, and on a device that has only the checkpoint.
import { afterEach, describe, expect, it } from 'vitest'
import { clearWarmContinuationInstances } from './wasi-proc-v3-quantum.js'
import { $, drop, fork, job, num, oneShot, program, prints, proves, steps } from './wasi-job-test-fixture.js'
import { ECHO, ICANON, TOSTOP } from './wasi-tty.js'

afterEach(() => { clearWarmContinuationInstances() })

/** The same, once the child has the terminal for its session and its standard descriptors. */
const login = (does: string) => fork(`(call $login (local.get $m)) ${does}`)
const PTMX = `(local.set $m (call $open '/dev/ptmx' (i32.const 0)))`
const m = '(local.get $m)', pty = '(local.get $s)', pid = '(local.get $pid)', char = (c: string) => c.charCodeAt(0)
/** As a shell does. */
const SIGTTOU_IGNORED = drop($('catch', 0, 0, 1 << 21, 0))
/** Makes a process a group of its own, from both sides. */
const own = (child: string) => drop($('setpgid', child, child))
/** Goes on once its process group is in the foreground of descriptor 0. */
const foreground = (group: number) => `(loop $w ${drop($('yield'))} ${drop($('tty_group', 0, 44))} (br_if $w (i32.ne (i32.load (i32.const 44)) (i32.const ${group}))))`
/** Changes the local flags of the terminal `fd`, or its VMIN, by the record that lies at 1100. */
const mode = (fd: number | string, action: number, change: string) => `${drop($('tty_get', fd, 1100))} ${change} ${num($('tty_set', fd, action, 1100))}`
const lflag = (clear: number, set: number) => `(i32.store (i32.const 1112) (i32.or (i32.and (i32.load (i32.const 1112)) (i32.const ${~clear})) (i32.const ${set})))`
const vmin = (n: number) => `(i32.store8 (i32.const 1122) (i32.const ${n}))`

describe('a pseudo-terminal', () => {
  it('takes lines from its master to who has it open, and back what is echoed and written, until nobody has it any more', async () => {
    const info = (fd: string) => `${num($('tty_info', fd, 48))} ${num('(i32.load (i32.const 48))')} ${num('(i32.load (i32.const 52))')}`
    expect(await prints(`${PTMX} ${info(m)}
      (call $tell (call $open '/dev/pts/1' (i32.const 0)))
      ${login(`(local.set $n (call $get (i32.const 0))) (call $say 'got ') (call $tell (local.get $n)) (local.set $s (call $open '/dev/tty' (i32.const 0))) ${info(pty)} (call $exit (i32.const 3))`)}
      ${drop(`(call $put ${m} 'hi\n')`)} ${$('all', m)} ${$('wait', pid, 0)}`))
      .toBe('0 0 1 E44 hi\r\ngot hi\r\n0 0 0 E29 768 ')
  })

  it('edits lines, ends a file and takes characters one by one, as its mode says', async () => {
    const typed = (text: string) => drop(`(call $put ${m} '${text}')`), reads = $('show', pty)
    expect(await prints(`${PTMX} (local.set $s (call $open '/dev/pts/0' (i32.const 0)))
      ${typed('abc\x7fd\nnext\n')} ${reads} ${reads} ${typed('part\x04')} ${reads} ${typed('\x04')} ${reads}
      ${typed('un')} ${mode(m, 0, lflag(ICANON | ECHO, 0))} ${typed('raw')} ${reads}
      ${typed('gone')} ${mode(pty, 2, vmin(0))} ${reads} ${typed('x')} ${reads}
      ${drop(`(call $put ${pty} 'out\n')`)} ${$('show', m)}`))
      .toBe('abd\nnext\npartEOF 0 unraw0 EOF xabc\b \bd\r\nnext\r\npartunout\r\n')
  })

  it('answers at once where nothing is there and its descriptor does not wait, and is a device without a place in it', async () => {
    const stat = (fd: string) => `${num($('fdstat', fd, 200))} ${num('(i32.load8_u (i32.const 200))')} ${num('(i32.wrap_i64 (i64.and (i64.load (i32.const 208)) (i64.const 36)))')}`
    expect(await prints(`(local.set $m (call $open '/dev/ptmx' (i32.const 4))) ${$('show', m)}
      (local.set $s (call $open '/dev/pts/0' (i32.const 4))) ${$('show', pty)} ${stat(m)} ${stat(pty)}
      ${drop(`(call $put ${m} 'half')`)} ${$('show', pty)} ${$('show', m)}`))
      .toBe('E6 E6 0 2 0 0 2 0 E6 half')
  })

  it('is waited for by poll with what a read would give, and has its name in a directory', async () => {
    const ready = (fd: string) => `(memory.fill (i32.const 700) (i32.const 0) (i32.const 48)) (i32.store8 (i32.const 708) (i32.const 1)) (i32.store (i32.const 716) ${fd})
      ${num($('poll', 700, 800, 1, 840))} ${num('(i32.load (i32.const 816))')} ${num('(i32.load16_u (i32.const 824))')}`
    expect(await prints(`${PTMX} ${login("(call $say 'out\n')")} ${ready(m)} ${$('show', m)} ${$('wait', pid, 0)} ${ready(m)}
      (local.set $m (call $open '/dev/ptmx' (i32.const 0))) (local.set $s (call $open '/dev/pts/1' (i32.const 0))) ${drop(`(call $put ${m} 'one\ntwo\nth')`)} ${ready(pty)}
      ${num($('readdir', "(call $open '/dev/pts' (i32.const 0))", 1024, 256, '(i64.const 0)', 48))} ${num('(i32.load8_u (i32.const 1044))')} ${num('(i32.load8_u (i32.const 1048))')}`))
      .toBe('0 5 1 out\r\n0 0 0 1 0 4 0 0 2 48 ')
  })

  it('hangs up to an epoll as to poll, once nobody has it open', async () => {
    expect(await prints(`${PTMX} ${login('')} ${$('wait', pid, 0)} (local.set $s (call $epoll)) (call $add ${pty} ${m} (i32.const 0x2005)) (call $due ${pty} (i32.const 0))`)).toBe('0 4 :20 ; ')
  })

  it('makes room for what is written as it is read, with a return before each new line', async () => {
    expect(await prints(`${PTMX} ${login(`(memory.fill (i32.const 20000) (i32.const 10) (i32.const 50000))
        (loop $l (local.set $n (i32.add (local.get $n) (i32.const 1)))
          (local.set $s (i32.const 0))
          (loop $rest
            (if (call $put (i32.const 1) (i32.add (i32.const 20000) (local.get $s)) (i32.sub (i32.const 50000) (local.get $s))) (then (unreachable)))
            (br_if $rest (i32.lt_u (local.tee $s (i32.add (local.get $s) (i32.load (i32.const 8)))) (i32.const 50000))))
          (br_if $l (i32.lt_u (local.get $n) (i32.const 2))))`)}
      (loop $l (local.set $s (call $get ${m})) (if (i32.gt_s (local.get $s) (i32.const 0)) (then (local.set $n (i32.add (local.get $n) (local.get $s))) (br $l))))
      ${num('(local.get $n)')} ${$('tell', pty)}`, 20_000)).toBe('200000 E29 ')
  })

  it('has its size from either side, of which its foreground hears once', async () => {
    const size = (fd: number | string) => `${drop($('tty_get', fd, 1100))} ${num('(i32.load16_u (i32.const 1148))')} ${num('(i32.load16_u (i32.const 1150))')}`
    expect(await prints(`${PTMX} ${num($('tty_size_set', m, 80, 24))} ${drop($('pipe', 60, 0))}
      ${login(`${drop($('catch', 1 << 27, 0, 0, 0))} ${size(0)} (call $say 'R') ${$('show', 0)} ${drop($('next', 44))} ${num('(i32.load (i32.const 44))')} ${size(0)}
        ${num($('tty_size_set', 0, 100, 30))} ${drop($('next', 44))} ${num('(i32.load (i32.const 44))')} ${num($('tty_size_set', 0, 1, 2))}`)}
      ${$('until', m, char('R'))} ${num($('tty_size_set', m, 100, 30))} ${$('all', m)} ${size(m)}
      ${num($('tty_size_set', m, 65536, 1))} ${num($('tty_size_set', '(i32.load (i32.const 60))', 1, 1))}`))
      .toBe('0 80 24 R0 E6 28 100 30 0 0 0 E29 1 2 28 59 ')
  })
})

describe('the terminal of a session', () => {
  it('is taken by who leads a session without one, and by nobody else', async () => {
    const control = (fd: string, take: number) => num($('tty_control', fd, take))
    expect(await prints(`${PTMX} (local.set $s (call $open '/dev/pts/0' (i32.const 0))) ${drop($('catch', 1, 0, 0, 0))}
      ${control(pty, 2)} ${control(pty, 0)} ${num($('tty_group', pty, 44))}
      ${fork(control(pty, 1))} ${$('wait', pid, 0)}
      ${control(pty, 1)} ${control(pty, 1)} ${num($('tty_group', m, 44))} ${num('(i32.load (i32.const 44))')}
      (local.set $n (call $open '/dev/ptmx' (i32.const 0))) (local.set $n (call $open '/dev/pts/1' (i32.const 0))) ${control('(local.get $n)', 1)}
      ${fork(`${control(pty, 0)} ${drop($('setsid', 40))} ${control(pty, 1)} ${num($('tty_group', pty, 44))} ${control('(local.get $n)', 1)} (call $exit (i32.const 0))`)} ${$('wait', pid, 0)}
      ${control(pty, 0)} ${drop($('next', 44))} ${num('(i32.load (i32.const 44))')} ${num("(i32.lt_s (call $open '/dev/tty' (i32.const 0)) (i32.const 0))")}
      ${drop($('pipe', 60, 0))} ${control('(i32.load (i32.const 60))', 1)}`))
      .toBe('28 59 59 63 0 0 0 0 1 63 63 63 59 0 0 0 1 1 59 ')
  })

  it('hangs up when its master is closed: who takes no notice ends, also one that is stopped', async () => {
    const wait = `${drop($('close', '(i32.load (i32.const 64))'))} ${$('until', m, char('R'))} ${drop($('close', m))} ${$('show', '(i32.load (i32.const 60))')} ${$('wait', pid, 0)}`
    // The session's leader ends by SIGHUP, and so does its stopped child, the last with the pipe's end
    expect(await prints(`${PTMX} ${drop($('pipe', 60, 0))}
      ${login(`${fork(`${own('(i32.const 0)')} ${$('show', 0)}`)} ${own(pid)} ${$('wait', pid, 2)} (call $say 'R') ${$('show', 0)}`)} ${wait}`))
      .toBe('5503 REOF 1 ')
    expect(await prints(`${PTMX} ${drop($('pipe', 60, 0))}
      ${fork(`${drop($('dup2', 1, 9, 0))} ${$('login', m)} ${drop($('catch', 1, 0, 0, 0))} (call $say 'R') (local.set $s (call $get (i32.const 0))) ${drop($('dup2', 9, 1, 0))}
        ${$('tell', pty)} ${drop($('next', 44))} ${num('(i32.load (i32.const 44))')} ${$('show', 0)} ${num("(call $put (i32.const 0) 'x')")} ${num($('tty_get', 0, 1100))} (call $tell (call $open '/dev/pts/0' (i32.const 0)))`)} ${wait}`))
      .toBe('REOF 1 EOF 29 29 E44 EOF 0 ')
  })
})

describe('job control', () => {
  it('stops a command at Ctrl-Z, which goes on in the background until it reads, and then in the foreground', async () => {
    // PID 1 is the emulator, 2 the shell and 3 the command
    expect(await prints(`${PTMX}
      ${login(`${SIGTTOU_IGNORED}
        ${fork(`${own('(i32.const 0)')} ${foreground(3)} (call $say 'R') ${$('show', 0)} (call $exit (i32.const 7))`)}
        ${own(pid)} ${drop($('tty_set_group', 0, pid))} ${$('wait', pid, 2)}
        ${drop($('tty_set_group', 0, 2))} ${drop($('kill', -3, 18))} ${$('wait', pid, 8)} ${$('wait', -1, 2)} (call $say 'S')
        ${drop($('tty_set_group', 0, pid))} ${drop($('kill', -3, 18))} ${$('wait', pid, 0)}`)}
      ${$('until', m, char('R'))} ${drop(`(call $put ${m} '\x1a')`)} ${$('until', m, char('S'))} ${drop(`(call $put ${m} 'x\n')`)} ${$('all', m)} ${$('wait', pid, 0)}`))
      .toBe('R^Z5247 65535 5503 Sx\r\nx\r\n1792 E29 0 ')
  })

  it('stops who writes or sets the terminal in the background, unless it ignores the signal, and refuses who nobody could continue', async () => {
    const background = (does: string) => `${fork(`${own('(i32.const 0)')} ${does}`)} ${own(pid)}`
    expect(await prints(`${PTMX} ${login(`
      ${mode(0, 0, lflag(0, TOSTOP))}
      ${background("(call $say 'late ')")} ${$('wait', pid, 2)} ${drop($('kill', pid, 9))} ${$('wait', pid, 0)}
      ${mode(0, 0, lflag(TOSTOP, 0))}
      ${background("(call $say 'free ')")} ${$('wait', pid, 0)}
      ${background(`${drop($('tty_get', 0, 1100))} (call $quit ${$('tty_set', 0, 0, 1100)})`)} ${$('wait', pid, 2)} ${drop($('kill', pid, 18))} ${$('wait', pid, 0)}
      ${background(`${SIGTTOU_IGNORED} ${drop($('tty_get', 0, 1100))} (call $quit ${$('tty_set', 0, 0, 1100)})`)} ${$('wait', pid, 2)}
      ${background(`${drop($('catch', 1 << 21, 0, 0, 0))} ${drop($('tty_get', 0, 1100))} (call $quit ${$('tty_set', 0, 0, 1100)})`)} ${$('wait', pid, 2)}
      ${background(`${drop($('catch', 0, 0, 1 << 20, 0))} (call $exit (i32.sub (i32.const 0) ${$('get', 0)}))`)} ${$('wait', pid, 2)}
      ${drop($('pipe', 60, 0))}
      ${background(`${fork(`(loop $w ${drop($('yield'))} (br_if $w (i32.ne ${$('kill', 8, 0)} (i32.const 71)))) ${$('show', 0)}`)}`)} ${$('wait', pid, 0)} ${drop($('close', '(i32.load (i32.const 64))'))} ${$('show', '(i32.load (i32.const 60))')}`)}
      ${$('all', m)}`)).toBe('0 5759 9 0 free 0 5759 6912 0 6912 7424 0 E29 EOF E29 ')
  })
})

describe('a stopped process', () => {
  const status = (n: number, options: number) => $('wait', n, options)
  it('goes on where it was, and its parent is told once of either', async () => {
    expect(await prints(`
      ${fork(`${num($('kill', 2, 19))} (call $say 'on ') (call $exit (i32.const 3))`)}
      ${status(2, 2)} ${status(2, 3)} ${status(2, 1)} ${num($('kill', 2, 18))} ${status(2, 9)} ${status(2, 9)} ${status(2, 0)} ${status(2, 1)}
      ${fork(`(loop $on ${drop($('yield'))} (br $on))`)}
      ${num($('kill', 3, 19))} ${status(-1, 2)} ${num('(i32.load (i32.const 40))')} ${num($('kill', 3, 15))} ${status(3, 1)} ${num($('kill', 3, 18))} ${status(3, 0)}
      ${fork(`${drop($('kill', 4, 19))}`)}
      ${status(0, 2)} ${num($('kill', 4, 9))} ${status(-1, 0)} ${status(-77, 1)} ${num($('waitpid', 4, 36, 4))}`))
      .toBe('4991 E6 E6 0 65535 E6 0 on 768 E12 0 4991 3 0 E6 0 15 4991 0 9 E12 28 ')
  })

  it('is not stopped by Ctrl-Z\'s signal where nobody could continue it, and a run ends where only stopped ones are left, but a job waits', async () => {
    expect(await prints(`${num($('kill', 1, 20))} (call $say 'on')`, 10)).toBe('0 on')
    const stuck = program(`(call $say 'on') ${drop($('kill', 1, 19))} (call $say 'off')`), step = await job(stuck), waits = await step({})
    expect(await oneShot(stuck)).toMatchObject({ rejected: 'wasi:deadlock' })
    expect(waits).toMatchObject({ status: 'suspended', waitReason: 'input', stdout: 'on' })
    const sent = (signal: string, signo: number) => step({ checkpointRoot: waits.checkpointRoot!, deliveries: [{ kind: 'signal', signal, signo }] }, true)
    expect(await sent('SIGTERM', 15)).toMatchObject({ status: 'suspended', stdout: 'on' })
    expect(await sent('SIGKILL', 9)).toMatchObject({ status: 'exited', signal: 9, stdout: 'on' })
    expect(await sent('SIGCONT', 18)).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'onoff' })
  })

  it('has no parent once that has ended, in the same step as in a later one', async () => {
    const step = await job(program(`${drop($('pipe', 60, 0))} ${fork(`${fork(`(loop $w ${drop($('yield'))} (br_if $w (i32.ne ${$('kill', 2, 0)} (i32.const 71)))) ${drop($('ids', 48))} ${num('(i32.load (i32.const 52))')}`)}`)}
      ${$('wait', pid, 0)} ${drop($('close', '(i32.load (i32.const 64))'))} ${$('show', '(i32.load (i32.const 60))')}`))
    const [whole] = await steps(step, 100_000_000), cut = await steps(step, 100)
    expect(whole).toMatchObject({ status: 'exited', stdout: '0 0 EOF ' })
    expect(cut.at(-1)!.stdout).toBe(whole!.stdout)
  })

  it('may be a program that cannot stop between two instructions', async () => {
    const WHOLE = '(table 1 1 funcref) (func (export "change") (table.set (i32.const 0) (table.get (i32.const 0))))'
    const child = `${num($('kill', 2, 19))} (call $say 'on ') (call $exit (i32.const 3))`
    const parent = `(if (call $posix_spawn '/pkg/child' (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)) (then (unreachable)))
      ${status(2, 2)} ${num($('kill', 2, 18))} ${status(2, 0)}`
    for (const [a, b] of [['', WHOLE], [WHOLE, '']] as const) expect(await oneShot(program(parent, a), program(child, b))).toMatchObject({ exitCode: 0, stdout: '4991 0 0 on 768 ' })
  })
})

describe('the terminal that a long-running job is at', () => {
  const SHELL = program(`${SIGTTOU_IGNORED}
    ${fork(`${own('(i32.const 0)')} ${foreground(2)} ${$('show', 0)} (call $exit (i32.const 7))`)}
    ${own(pid)} ${drop($('tty_set_group', 0, pid))} ${$('wait', pid, 2)} ${drop($('tty_set_group', 0, 1))} ${$('show', 0)}
    ${drop($('tty_set_group', 0, pid))} ${drop($('kill', -2, 18))} ${$('wait', pid, 0)} ${num($('tty_size_set', 0, 1, 1))} ${num($('tty_info', 0, 48))} ${num('(i32.load (i32.const 48))')}`)

  it('stops its foreground at Ctrl-Z, from which another device goes on', async () => {
    const step = await job(SHELL), outputs = []
    for (const cold of [false, true]) {
      const all = [await step({ tty: { cols: 80, rows: 24 } }, cold)]
      for (const data of ['\x1a', 'fg\n', 'typed\n']) all.push(await step({ checkpointRoot: all.at(-1)!.checkpointRoot!, deliveries: [{ kind: 'stdin', data }] }, cold))
      outputs.push(all)
    }
    const [all, loaded] = outputs
    expect(loaded).toEqual(all)
    expect(all![1]).toMatchObject({ status: 'suspended', waitReason: 'stdin', stdout: '^Z5247 ', processes: [{ pid: 1, state: 'waiting' }, { pid: 2, state: 'stopped' }] })
    expect(all![2]).toMatchObject({ status: 'suspended', waitReason: 'stdin', processes: [{ pid: 1, state: 'waiting' }, { pid: 2, state: 'waiting' }] })
    expect(all![3]).toMatchObject({ status: 'exited', exitCode: 0, stdout: '^Z5247 fg\r\nfg\r\ntyped\r\ntyped\r\n1792 63 0 4294967295 ' })
  })

  it('takes Ctrl-Z from a program by itself as nothing', async () => {
    const step = await job(program($('show', 0))), first = await step({ tty: {} })
    const stopped = await step({ checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'stdin', data: '\x1a' }] })
    expect(stopped).toMatchObject({ status: 'suspended', waitReason: 'stdin', stdout: '^Z' })
    expect(await step({ checkpointRoot: stopped.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'x\n' }] })).toMatchObject({ status: 'exited', stdout: '^Zx\r\nx\r\n' })
  })
})

describe('a proof', () => {
  it('is refused for what the proof guest does not have, and made for the rest of the same calls', async () => {
    // No child is there: the caller's group and `WUNTRACED` answer as any child does
    const waits = `${num($('waitpid', -1, 36, 1))} ${num($('waitpid', 0, 36, 1))} ${num($('waitpid', -1, 36, 2))}`
    expect((await proves(`${num($('kill', 1, 0))} ${num($('kill', 1, 18))} ${waits}`)).output).toMatchObject({ exitCode: 0, stdout: '0 0 12 12 12 ' })
    await expect(proves(PTMX)).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:/dev/ptmx')
    await expect(proves(drop($('kill', 1, 19)))).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:a stopped process')
  })
})
