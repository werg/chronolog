// inotify (docs/WASI_PROCESSES.md, "Watching files"): what a program reads of what it does itself is the same in a one-shot run, in one step of a job
// and in many, and on a device that has only the checkpoint; and what others do to the drive reaches a job that waits.
import { afterEach, describe, expect, it } from 'vitest'
import { $, drop, fork, job, num, oneShot, prints, program, proves, steps } from './wasi-job-test-fixture.js'
import { clearWarmContinuationInstances } from './wasi-proc-v3-quantum.js'
import { IN_ACCESS, IN_ATTRIB, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_IGNORED, IN_ISDIR, IN_MODIFY, IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO, IN_OPEN, IN_Q_OVERFLOW } from './wasi-watch.js'

afterEach(() => { clearWarmContinuationInstances() })

const NAMES = { ACCESS: IN_ACCESS, MODIFY: IN_MODIFY, ATTRIB: IN_ATTRIB, CLOSE_WRITE: IN_CLOSE_WRITE, CLOSE_NOWRITE: IN_CLOSE_NOWRITE, OPEN: IN_OPEN, MOVED_FROM: IN_MOVED_FROM, MOVED_TO: IN_MOVED_TO, CREATE: IN_CREATE, DELETE: IN_DELETE, DELETE_SELF: IN_DELETE_SELF, MOVE_SELF: IN_MOVE_SELF, Q_OVERFLOW: IN_Q_OVERFLOW, IGNORED: IN_IGNORED, ISDIR: IN_ISDIR }
/** The events that `$events` has printed, as `inotifywait` might: `1 CREATE|ISDIR name`, with the cookie of a rename after `#`. */
const said = (stdout: string): string[] => stdout.replaceAll('\0', '').split(';').filter(text => text !== '').map(text => {
  const [, wd, mask, cookie, name] = /^(\d+) (\d+) (\d+) (.*)$/su.exec(text)!
  const bits = Object.entries(NAMES).filter(([, bit]) => (Number(mask) & bit) !== 0).map(([bit]) => bit)
  return `${wd === '4294967295' ? '-1' : wd} ${bits.join('|')}${name === '' ? '' : ` ${name}`}${cookie === '0' ? '' : ` #${cookie}`}`
})
const w = '(local.get $m)', ALL = 0xfff
const watcher = (flags = 0) => `(local.set $m ${$('watcher', flags)})`
const watch = (path: string, mask = ALL) => drop(`(call $watch ${w} '${path}' (i32.const ${mask}))`)
const does = (name: string, ...paths: string[]) => drop(`(call $path_${name} ${paths.map(path => `(i32.const 3) '${path}'`).join(' ')})`)
const file = (path: string) => `(call $file '${path}')`
const events = $('events', w)

describe('what the programs of a job do', () => {
  it('is told in order, to who watches the directory and to who watches the file', async () => {
    const out = await prints(`${does('mkdir', '/tmp/d')} ${watcher()} ${watch('/tmp/d')} ${file('/tmp/d/a')} ${watch('/tmp/d/a')} ${events}
      (local.set $n (call $openw '/tmp/d/a' (i32.const 9))) (drop (call $put (local.get $n) 'x')) (drop (call $put (local.get $n) 'y')) ${drop($('close', '(local.get $n)'))}
      (drop (call $path_chmod (i32.const 3) '/tmp/d/a' (i32.const 0x180))) ${does('mkdir', '/tmp/d/sub')} ${events} ${does('unlink', '/tmp/d/a')} ${does('rmdir', '/tmp/d/sub')} ${does('rmdir', '/tmp/d')} ${events}`)
    expect(said(out)).toEqual([
      '1 CREATE a', '1 OPEN a', '1 MODIFY a', '1 CLOSE_WRITE a',
      '1 OPEN a', '2 OPEN', '1 MODIFY a', '2 MODIFY', '1 MODIFY a', '2 MODIFY', '1 MODIFY a', '2 MODIFY', '1 CLOSE_WRITE a', '2 CLOSE_WRITE', '1 ATTRIB a', '2 ATTRIB', '1 CREATE|ISDIR sub',
      '2 ATTRIB', '2 DELETE_SELF', '2 IGNORED', '1 DELETE a', '1 DELETE|ISDIR sub', '1 DELETE_SELF', '1 IGNORED',
    ])
  })

  it('tells the same thing once until it is read', async () => {
    const out = await prints(`${file('/tmp/a')} ${watcher()} ${watch('/tmp/a', IN_MODIFY)} (local.set $n (call $openw '/tmp/a' (i32.const 1)))
      (drop (call $put (local.get $n) 'x')) (drop (call $put (local.get $n) 'y')) ${events} (drop (call $put (local.get $n) 'z')) ${events}`)
    expect(said(out)).toEqual(['1 MODIFY', '1 MODIFY'])
  })

  it('tells of an open that empties a file before it tells that the file is empty, and of that together with the first write', async () => {
    const out = await prints(`${file('/tmp/a')} ${watcher()} ${watch('/tmp')} ${file('/tmp/a')} ${events}`)
    expect(said(out)).toEqual(['1 OPEN a', '1 MODIFY a', '1 CLOSE_WRITE a'])
  })

  it('tells a directory of what is gone after it has told who watches that itself', async () => {
    const out = await prints(`${does('mkdir', '/tmp/d')} ${does('mkdir', '/tmp/d/s')} ${watcher()} ${watch('/tmp/d')} ${watch('/tmp/d/s')} ${does('rmdir', '/tmp/d/s')} ${events}`)
    expect(said(out)).toEqual(['2 DELETE_SELF', '2 IGNORED', '1 DELETE|ISDIR s'])
  })

  it('follows what is renamed, and ends with what is replaced', async () => {
    const out = await prints(`${does('mkdir', '/tmp/d')} ${does('mkdir', '/tmp/d/s')} ${does('mkdir', '/tmp/e')} ${file('/tmp/e/old')} ${file('/tmp/d/new')}
      ${watcher()} ${watch('/tmp/d', 0xfc6)} ${watch('/tmp/d/s', 0xfc6)} ${watch('/tmp/e', 0xfc6)} ${watch('/tmp/e/old', 0xfc6)}
      ${does('rename', '/tmp/d/new', '/tmp/e/old')} ${does('rename', '/tmp/d/s', '/tmp/e/t')} ${file('/tmp/e/t/x')} ${events}`)
    expect(said(out)).toEqual([
      '1 MOVED_FROM new #1', '3 MOVED_TO old #1', '4 ATTRIB', '4 DELETE_SELF', '4 IGNORED',
      '1 MOVED_FROM|ISDIR s #2', '3 MOVED_TO|ISDIR t #2', '2 MOVE_SELF', '2 CREATE x', '2 MODIFY x',
    ])
  })

  it('tells who watches a directory that another one replaces', async () => {
    const out = await prints(`${does('mkdir', '/tmp/x')} ${does('mkdir', '/tmp/y')} ${watcher()} ${watch('/tmp')} ${watch('/tmp/x')} ${watch('/tmp/y')} ${does('rename', '/tmp/x', '/tmp/y')} ${events}`)
    expect(said(out)).toEqual(['1 MOVED_FROM|ISDIR x #1', '1 MOVED_TO|ISDIR y #1', '3 ATTRIB|ISDIR', '2 MOVE_SELF', '3 DELETE_SELF', '3 IGNORED'])
  })

  it('tells of descriptors that are read and closed, with the last of each', async () => {
    const out = await prints(`${does('mkdir', '/tmp/d')} ${file('/tmp/d/a')} ${watcher()} ${watch('/tmp/d')} (local.set $s (call $open '/tmp/d/a' (i32.const 0)))
      (drop (call $dup2 (local.get $s) (i32.const 20) (i32.const 0))) ${drop($('get', '(local.get $s)'))} ${drop($('get', '(local.get $s)'))} ${drop($('close', '(local.get $s)'))} ${events}
      ${fork(drop($('close', 20)))} ${$('wait', '(local.get $pid)', 0)} ${drop($('close', 20))} ${events}`)
    const [before, after] = out.split(/(?<=;)0 /u)
    expect([said(before!), said(after!)]).toEqual([['1 OPEN a', '1 ACCESS a'], ['1 CLOSE_WRITE a']])
  })

  it('wakes another process that waits to read, or polls', async () => {
    const poll = (ms: number) => `(memory.fill (i32.const 700) (i32.const 0) (i32.const 96)) (i32.store8 (i32.const 708) (i32.const 1)) (i32.store (i32.const 716) ${w})
      (i32.store (i32.const 764) (i32.const 1)) (i64.store (i32.const 772) (i64.const ${ms * 1_000_000})) ${num($('poll', 700, 900, 2, 1000))} ${num('(i32.load (i32.const 1000))')} ${num('(i32.load8_u (i32.const 910))')} ${num('(i32.load (i32.const 916))')}`
    // How many there are, of what the first is (0 the time, 1 a read), and the bytes there are to read
    expect(await prints(`${watcher()} ${watch('/tmp', IN_CREATE)} ${fork(file('/tmp/a'))} ${events} ${$('wait', '(local.get $pid)', 0)} ${fork(file('/tmp/b'))} ${poll(5_000)} ${events}`))
      .toBe(`1 256 0 a${'\0'.repeat(15)};0 0 1 1 32 1 256 0 b${'\0'.repeat(15)};`)
    const late = program(`${watcher()} ${watch('/tmp', IN_CREATE)} ${poll(5)}`), step = await job(late), waits = await step({ quantumFuel: 1_000_000 })
    expect(await oneShot(late)).toMatchObject({ exitCode: 0, stdout: '0 1 0 0 ' })
    expect(waits).toMatchObject({ status: 'suspended', waitReason: 'input', waitTimeoutMs: 5 })
    expect(await step({ quantumFuel: 1_000_000, checkpointRoot: waits.checkpointRoot! }, true)).toMatchObject({ status: 'suspended', waitTimeoutMs: 5 })
  })

  it('a descriptor without anything to read waits, or says so, and takes no part of an event', async () => {
    expect(await prints(`${watcher(4)} ${watch('/tmp', IN_CREATE)} ${events} ${file('/tmp/a')}
      (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 31)) ${num($('read', w, 0, 1, 8))} ${num(`(call $put ${w} 'x')`)} ${events} ${events}`)).toBe(`E6 28 8 1 256 0 a${'\0'.repeat(15)};E6 `)
    // Nobody can write to the file any more
    expect(await oneShot(program(`${watcher()} ${watch('/tmp')} ${events}`))).toMatchObject({ rejected: 'wasi:deadlock' })
  })
})

describe('a watch', () => {
  it('is one for a path and descriptor, whose mask is replaced or added to', async () => {
    const out = await prints(`${does('mkdir', '/tmp/d')} ${watcher()} ${[IN_CREATE, IN_DELETE, 0x2000_0000 | IN_CREATE].map(mask => num(`(call $watch ${w} '/tmp/d' (i32.const ${mask}))`)).join(' ')} ${file('/tmp/d/a')} ${does('unlink', '/tmp/d/a')}
      ${num($('watch_remove', w, 1))} ${num($('watch_remove', w, 1))} ${num(`(call $watch ${w} '/tmp/d' (i32.const ${IN_CREATE}))`)} ${events}`)
    expect(out.slice(0, 13)).toBe('1 1 1 0 28 2 ')
    expect(said(out.slice(13))).toEqual(['1 CREATE a', '1 DELETE a', '1 IGNORED'])
  })

  it('may be for one event', async () => {
    expect(said(await prints(`${watcher()} ${watch('/tmp', 0x8000_0000 | IN_CREATE)} ${file('/tmp/a')} ${file('/tmp/b')} ${events}`))).toEqual(['1 CREATE a', '1 IGNORED'])
  })

  it('is refused for what is not there or cannot be watched so', async () => {
    const add = (fd: string, path: string, mask: number) => $('tell', `(call $watch ${fd} '${path}' (i32.const ${mask}))`)
    // No such file, no directory, no event, two flags that exclude each other, there already, no inotify descriptor, no descriptor
    expect(await prints(`${file('/tmp/a')} ${watcher()} ${add(w, '/tmp/none', ALL)} ${add(w, '/tmp/a', 0x0100_0000 | ALL)} ${add(w, '/tmp/a', 0x0100_0000)} ${add(w, '/tmp/a', 0x3000_0000 | ALL)}
      ${watch('/tmp/a')} ${add(w, '/tmp/a', 0x1000_0000 | ALL)} ${add('(i32.const 1)', '/tmp/a', ALL)} ${add('(i32.const 99)', '/tmp/a', ALL)} ${num($('watch_open', 1, 16))}`)).toBe('E44 E54 E28 E28 E20 E28 E8 28 ')
  })

  it('is no part of a proof', async () => {
    await expect(proves(`${watcher()} ${watch('/tmp')}`)).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:watch_open')
  })
})

it('says once that events were lost, and goes on once some are read', async () => {
  const body = `${file('/tmp/a')} ${file('/tmp/b')} ${watcher()} ${watch('/tmp', IN_ATTRIB)} (local.set $n (i32.const 9000))
    (loop $l (drop (call $path_chmod (i32.const 3) '/tmp/a' (i32.const 0x180))) (drop (call $path_chmod (i32.const 3) '/tmp/b' (i32.const 0x180))) (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (local.set $n (i32.const 512)) (loop $l (drop (call $get ${w})) (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1))))) ${file('/tmp/c')} (drop (call $path_chmod (i32.const 3) '/tmp/c' (i32.const 0x180))) ${events}`
  const once = await oneShot(program(body)), all = await steps(await job(program(body)), 50_000, true)
  expect(said(once.stdout!)).toEqual(['-1 Q_OVERFLOW', '1 ATTRIB c'])
  expect(all.length).toBeGreaterThan(2)
  expect(all.at(-1)).toMatchObject({ status: 'exited', stdout: once.stdout })
})
