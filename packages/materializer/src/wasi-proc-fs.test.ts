// `/proc` of a job (docs/WASI_PROCESSES.md, "/proc"): what a program finds there is the same in a one-shot run, in one step of a job and in many, and on a
// device that has only the checkpoint. The texts themselves are tested with `rust/kernel-parts`.
import { afterEach, describe, expect, it } from 'vitest'
import { $, drop, fork, job, num, oneShot, prints, program, proves } from './wasi-job-test-fixture.js'
import { clearWarmContinuationInstances } from './wasi-proc-v3-quantum.js'

afterEach(() => { clearWarmContinuationInstances() })

const NOENT = 44, ACCES = 2, INVAL = 28, NOTDIR = 54
/** Prints the text of a file, or the errno of opening it; and where a link leads, with a line's end. */
const FUNCTIONS = `
  (func $openr (param $at i32) (param $n i32) (result i32) (local $rc i32)
    (local.set $rc (call $path_open (i32.const 3) (i32.const 1) (local.get $at) (local.get $n) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 16)))
    (if (local.get $rc) (then (return (i32.sub (i32.const 0) (local.get $rc)))))
    (i32.load (i32.const 16)))
  (func $cat (param $at i32) (param $n i32) (local $fd i32)
    (if (i32.lt_s (local.tee $fd (call $openr (local.get $at) (local.get $n))) (i32.const 0)) (then (call $tell (local.get $fd)) (return)))
    (loop $l (if (i32.gt_s (local.tee $n (call $get (local.get $fd))) (i32.const 0)) (then (call $say (i32.const 1024) (local.get $n)) (br $l))))
    (drop (call $close (local.get $fd))))
  (func $link (param $at i32) (param $n i32) (local $rc i32)
    (if (local.tee $rc (call $readlink (i32.const 3) (local.get $at) (local.get $n) (i32.const 1024) (i32.const 1024) (i32.const 8)))
      (then (call $tell (i32.sub (i32.const 0) (local.get $rc)))) (else (call $say (i32.const 1024) (i32.load (i32.const 8)))))
    (call $say ';'))`
const says = (body: string): Promise<string> => prints(body, 100, undefined, FUNCTIONS)
const cat = (path: string) => $('cat', `'${path}'`), link = (path: string) => $('link', `'${path}'`), list = (path: string) => $('list', `'${path}'`)
/** A pipe whose ends lie at 40 and 44, which are 4 and 5. */
const pipe = drop($('pipe', 40, 0))
const line = (text: string, name: string) => text.split('\n').find(line => line.startsWith(`${name}:`))?.slice(name.length + 1).trim()

const errno = (path: string, flags: number, rights: string) => num(`(call $path_open (i32.const 3) (i32.const 1) '${path}' (i32.const ${flags}) (i64.const ${rights}) (i64.const 0) (i32.const 0) (i32.const 16))`)

describe('/proc', () => {
  it('has the processes of the job by their numbers, and oneself', async () => {
    expect((await says(list('/proc'))).trim().split(' ')).toEqual(expect.arrayContaining(['1', 'cpuinfo', 'meminfo', 'mounts', 'self', 'stat', 'sys', 'thread-self', 'uptime', 'version']))
    expect(await says(`${link('/proc/self')}${pipe}${fork(`${link('/proc/self')}${link('/proc/thread-self')}${cat('/proc/self/stat')}`)}${$('wait', '(local.get $pid)', 0)}`)).toMatch(/^1;2;2\/task\/2;2 \(t\) R 1 1 1 /u)
  })

  it('says what a process is', async () => {
    const status = await says(`${cat('/proc/self/status')}${cat('/proc/self/status')}`)
    expect(['Name', 'Umask', 'State', 'Pid', 'PPid', 'Threads', 'Uid'].map(name => line(status, name))).toEqual(['t', '0022', 'R (running)', '1', '0', '1', '1000\t1000\t1000\t1000'])
    expect((await says(`${cat('/proc/self/status')}${cat('/proc/1/cmdline')}${cat('/proc/self/environ')}${cat('/proc/self/comm')}`)).split('\n').slice(-2)).toEqual(['t\0t', ''])
    // Of one that ended, until somebody asks about it
    const ended = await says(`${fork('')}${drop('(call $yield)')}${cat('/proc/2/status')}${cat('/proc/2/cmdline')}${link('/proc/2/cwd')}${$('wait', '(local.get $pid)', 0)}${cat('/proc/2/status')}`)
    expect([line(ended, 'State'), line(ended, 'PPid')]).toEqual(['Z (zombie)', '1'])
    expect(ended.endsWith(`E${NOENT} ;0 E${NOENT} `)).toBe(true)
  })

  it('names no account where nobody is told apart, and none of one that ended', async () => {
    // A one-shot run, and a job that is told of no accounts (those of a proc-tree job: `proc-tree-accounts.test.ts`)
    expect(await says(`${$('say', "'['")}${cat('/proc/self/account')}${cat('/proc/1/account')}${fork('')}${drop('(call $yield)')}${cat('/proc/2/account')}${$('say', "']'")}${$('wait', '(local.get $pid)', 0)}`)).toBe('[]0 ')
  })

  it('shows the descriptors, and opens them again', async () => {
    const open = `${pipe}${$('file', "'/tmp/a b'")}${drop($('openr', "'/tmp/a b'"))}`
    expect(await says(`${open}${link('/proc/self/fd/4')}${link('/proc/self/fd/6')}${link('/proc/self/fd/9')}${list('/proc/self/fd')}`)).toMatch(new RegExp(`^pipe:\\[\\d+\\];/tmp/a b;E${NOENT} ;0 1 2 3 4 5 6 7 $`, 'u'))
    // The file from its beginning, and the pipe's other end by its name
    expect(await says(`${open}${drop($('get', 6))}${cat('/proc/self/fd/6')}${$('say', "';'")}${errno('/proc/self/fd/5', 0, '0x40')}${drop($('put', '(i32.load (i32.const 16))', "'hello'"))}${$('show', 4)}`)).toMatch(/^.;0 hello$/su)
    expect(await says(`${drop($('counter', 5, 0))}${cat('/proc/self/fdinfo/4')}`)).toMatch(/^pos:\t0\nflags:\t02\nmnt_id:\t1\nino:\t0\neventfd-count: +5\n/u)
  })

  it('is a directory of files that nobody writes, and refuses what is not there', async () => {
    expect(await says(`${errno('/proc/meminfo', 0, '2')}${errno('/proc/meminfo', 0, '0x40')}${errno('/proc/meminfo', 2, '2')}${errno('/proc/new', 1, '0x40')}${errno('/proc/7', 0, '2')}`)).toBe(`0 ${ACCES} ${NOTDIR} ${NOENT} ${NOENT} `)
    expect(await says(`${link('/proc/version')}${$('stat', "'/proc/self/status'")}${$('stat', "'/proc/nothing'")}`)).toBe(`E${INVAL} ;0 4 0 ${NOENT} `)
    const root = program(list('/'), FUNCTIONS)
    for (const { stdout } of [await oneShot(root), await (await job(root))({ quantumFuel: 100_000_000 })]) expect(stdout?.split(' ')).toContain('proc')
  })

  it('has one boot for the whole job', async () => {
    const step = await job(program(`${cat('/proc/sys/kernel/random/boot_id')}${drop($('get', 0))}${cat('/proc/sys/kernel/random/boot_id')}`, FUNCTIONS))
    const quantum = { quantumFuel: 100_000_000, tty: { cols: 80, rows: 24 } }
    const first = await step(quantum, false, { intentId: 'a'.repeat(64) }), second = await step({ ...quantum, checkpointRoot: first.checkpointRoot!, stdin: 'x\n' }, true, { intentId: 'b'.repeat(64) })
    const uuid = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
    expect([first.stdout!.trim(), second.stdout!.split(/\s+/u).filter(text => text.includes('-'))]).toEqual([uuid, [uuid]])
  })

  it('knows a process that this step has not looked at, and is in no proof', async () => {
    const reads = `${pipe}${fork(`${drop($('get', '(i32.load (i32.const 40))'))}`)}${drop('(call $yield)')}${drop('(call $yield)')}${cat('/proc/2/cmdline')}${link('/proc/2/fd/4')}${drop($('put', 5, "'x'"))}${$('wait', '(local.get $pid)', 0)}`
    expect(await says(reads)).toMatch(/^t\0pipe:\[\d+\];0 $/u)
    expect(await oneShot(program(cat('/proc/version'), FUNCTIONS))).toMatchObject({ exitCode: 0, stdout: expect.stringContaining('Linux version 6.8.0') as string })
    await expect(proves($('show', $('open', "'/proc/version'", 0)))).rejects.toThrow('/proc')
  })
})
