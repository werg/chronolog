// `path_hold`, which is Linux's `O_PATH` (docs/WASI_PROCESSES.md, "Holding a place"): the same in a one-shot run, in one step of a job and in many, and on a
// device that has only the checkpoint.
import { afterEach, expect, it } from 'vitest'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { casRef, parseCasRef } from '@chronolog/records'
import { $, drop, fork, job, num, prints, program, proves } from './wasi-job-test-fixture.js'
import { clearWarmContinuationInstances } from './wasi-proc-v3-quantum.js'

afterEach(() => { clearWarmContinuationInstances() })

const ACCES = 2, BADF = 8, INVAL = 28, LOOP = 32, NOENT = 44, NOTDIR = 54
const FOLLOWS = 1, DIRECTORY = 2, CLOEXEC = 0x80000
const FUNCTIONS = `
  (import "wasi_ext" "fd_stat" (func $fd_stat (param i32 i32) (result i32)))
  (import "wasi_ext" "fd_chmod" (func $fd_chmod (param i32 i32) (result i32)))
  (import "wasi_ext" "fd_lock" (func $fd_lock (param i32 i32) (result i32)))
  (import "wasi_ext" "fd_flags" (func $fd_flags (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "proc_chdir" (func $chdir (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "proc_getcwd" (func $getcwd (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_symlink" (func $path_symlink (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_sync" (func $sync (param i32) (result i32)))`
const MORE = `
  ;; The descriptor, or an errno below 0
  (func $hold (param $dir i32) (param $flags i32) (param $at i32) (param $n i32) (result i32) (local $rc i32)
    (if (local.tee $rc (call $path_hold (local.get $dir) (local.get $flags) (local.get $at) (local.get $n) (i32.const 16))) (then (return (i32.sub (i32.const 0) (local.get $rc)))))
    (i32.load (i32.const 16)))
  (func $opens (param $dir i32) (param $at i32) (param $n i32) (param $rights i64) (result i32) (local $rc i32)
    (if (local.tee $rc (call $path_open (local.get $dir) (i32.const 1) (local.get $at) (local.get $n) (i32.const 0) (local.get $rights) (i64.const 0) (i32.const 0) (i32.const 16))) (then (return (i32.sub (i32.const 0) (local.get $rc)))))
    (i32.load (i32.const 16)))
  (func $link (param $dir i32) (param $at i32) (param $n i32) (local $rc i32)
    (if (local.tee $rc (call $readlink (local.get $dir) (local.get $at) (local.get $n) (i32.const 1024) (i32.const 1024) (i32.const 8)))
      (then (call $tell (i32.sub (i32.const 0) (local.get $rc)))) (else (call $say (i32.const 1024) (i32.load (i32.const 8))) (call $say ' '))))
  ;; Its errno, and the type and the size
  (func $looks (param $fd i32) (local $rc i32)
    (call $num (local.tee $rc (call $filestat (local.get $fd) (i32.const 48))))
    (if (i32.eqz (local.get $rc)) (then (call $num (i32.load8_u (i32.const 64))) (call $num (i32.load (i32.const 80))))))`
/** As `$num` prints an errno below 0 */
const no = (errno: number) => 2 ** 32 - errno
const says = (body: string): Promise<string> => prints(body, 100, undefined, MORE, FUNCTIONS)
const hold = (path: string, flags = FOLLOWS, dir = 3) => $('hold', dir, flags, `'${path}'`)
const opens = (path: string, dir = 3, rights = 2) => $('opens', dir, `'${path}'`, `(i64.const ${rights})`)
const link = (path: string, dir = 3) => $('link', dir, `'${path}'`)
const renames = (from: string, to: string) => drop($('path_rename', 3, `'${from}'`, 3, `'${to}'`)), unlinks = (path: string) => drop($('path_unlink', 3, `'${path}'`))
const mkdir = (path: string) => drop($('path_mkdir', 3, `'${path}'`)), symlink = (target: string, path: string) => drop($('path_symlink', `'${target}'`, 3, `'${path}'`))

it('holds a file without opening it, and by it the file is opened', async () => {
  const held = `${$('file', "'/tmp/f'")}${drop(hold('/tmp/f'))}`
  expect(await says(`${held}${$('looks', 4)}${num($('get', 4))}${num($('put', 4, "'x'"))}${num($('fd_chmod', 4, 0o600))}${num($('fd_lock', 4, 2))}${num($('sync', 4))}${num($('readdir', 4, 1024, 64, '(i64.const 0)', 8))}`))
    .toBe(`0 4 1 ${no(BADF)} ${BADF} ${BADF} ${BADF} ${BADF} ${BADF} `)
  // `fcntl(F_GETFL)`: neither right. And it is in no epoll
  expect(await says(`${held}${num($('fdstat', 4, 48))}${num('(i32.load8_u (i32.const 48))')}${num('(i32.wrap_i64 (i64.load (i32.const 56)))')}${drop('(call $epoll)')}${num($('ctl', 5, 1, 4, 1))}`)).toBe(`0 4 0 ${BADF} `)
  // Under its new name, for whom it was before
  expect(await says(`${held}${renames('/tmp/f', '/tmp/g')}${$('show', opens('/proc/self/fd/4'))}${$('show', opens('/dev/fd/4'))}${link('/proc/self/fd/4')}${$('looks', 4)}`)).toMatch(/^.*\/tmp\/g 0 4 1 $/su)
  expect(await says(`${held}${unlinks('/tmp/f')}${$('file', "'/tmp/f'")}${link('/proc/self/fd/4')}${num(opens('/proc/self/fd/4'))}${$('looks', 4)}`)).toBe(`/tmp/f (deleted) ${no(NOENT)} 0 4 0 `)
})

it('holds a directory, from which paths go on', async () => {
  const held = `${mkdir('/tmp/d')}${$('file', "'/tmp/d/f'")}${drop(hold('/tmp/d', FOLLOWS | DIRECTORY))}${renames('/tmp/d', '/tmp/e')}`
  expect(await says(`${held}${$('looks', 4)}${num(opens('f', 4))}${num(hold('f', FOLLOWS, 4))}${num(opens('no', 4))}${num($('readdir', 4, 1024, 64, '(i64.const 0)', 8))}`)).toBe(`0 3 0 5 6 ${no(NOENT)} ${BADF} `)
  expect(await says(`${held}${num($('chdir', 4, 0, 0))}${num($('getcwd', 1024, 64, 48))}${$('say', 1024, '(i32.load (i32.const 48))')}`)).toBe('0 0 /tmp/e')
  // A file is none to go on from
  expect(await says(`${$('file', "'/tmp/f'")}${drop(hold('/tmp/f'))}${num($('chdir', 4, 0, 0))}`)).toBe(`${NOTDIR} `)
})

it('holds the link itself where it does not follow it', async () => {
  const there = `${$('file', "'/tmp/f'")}${symlink('f', '/tmp/l')}`
  expect(await says(`${there}${drop(hold('/tmp/l', 0))}${$('looks', 4)}${link('', 4)}${num(opens('/proc/self/fd/4'))}${num(opens('/dev/fd/4'))}${drop(hold('/tmp/l'))}${$('looks', 5)}${link('', 5)}`)).toMatch(new RegExp(`^0 7 \\d+ f ${no(LOOP)} ${no(LOOP)} 0 4 1 E${NOENT} $`, 'u'))
  expect(await says(`${there}${num(hold('/tmp/l', DIRECTORY))}${num(hold('/tmp/f', FOLLOWS | DIRECTORY))}${num(hold('/tmp/no'))}${num(hold('/tmp/f', 4))}${num(hold('/tmp/f/x'))}`)).toBe(`${no(NOTDIR)} ${no(NOTDIR)} ${no(NOENT)} ${no(INVAL)} ${no(NOTDIR)} `)
})

it('goes to a child and to another number, closes with a program, and is in no proof', async () => {
  const held = `${$('file', "'/tmp/f'")}${drop(hold('/tmp/f', FOLLOWS | CLOEXEC))}`
  expect(await says(`${held}${num($('fd_flags', 4, -1, 48))}${num('(i32.load (i32.const 48))')}${num($('dup2', 4, 9, 0))}${fork(`${$('looks', 9)}${$('show', opens('/proc/self/fd/9'))}${num($('close', 9))}${num($('close', 9))}`)}${$('wait', '(local.get $pid)', 0)}${$('looks', 9)}`))
    .toMatch(new RegExp(`^0 1 0 0 4 1 .*0 ${BADF} 0 0 4 1 $`, 'su'))
  // What its mode forbids is forbidden through it
  expect(await says(`${held}${drop($('path_chmod', 3, "'/tmp/f'", 0o400))}${num(opens('/proc/self/fd/4', 3, 0x40))}`)).toBe(`${no(ACCES)} `)
  await expect(proves($('num', $('path_hold', 3, 1, "'/tmp'", 16)))).rejects.toThrow('path_hold')
})

it('is refused where a checkpoint says that it holds what is none, or holds and has open at once', async () => {
  const step = await job(program(`${drop(hold('/tmp'))}${drop($('get', 0))}${$('looks', 4)}`, MORE, FUNCTIONS)), tty = { cols: 80, rows: 24, raw: true }
  const first = await step({ tty }), node = (await step.cas.get(parseCasRef(first.checkpointRoot!), 'public'))!
  const resumed = async (change: Record<string, unknown>) => {
    const checkpoint = JSON.parse(decodeUtf8(node.bytes)) as { wasiState: { openFds: Record<string, unknown>[] } }, fd = checkpoint.wasiState.openFds.find(({ place }) => place !== undefined)!
    Object.assign(fd, change)
    return step({ checkpointRoot: casRef(await step.cas.put(utf8(JSON.stringify(checkpoint)), node.links, 'public')), tty, deliveries: [{ kind: 'stdin', data: 'x' }] }, true)
  }
  expect(await resumed({})).toMatchObject({ status: 'exited', stdout: '0 3 0 ' })
  for (const change of [{ place: 'socket' }, { directory: true }, { builtin: 'stdin' }]) expect(await resumed(change)).toEqual({ rejected: 'wasi:invalid_checkpoint' })
})
