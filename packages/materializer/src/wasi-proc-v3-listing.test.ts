import { expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { casRef, type ContentAddressedStore, putBlobDag } from '@chronolog/records'
import { $, drop, job, LIMITS, prints, program } from './wasi-job-test-fixture.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// A program reads a directory in many calls (`fd_readdir`), and may change it between two of them.

/** `$first` opens a directory and prints its first name, `$rest` the others, one in each call. `$count` counts the names, some in each call. */
const READS = `(global $fd (mut i32) (i32.const 0)) (global $at (mut i64) (i64.const 0))
  (func $one (result i32)
    (if (call $readdir (global.get $fd) (i32.const 4096) (i32.const 60) (global.get $at) (i32.const 40)) (then (unreachable)))
    (if (i32.eqz (i32.load (i32.const 40))) (then (return (i32.const 0))))
    (call $say (i32.const 4120) (i32.load (i32.const 4112))) (call $num (i32.load8_u (i32.const 4116)))
    (global.set $at (i64.load (i32.const 4096)))
    (i32.const 1))
  (func $first (param $at i32) (param $n i32)
    (global.set $fd (call $open (local.get $at) (local.get $n) (i32.const 2))) (global.set $at (i64.const 0)) (drop (call $one)))
  (func $rest (loop $more (br_if $more (call $one))) (drop (call $close (global.get $fd))))
  (func $count (param $at i32) (param $n i32) (result i32) (local $p i32) (local $names i32)
    (global.set $fd (call $open (local.get $at) (local.get $n) (i32.const 2))) (global.set $at (i64.const 0))
    (loop $call
      (if (call $readdir (global.get $fd) (i32.const 4096) (i32.const 512) (global.get $at) (i32.const 40)) (then (unreachable)))
      (local.set $p (i32.const 4096))
      (block $end (loop $entry
        (br_if $end (i32.gt_u (i32.add (local.get $p) (i32.const 24)) (i32.add (i32.const 4096) (i32.load (i32.const 40)))))
        (br_if $end (i32.gt_u (i32.add (i32.add (local.get $p) (i32.const 24)) (i32.load offset=16 (local.get $p))) (i32.add (i32.const 4096) (i32.load (i32.const 40)))))
        (global.set $at (i64.load (local.get $p))) (local.set $names (i32.add (local.get $names) (i32.const 1)))
        (local.set $p (i32.add (i32.add (local.get $p) (i32.const 24)) (i32.load offset=16 (local.get $p))))
        (br $entry)))
      (br_if $call (i32.eq (i32.load (i32.const 40)) (i32.const 512))))
    (local.get $names))`
/** Makes a file, by opening it alone. */
const make = (path: string) => drop($('close', $('openw', `'${path}'`, 9)))
const changed = (dir: string, change: string) => `${$('first', `'${dir}'`)} ${change} ${$('rest')}`

for (const root of ['mnt', 'tmp']) it(`a listing in many calls shows each change to the directory that comes between them (/${root})`, async () => {
  const d = `${root}/d`, at = (name: string) => `'${d}/${name}'`, ok = (call: string) => `(if ${call} (then (unreachable)))`
  const body = `${ok($('path_mkdir', 3, `'${d}'`))} ${['a', 'b', 'c'].map(name => make(`${d}/${name}`)).join(' ')}
    ${changed(d, make(`${d}/e`))} ${$('say', "'|'")}
    ${changed(d, ok($('path_mkdir', 3, at('f'))))} ${$('say', "'|'")}
    ${changed(d, ok($('path_unlink', 3, at('b'))))} ${$('say', "'|'")}
    ${changed(d, ok($('path_rename', 3, at('c'), 3, at('g'))))} ${$('say', "'|'")}
    ${changed(d, ok($('path_rmdir', 3, at('f'))))} ${$('say', "'|'")}
    ${changed(d, `${$('file', `'${d}/a'`)} ${ok($('path_chmod', 3, at('e'), 0o600))}`)} ${$('say', "'|'")}`
  const kind = { file: '4 ', dir: '3 ' }, says = (names: string) => [...names].map(name => name + (name === 'f' ? kind.dir : kind.file)).join('')
  expect(await prints(body, 100, undefined, READS)).toBe(['abce', 'abcef', 'acef', 'aefg', 'aeg', 'aeg'].map(says).join('|') + '|')
})

/** A drive with `n` files in /d. */
function driveOf(cas: ContentAddressedStore, n: number): string {
  const paths = Array.from({ length: n }, (_, i) => ({ path: `/d/${i}`, kind: 'file', size: 0 }))
  const empty = createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' })
  return casRef(mutateProllyTreeSync(cas, empty, [{ path: '/', kind: 'dir' }, { path: '/d', kind: 'dir' }, ...paths].map(entry => ({ type: 'set' as const, key: utf8(entry.path), value: utf8(JSON.stringify({ ...entry, version: 1, updatedAtMs: 0 })) })), { partition: 'public' }))
}

it('a large directory is looked up once, not again in each call', async () => {
  const FILES = 5000, bytes = program($('num', $('count', "'mnt/d'")), READS), step = await job(bytes), { cas } = step
  const context = { drive: { treeRoot: driveOf(cas, FILES) } }, looked = vi.spyOn(cas, 'getSyncView')
  expect(await step({ quantumFuel: LIMITS.maxFuel }, false, { context })).toMatchObject({ status: 'exited', exitCode: 0, stdout: `${FILES} ` })
  const inJob = looked.mock.calls.length
  looked.mockClear()
  const { output } = await executeWasiProcV3({ cas, partition: 'public', context, inputs: { args: ['t'] }, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    processes: WASI_PROC_V3_PROCESSES_V1, program: casRef((await putBlobDag(cas, bytes, 'public')).hash), ...LIMITS } })
  expect(output).toMatchObject({ exitCode: 0, stdout: `${FILES} ` })
  expect(inJob).toBeLessThan(FILES * 6)
  expect(looked.mock.calls.length).toBeLessThan(FILES * 6)
})
