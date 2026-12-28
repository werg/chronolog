import { expect, it } from 'vitest'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { FileViews } from './file-view.js'
import { listFuel } from './guest-memory.js'
import { $, drop, fork, LIMITS, num, program } from './wasi-job-test-fixture.js'
import { clearWarmContinuationInstances, putWasmContinuationProgram, type RunMount, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// What a process sees of the files, asked by programs that make the calls of WASI themselves (docs/WASI_PROCESSES.md, "What a process sees of the files").

const MORE = `
  (import "wasi_snapshot_preview1" "path_symlink" (func $path_symlink (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_filestat_set_times" (func $path_times (param i32 i32 i32 i32 i64 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_set_times" (func $fd_times (param i32 i64 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_set_size" (func $fd_size (param i32 i64) (result i32)))
  (import "wasi_ext" "fd_chmod" (func $fd_chmod (param i32 i32) (result i32)))
  (import "wasi_ext" "path_stat" (func $path_mode (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "path_mkfifo" (func $path_fifo (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "proc_exec" (func $exec (param i32 i32 i32 i32 i32 i32) (result i32)))`

/** The errno of each call. */
const opens = (path: string, oflags: number, rights: number, dir = '(i32.const 3)', follow = 1) =>
  `(call $path_open ${dir} (i32.const ${follow}) '${path}' (i32.const ${oflags}) (i64.const ${rights}) (i64.const 0) (i32.const 0) (i32.const 16))`
const READ = 2, WRITE = 64, CREATE = 1, EXCLUSIVE = 4, TRUNCATE = 8
const stat = (path: string, dir = '(i32.const 3)') => `(call $path_stat ${dir} (i32.const 1) '${path}' (i32.const 48))`
const symlink = (target: string, path: string) => `(call $path_symlink '${target}' (i32.const 3) '${path}')`
const at3 = (call: string, path: string) => `(call $${call} (i32.const 3) '${path}')`
const rename = (from: string, to: string) => `(call $path_rename (i32.const 3) '${from}' (i32.const 3) '${to}')`
const times = (path: string) => `(call $path_times (i32.const 3) (i32.const 1) '${path}' (i64.const 0) (i64.const 5) (i32.const 4))`
const chmod = (path: string) => `(call $path_chmod (i32.const 3) '${path}' (i32.const 420))`
const cat = (path: string) => `(if ${opens(path, 0, READ)} (then (unreachable))) (call $show (i32.load (i32.const 16)))`
/** What is written into a file, which is made. */
const put = (path: string, text: string) => `(if ${opens(path, CREATE | TRUNCATE, WRITE)} (then (unreachable))) (drop (call $put (i32.load (i32.const 16)) '${text}')) (drop (call $close (i32.load (i32.const 16))))`
const bar = `(call $say '|')`

interface Entry { readonly text?: string; readonly target?: string; readonly dir?: true }
const DRIVE: Record<string, Entry> = {
  '/a': { dir: true }, '/a/f': { text: 'open' }, '/a/out': { target: '/mnt/secret/key' }, '/a/up': { target: '../../secret/key' }, '/a/near': { target: 'f' },
  '/secret': { dir: true }, '/secret/key': { text: 'KEY' }, '/w': { dir: true }, '/w/keep': { dir: true }, '/w/keep/k': { text: 'kept' },
}
interface Sight { readonly mounts?: readonly RunMount[]; readonly vfsAllow?: string[] }
/** A resident job on DRIVE, and how to make a step of it. */
async function jobOf(bytes: Uint8Array, { mounts, vfsAllow }: Sight) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const entries = await Promise.all(Object.entries<Entry>({ '/': { dir: true }, ...DRIVE }).map(async ([path, { text, target }]) => ({
    path, version: 1, updatedAtMs: 0,
    ...(text !== undefined ? { kind: 'file', size: text.length, ref: casRef((await putBlobDag(cas, utf8(text), 'public')).hash) } : target !== undefined ? { kind: 'symlink', target } : { kind: 'dir' }),
  })))
  const empty = createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' })
  const treeRoot = casRef(mutateProllyTreeSync(cas, empty, entries.map(entry => ({ type: 'set' as const, key: utf8(entry.path), value: utf8(JSON.stringify(entry)) })), { partition: 'public' }))
  const compiled = await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, { allowWasi: true, residency: true, maxMemoryBytes: LIMITS.maxMemoryBytes, stackMemoryBytes: 64 * 1024 }), 'public')
  const pack = casRef((await putPackageDag(cas, { name: 'p', version: '1.0.0', runtime: 'wasi-proc-v3', files: { see: CHILD }, tool: { bin: { p: 'see' } } }, 'public')).hash)
  const step = async (quantumFuel: number, checkpointRoot?: string, save = false) => {
    const { output, reads } = await executeWasiProcV3({
      cas, partition: 'public', context: { drive: { treeRoot } }, ...(mounts === undefined ? {} : { mounts }),
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: compiled, packages: { p: pack }, ...LIMITS },
      inputs: { timeMs: 1_000, quantum: { entry: '_start', argv: ['t'], quantumFuel, ...(vfsAllow === undefined ? {} : { vfsAllow }), ...(checkpointRoot === undefined ? {} : { checkpointRoot }), ...(save ? { save } : {}) } },
    })
    return { output: output as unknown as WasiProcV3QuantumOutput, reads: JSON.stringify(reads) }
  }
  return { cas, step }
}
/** Runs a program: whole, and, unless it changes the drive, which these steps would have to apply, in steps and on devices that have only the checkpoints. */
async function run(bytes: Uint8Array, sight: Sight) {
  const { step } = await jobOf(bytes, sight)
  const all = async (quantumFuel: number, cold: boolean) => {
    const outputs: WasiProcV3QuantumOutput[] = [], reads: string[] = []
    do {
      if (cold) clearWarmContinuationInstances()
      const made = await step(quantumFuel, outputs.at(-1)?.checkpointRoot)
      outputs.push(made.output)
      reads.push(made.reads)
    } while (outputs.at(-1)!.waitReason === 'quantum' && outputs.length < 2_000)
    return { outputs, reads, last: outputs.at(-1)! }
  }
  const whole = await all(100_000_000, false), commands = whole.last.commands ?? []
  expect(whole.last).toMatchObject({ status: 'exited', exitCode: 0 })
  if (commands.length === 0) {
    const warm = await all(100, false), cold = await all(100, true)
    expect(cold).toEqual(warm)
    expect(warm.outputs.length).toBeGreaterThan(1)
    expect(warm.last).toMatchObject({ status: 'exited', exitCode: 0, stdout: whole.last.stdout })
  }
  return { stdout: whole.last.stdout!.trim(), reads: whole.reads.join(''), commands }
}
const extra = (body: string) => program(body, '', MORE)
/** What a program started by path, or in place of another, sees: the errnos of a hidden file, one to read and one to write, and of writing where it may not. */
const looks = [stat('/mnt/secret/key'), stat('/in/f'), opens('/in/f', 0, WRITE), opens('/in/../../mnt/secret/key', 0, READ)].map(num).join(' ')
const CHILD = extra(looks)
const SANDBOX: RunMount[] = [
  { at: '/', tmpfs: true }, { at: '/in', from: '/mnt/a', readOnly: true }, { at: '/w', from: '/mnt/w' }, { at: '/w/keep', from: '/mnt/w/keep', readOnly: true },
  { at: '/dev', from: '/dev' }, { at: '/pkg', from: '/pkg' }, { at: '/deep/er/a', from: '/mnt/a' },
]

it('leaves nothing in reach of a program that makes the calls itself, and reads nothing it does not see', async () => {
  const { stdout, reads } = await run(extra([
    stat('/mnt/secret/key'), stat('/mnt'), opens('/mnt/secret/key', 0, READ), at3('path_mkdir', '/mnt/secret/x'), rename('/w', '/mnt/secret'),
    // Up from an open directory, and from the root
    stat('../mnt/secret/key', "(call $open '/in' (i32.const 0))"), stat('../../../../mnt/secret/key'), stat('/in/../../mnt/secret/key'), stat('/w/../secret/key'),
  ].map(num).join(' ') + bar + num(stat('/in/f')) + num(stat('f', "(call $open '/in' (i32.const 0))")) + cat('/in/f')), { mounts: SANDBOX })
  expect(stdout).toBe('44 44 44 44 10 44 44 44 44 |0 0 open')
  expect(reads).not.toContain('secret')
  expect(reads).toContain('/a/f')
})

it('ends a link that leads out at the border of the view', async () => {
  const { stdout, reads } = await run(extra([
    stat('/in/out'), stat('/in/up'), opens('/in/out', 0, READ), opens('/in/out', 0, READ, '(i32.const 3)', 0), stat('/in/near'),
    symlink('/mnt/secret', '/w/own'), stat('/w/own/key'), symlink('../../../mnt/secret/key', '/t'), stat('/t'),
    symlink('/in/f', '/w/in'), opens('/w/in', 0, WRITE),
  ].map(num).join(' ')), { mounts: SANDBOX })
  expect(stdout).toBe('44 44 44 32 0 0 44 0 44 0 69')
  expect(reads).not.toContain('secret')
})

it('refuses every way of writing where a mount is read-only, and what is mounted cannot go', async () => {
  const { stdout, commands } = await run(extra([
    opens('/in/f', 0, WRITE), opens('/in/f', TRUNCATE, READ), opens('/in/new', CREATE, WRITE), opens('/in/f', CREATE | EXCLUSIVE, WRITE), opens('/in/no/new', CREATE, WRITE), opens('/in/no', 0, WRITE),
    at3('path_mkdir', '/in/d'), at3('path_mkdir', '/in/f'), symlink('f', '/in/l'), `(call $path_fifo (i32.const 3) '/in/p' (i32.const 420))`,
  ].map(num).join(' ') + bar + [
    at3('path_unlink', '/in/f'), at3('path_unlink', '/in/no'), at3('path_rmdir', '/in/f'), rename('/in/f', '/w/f'), rename('/w/keep/k', '/w/k'), put('/w/x', 'x') + rename('/w/x', '/in/f'), rename('/w/x', '/in/x'),
    times('/in/f'), times('/in/no'), chmod('/in/f'),
  ].map(call => call.startsWith('(if') ? call.slice(0, call.lastIndexOf('(call $path_rename')) + num(call.slice(call.lastIndexOf('(call $path_rename'))) : num(call)).join(' ') + bar + [
    // By a descriptor to read
    `(call $fd_times (local.tee $m (call $open '/in/near' (i32.const 0))) (i64.const 0) (i64.const 5) (i32.const 4))`, at3('path_rmdir', '/in'), rename('/w', '/v'), at3('path_rmdir', '/w/keep'), rename('/w/x', '/w/keep'),
  ].map(num).join(' ') + cat('/in/f')), { mounts: SANDBOX })
  expect(stdout).toBe('69 69 69 20 44 44 69 20 69 69 |69 44 69 69 69 69 69 69 44 69 |8 10 10 10 10 open')
  expect(JSON.stringify(commands)).not.toMatch(/"\/(?:a|secret|w\/keep)/u)
  expect(JSON.stringify(commands)).toContain('/w/x')
})

it('refuses changes by a descriptor that was opened where a mount is read-only, whatever other names the file has', async () => {
  const fd = (path: string) => `(local.set $m (i32.const 0)) (if ${opens(path, 0, READ)} (then (unreachable))) (local.set $m (i32.load (i32.const 16)))`
  const each = (path: string) => fd(path) + num('(call $fd_times (local.get $m) (i64.const 0) (i64.const 5) (i32.const 4))') + num('(call $fd_chmod (local.get $m) (i32.const 384))') + num('(call $fd_size (local.get $m) (i64.const 0))')
    + drop(`(call $path_mode (i32.const 3) (i32.const 1) '${path}' (i32.const 48))`) + num('(i32.load (i32.const 112))')
  const none = '69 69 2 292'
  // Nothing of these is written, so the run goes through checkpoints too, which keep what a descriptor may. What a child is given stays so
  const { stdout, commands } = await run(extra(each('/w/keep/k') + bar + each('/in/f') + bar + each('/in') + fork(num('(call $fd_chmod (local.get $m) (i32.const 384))')) + drop('(call $waitpid (local.get $pid) (i32.const 40) (i32.const 0))')), { mounts: SANDBOX })
  expect(stdout).toBe(`${none} |${none} |69 69 8 365 69`)
  expect(commands).toEqual([])
  // The same file as /in/f, by its other name. The mode is that of the file then, shown without write bits where the mount is read-only
  const changed = await run(extra(each('/deep/er/a/f') + bar + each('/in/f')), { mounts: SANDBOX })
  expect(changed.stdout).toBe('0 0 2 384 |69 69 2 256')
  expect(JSON.stringify(changed.commands)).toContain('"/a/f"')
})

it('takes a FIFO and the root for as read-only as where they were opened', async () => {
  const chmods = (path: string) => `(if ${opens(path, 0, READ)} (then (unreachable)))` + num('(call $fd_chmod (i32.load (i32.const 16)) (i32.const 384))')
  const fifo = await run(extra(num(`(call $path_fifo (i32.const 3) '/w/p' (i32.const 420))`) + chmods('/w/p') + chmods('/again/p')), { mounts: [...SANDBOX, { at: '/again', from: '/mnt/w', readOnly: true }] })
  expect(fifo.stdout).toBe('0 0 69')
  const root = num('(call $fd_chmod (i32.const 3) (i32.const 384))') + num('(call $fd_times (i32.const 3) (i64.const 0) (i64.const 5) (i32.const 4))')
  expect((await run(extra(root), { mounts: [{ at: '/', from: '/mnt/a', readOnly: true }] })).stdout).toBe('69 69')
})

it('mounts only on what is there, and to look is a read', async () => {
  const look = (path: string, mounts: RunMount[]) => run(extra(num(stat(path)).repeat(4)), { mounts })
  await expect(look('/w/on/f', [...SANDBOX, { at: '/w/on', from: '/mnt/a' }])).rejects.toThrow('WASI_RUN_MOUNTS: errno 44')
  const { stdout, reads } = await look('/mnt/secret/f', [{ at: '/', from: '/' }, { at: '/mnt/secret', from: '/mnt/a' }])
  expect(stdout).toBe('0 0 0 0')
  expect(reads).toContain('"/secret"')
})

it('goes on from an open directory that was renamed, and has what goes through mounts paid by them', async () => {
  const body = drop(at3('path_mkdir', '/d')) + put('/d/x', 'x') + `(local.set $m (call $open '/d' (i32.const 0)))`
  const fuel = async (renamed: boolean, more: number, then = '') => {
    const mounts: RunMount[] = [{ at: '/', tmpfs: true }, ...Array.from({ length: more }, (_, n) => ({ at: `/m${n}`, from: '/mnt/a' }))]
    const { step } = await jobOf(extra(body + num(rename('/d', renamed ? '/e' : '/d')) + num(stat('x', '(local.get $m)')) + then), { mounts })
    const { output } = await step(100_000_000)
    expect(output).toMatchObject({ status: 'exited', stdout: '0 0 ' })
    return Number(output.usage.wasmOps)
  }
  expect(await fuel(false, 500) - await fuel(false, 0)).toBe(0)
  expect(await fuel(true, 500) - await fuel(true, 0)).toBe(listFuel(501) - listFuel(1))
  // With no room for any name
  const list = drop(`(call $readdir ${"(call $open '/' (i32.const 0))"} (i32.const 1024) (i32.const 0) (i64.const 0) (i32.const 8))`)
  expect(await fuel(false, 500, list) - await fuel(false, 0, list)).toBe(listFuel(500))
})

it('lists a directory with what is mounted in it', async () => {
  const { stdout } = await run(extra($('list', "'/'") + bar + $('list', "'/w'") + bar + $('list', "'/deep/er'") + bar + $('list', "'/in'")), { mounts: SANDBOX })
  expect(stdout).toBe('deep dev in pkg w |keep |a |f near out up')
})

it('gives its children what it sees and no more', async () => {
  const spawn = (path: string) => `(if (call $posix_spawn '${path}' (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 36)) (then (unreachable))) ${drop('(call $waitpid (i32.load (i32.const 36)) (i32.const 40) (i32.const 0))')}`
  const spawned = (path: string) => num(`(call $posix_spawn '${path}' (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 36))`)
  const seen = '44 0 69 44 '
  const body = fork(looks) + drop('(call $waitpid (local.get $pid) (i32.const 40) (i32.const 0))') + bar + spawn('/pkg/p/see') + bar + spawned('/mnt/a/f') + spawned('/in/f') + bar + fork(fork(looks) + drop('(call $waitpid (local.get $pid) (i32.const 40) (i32.const 0))')
    + drop(`(call $exec '/pkg/p/see' (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))`)) + drop('(call $waitpid (local.get $pid) (i32.const 40) (i32.const 0))')
  expect((await run(extra(body), { mounts: SANDBOX })).stdout).toBe(`${seen}|${seen}|44 2 |${seen}${seen}`.trim()) // ENOENT, and EACCES: a text without the execute right
  // Nor from the package's place, where the view has no packages
  expect((await run(extra(spawned('/pkg/p/see') + spawned('/bin/p')), { mounts: SANDBOX.filter(({ at }) => at !== '/pkg') })).stdout).toBe('44 44')
})

it('keeps a private file system for the processes that see it, and nothing of it on the drive', async () => {
  const { stdout, commands } = await run(extra(
    put('/note', 'mine') + cat('/note') + num(rename('/note', '/deep/note')) + cat('/deep/note') + num(at3('path_mkdir', '/new')) + num(rename('/deep/note', '/w/note')) + $('list', "'/'")
    + fork(cat('/deep/note')) + drop('(call $waitpid (local.get $pid) (i32.const 40) (i32.const 0))')), { mounts: SANDBOX })
  expect(stdout).toBe('mine0 mine0 75 deep dev in new pkg w mine')
  expect(commands).toEqual([])
})

it('stays within what the whole job may reach', async () => {
  const look = [stat('/in/f'), stat('/w/keep/k'), opens('/w/new', CREATE, WRITE)].map(num).join(' ')
  expect((await run(extra(look), { mounts: SANDBOX, vfsAllow: ['/mnt/a'] })).stdout).toBe('0 76 76')
})

it('refuses a checkpoint whose view is none, or names a private file system that is not there', async () => {
  const { cas, step } = await jobOf(extra(num(stat('/in/f')) + num(stat('/mnt/secret/key'))), { mounts: SANDBOX })
  const { checkpointRoot } = (await step(100, undefined, true)).output, node = (await cas.get(parseCasRef(checkpointRoot!), 'public'))!, text = decodeUtf8(node.bytes)
  const goesOn = async (change: (text: string) => string, same = false) => {
    const changed = change(text)
    expect(changed === text).toBe(same)
    clearWarmContinuationInstances()
    return (await step(100_000_000, casRef(await cas.put(utf8(changed), node.links, 'public')))).output
  }
  expect(await goesOn(text => text, true)).toMatchObject({ status: 'exited', exitCode: 0, stdout: '0 44 ' })
  const invalid = { rejected: 'wasi:invalid_checkpoint' }
  expect(await goesOn(text => text.replace('"view":0', '"view":1'))).toEqual(invalid)
  expect(await goesOn(text => text.replaceAll(/tmpfs[0-9]+/gu, 'tmpfs7'))).toEqual(invalid)
  expect(await goesOn(text => text.replace('/mnt/a', '/mnt/../a'))).toEqual(invalid)
})

it('takes the scope of a job as the paths in it and what is below them', () => {
  const scopes = [[], ['/mnt'], ['/mnt/a'], ['/mnt/a', '/mnt/a/b/c'], ['/mnt/a/'], ['/'], [''], ['mnt/a'], ['/mnt/a\0/mnt/secret'], ['/mnt/é']]
  const paths = ['/', '/mnt', '/mnt/a', '/mnt/ab', '/mnt/a/b', '/mnt/a/b/c/d', '/mnt/secret', '/mnt/é/x', '/tmp', '/mnt/a\0']
  const views = new FileViews()
  for (const scope of scopes) {
    const view = views.scoped(scope)
    for (const path of paths) expect([scope, path, typeof view.at(path) !== 'number']).toEqual([scope, path, scope.some(p => path === p || path.startsWith(`${p}/`))])
  }
})

it('has room for long names, more than its memory had at first', () => {
  const views = new FileViews(), long = `/mnt/${'é'.repeat(200_000)}`
  expect(views.whole().at(long)).toEqual({ path: long, readOnly: false })
  expect(views.whole().at('/mnt/a')).toEqual({ path: '/mnt/a', readOnly: false })
  expect(utf8(views.whole().text())).toEqual(utf8('M\0W\0\0'))
})
