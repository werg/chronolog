import binaryen from 'binaryen'
import { expect, it, type TestContext } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag, putPackageDag, putTreeDag } from '@chronolog/records'
import {
  executeWasiProcV3, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor,
} from './wasi-proc-v3.js'
import type { JsonValue } from '@chronolog/protocol'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import { $, job, LIMITS, prints, steps as jobSteps, type Packages } from './wasi-job-test-fixture.js'
import { device } from './wasi-proc-v3-test-fixture.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { seedStandardModules } from './std-modules.js'
import { PackageMounts } from './wasi-proc-v3-vfs.js'

// Symbolic links and `/nix` in a one-shot run with `posix-processes-v1`.

type Entry = { path: string; kind: 'file' | 'dir' | 'symlink'; target?: string; text?: string }
/** One call of the program: what it prints is its errno, and for `cat` and `readlink` the text after it. */
type Step = readonly ['mkdir' | 'rmdir' | 'unlink' | 'make' | 'create' | 'cat' | 'open' | 'readlink' | 'stat' | 'lstat' | 'inode' | 'spawn' | 'number' | 'close' | 'sync' | 'datasync', string] | readonly ['link', string, string] | readonly ['symlink' | 'rename', string, string]

/** A program that makes these calls in order. A file it makes holds "x". */
function program(steps: readonly Step[]): Uint8Array {
  const texts = new Map<string, number>()
  let end = 8192
  const text = (s: string): string => {
    if (!texts.has(s)) { texts.set(s, end); end += s.length }
    return `(i32.const ${texts.get(s)}) (i32.const ${s.length})`
  }
  const open = (path: string, lookup: number, oflags: number) =>
    `(call $open (i32.const 3) (i32.const ${lookup}) ${text(path)} (i32.const ${oflags}) (i64.const ${oflags & 1 ? 64 : 2}) (i64.const 0) (i32.const 0) (i32.const 32))`
  const calls = steps.map(([what, path, to = '']) => {
    switch (what) {
      case 'mkdir': case 'rmdir': case 'unlink': return `(call $num (call $${what} (i32.const 3) ${text(path)}))`
      case 'symlink': return `(call $num (call $symlink ${text(path)} (i32.const 3) ${text(to)}))`
      case 'rename': return `(call $num (call $rename (i32.const 3) ${text(path)} (i32.const 3) ${text(to)}))`
      case 'stat': case 'lstat': return `(call $num (call $stat (i32.const 3) (i32.const ${what === 'stat' ? 1 : 0}) ${text(path)} (i32.const 700)))
        (call $num (i32.load8_u (i32.const 716)))`
      case 'inode': return `(call $num (call $stat (i32.const 3) (i32.const 0) ${text(path)} (i32.const 700))) (call $hex (i64.load (i32.const 708)))`
      case 'open': return `(call $num ${open(path, 0, 0)})`
      case 'make': return `(call $num ${open(path, 1, 1)}) (call $put (i32.load (i32.const 32)) ${text('x')})`
      case 'create': return `(call $num ${open(path, 1, 5)})`
      case 'number': return `(drop ${open(path, 1, 1)}) (call $num (i32.load (i32.const 32)))`
      case 'close': return `(call $num (call $close (i32.const ${path})))`
      case 'link': return `(call $num (call $link (i32.const 3) (i32.const 0) ${text(path)} (i32.const 3) ${text(to)}))`
      case 'sync': return `(call $num (call $sync (i32.const ${path})))`
      case 'datasync': return `(call $num (call $datasync (i32.const ${path})))`
      case 'spawn': return `(call $num (call $spawn ${text(path)} (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 36)))`
      case 'readlink': return `(call $num (call $readlink (i32.const 3) ${text(path)} (i32.const 1024) (i32.const 512) (i32.const 40)))
        (call $put (i32.const 1) (i32.const 1024) (i32.load (i32.const 40))) (call $put (i32.const 1) ${text(' ')})`
      case 'cat': return `(call $num ${open(path, 1, 0)})
        (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 512)) (i32.store (i32.const 8) (i32.const 0))
        (drop (call $read (i32.load (i32.const 32)) (i32.const 0) (i32.const 1) (i32.const 8)))
        (call $put (i32.const 1) (i32.const 1024) (i32.load (i32.const 8))) (call $put (i32.const 1) ${text(' ')})`
    }
  })
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_link" (func $link (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_sync" (func $sync (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_datasync" (func $datasync (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_remove_directory" (func $rmdir (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_symlink" (func $symlink (param i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_readlink" (func $readlink (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (func $put (param $fd i32) (param $at i32) (param $n i32)
      (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (local.get $n))
      (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8))))
    (func $num (param $n i32)
      (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
      (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (i32.store8 (i32.const 514) (i32.const 32))
      (call $put (i32.const 1) (i32.const 512) (i32.const 3)))
    (func $hex (param $n i64) (local $i i32) (local $c i32)
      (i32.store8 (i32.const 520) (i32.const 35))
      (loop $l
        (local.set $c (i32.wrap_i64 (i64.and (i64.shr_u (local.get $n) (i64.extend_i32_u (i32.mul (i32.const 4) (i32.sub (i32.const 15) (local.get $i))))) (i64.const 15))))
        (i32.store8 (i32.add (i32.const 521) (local.get $i)) (i32.add (local.get $c) (select (i32.const 87) (i32.const 48) (i32.gt_u (local.get $c) (i32.const 9)))))
        (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 16))))
      (call $put (i32.const 1) (i32.const 520) (i32.const 17)))
    (func (export "_start") ${calls.join('\n')})
    ${[...texts].map(([s, at]) => `(data (i32.const ${at}) "${s}")`).join('\n')})`)
  try {
    module.setFeatures(binaryen.Features.BulkMemory)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

async function run(steps: readonly Step[], { entries = [], over = {}, posix = true, cas = new ContentAddressedStore({ store: new MemoryBytesStore() }) }: { entries?: readonly Entry[]; over?: Partial<WasiProcV3Descriptor>; posix?: boolean; cas?: ContentAddressedStore } = {}) {
  const descriptor: WasiProcV3Descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...(posix ? { processes: WASI_PROC_V3_PROCESSES_V1 } : {}),
    program: casRef((await putBlobDag(cas, program(steps), 'public')).hash), maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 1_000_000_000, ...over,
  }
  const { output } = await executeWasiProcV3({ cas, descriptor, inputs: { args: ['t'] }, context: { drive: { treeRoot: await driveOf(cas, entries) } }, partition: 'public' })
  return output as { stdout: string; commands?: { command: string; arguments: Record<string, JsonValue> }[] }
}

async function driveOf(cas: ContentAddressedStore, entries: readonly Entry[]): Promise<string> {
  const values = await Promise.all(entries.map(async ({ text, ...entry }) => ({
    ...entry, version: 1, updatedAtMs: 0, ...(text !== undefined ? { ref: casRef((await putBlobDag(cas, utf8(text), 'public')).hash), size: text.length } : {}),
  })))
  const empty = createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' })
  return casRef(mutateProllyTreeSync(cas, empty, values.map(entry => ({ type: 'set' as const, key: utf8(entry.path), value: utf8(JSON.stringify(entry)) })), { partition: 'public' }))
}

/** What the steps print in a one-shot run, which a job prints too: in one step, in many, and on devices that have only the checkpoints. What it stages is compared for the first. */
async function everywhere(steps: readonly Step[], entries?: readonly Entry[]) {
  const once = await run(steps, entries === undefined ? {} : { entries }), step = await job(program(steps)), context = entries === undefined ? {} : { drive: { treeRoot: await driveOf(step.cas, entries) } }
  const whole = await step({ quantumFuel: 100_000_000 }, false, { context })
  expect(whole).toMatchObject({ status: 'exited', exitCode: 0, stdout: once.stdout })
  const modeless = (commands: typeof once.commands) => commands?.map(({ command, arguments: { mode, ino: _, ...rest } }) => command === 'mkdir' ? { command, arguments: rest } : { command, arguments: { ...rest, ...(mode === undefined ? {} : { mode }) } })
  if (entries !== undefined) expect(modeless(whole.commands as never)).toEqual(modeless(once.commands))
  else for (const cold of [false, true]) {
    const outputs = await jobSteps(step, 100, cold)
    expect(outputs.length).toBeGreaterThan(1)
    expect(outputs.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: once.stdout })
  }
  return once
}

const REGULAR = '04', LINK = '07', DIRECTORY = '03'

it('makes links below /tmp and /nix, and follows them wherever a path leads through one', async () => {
  expect((await run([
    ['mkdir', 'nix/store'], ['mkdir', 'nix/store/a'], ['make', 'nix/store/a/f'],
    ['symlink', 'store/a', 'nix/dir'], ['symlink', '/nix/dir/f', 'tmp/l'],
    ['cat', 'tmp/l'], ['readlink', 'tmp/l'], ['stat', 'tmp/l'], ['lstat', 'tmp/l'], ['stat', 'nix/dir'],
    // What is above a link is above where it leads
    ['make', 'nix/dir/g'], ['cat', 'nix/dir/../a/g'],
  ])).stdout).toBe(`00 00 00 00 00 00 x 00 /nix/dir/f 00 ${REGULAR} 00 ${LINK} 00 ${DIRECTORY} 00 00 x `)
})

it('takes the link itself where the call names it, and refuses a circle and a name that is there', async () => {
  expect((await run([
    ['make', 'tmp/f'], ['symlink', 'f', 'tmp/l'],
    ['symlink', 'g', 'tmp/l'], ['create', 'tmp/l'], ['open', 'tmp/l'], ['readlink', 'tmp/f'],
    ['rename', 'tmp/l', 'nix/m'], ['readlink', 'nix/m'], ['cat', 'nix/m'], ['unlink', 'nix/m'], ['cat', 'tmp/f'],
    ['symlink', 'b', 'tmp/a'], ['symlink', 'a', 'tmp/b'], ['cat', 'tmp/a'], ['symlink', 'x', 'bin/x'],
  ])).stdout).toBe('00 00 20 20 32 28  00 00 f 44  00 00 x 00 00 32  69 ')
})

it('reads links of the drive, and stages the ones it makes', async () => {
  const entries: Entry[] = [
    { path: '/', kind: 'dir' }, { path: '/d', kind: 'dir' }, { path: '/d/f', kind: 'file', text: 'A' },
    { path: '/l', kind: 'symlink', target: 'd' }, { path: '/old', kind: 'dir' },
  ]
  const made = await run([
    ['cat', 'mnt/l/f'], ['make', 'mnt/l/g'], ['rmdir', 'mnt/old'], ['symlink', 'd/f', 'mnt/old'], ['cat', 'mnt/old'], ['rename', 'mnt/old', 'tmp/l'],
  ], { entries })
  expect(made.stdout).toBe('00 A 00 00 00 00 A 75 ')
  expect(made.commands).toEqual([
    { command: 'delete', arguments: { path: '/old' } },
    { command: 'symlink', arguments: { path: '/old', target: 'd/f' } },
    { command: 'writeFile', arguments: { path: '/d/g', base64: btoa('x'), mode: 0o644 } },
  ])
})

it('starts a program through a link, and says when the link leads nowhere', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const tool = await putPackageDag(cas, { name: 'tool', runtime: 'wasi-proc-v3', tool: { bin: { tool: 'bin/tool.wasm' } }, files: { 'bin/tool.wasm': program([['readlink', 'nix/tool']]) } }, 'public')
  expect((await run([
    ['symlink', '/bin/tool', 'nix/tool'], ['spawn', '/nix/tool'], ['symlink', '/bin/none', 'nix/none'], ['spawn', '/nix/none'],
  ], { cas, over: { packages: { tool: tool.ref } } })).stdout).toBe('00 00 /bin/tool 00 00 44 ')
})

it('makes, follows, names, moves and removes links in a job as in a one-shot run', async () => {
  expect((await everywhere([
    ['mkdir', 'tmp/a'], ['make', 'tmp/a/f'], ['symlink', 'a', 'tmp/dir'], ['symlink', '/tmp/dir/f', 'tmp/l'],
    ['cat', 'tmp/l'], ['readlink', 'tmp/l'], ['stat', 'tmp/l'], ['lstat', 'tmp/l'], ['stat', 'tmp/dir'], ['lstat', 'tmp/dir/'],
    // (A call that fails leaves what the one before gave)
    ['make', 'tmp/dir/g'], ['cat', 'tmp/dir/../a/g'], ['make', 'tmp/dir/../h'], ['cat', 'tmp/h'],
    ['symlink', 'g', 'tmp/l'], ['create', 'tmp/l'], ['open', 'tmp/l'], ['readlink', 'tmp/a/f'], ['rmdir', 'tmp/dir'],
    ['rename', 'tmp/l', 'tmp/a/m'], ['readlink', 'tmp/a/m'], ['rename', 'tmp/a/m', 'tmp/h'], ['cat', 'tmp/h'], ['unlink', 'tmp/h'], ['cat', 'tmp/a/f'], ['cat', 'tmp/h'],
    // A link that leads nowhere is where a file is made; one in a circle is refused
    ['symlink', 'new', 'tmp/to'], ['stat', 'tmp/to'], ['make', 'tmp/to'], ['cat', 'tmp/new'],
    ['symlink', 'c', 'tmp/b'], ['symlink', 'b', 'tmp/c'], ['cat', 'tmp/b'], ['symlink', 'x', 'bin/x'], ['symlink', 'x', 'tmp/none/x'], ['symlink', '', 'tmp/x'],
  ])).stdout).toBe(`00 00 00 00 00 x 00 /tmp/dir/f 00 ${REGULAR} 00 ${LINK} 00 ${DIRECTORY} 00 ${DIRECTORY} 00 00 x 00 00 x 20 20 32 28 xtmp/dir/f 54 00 00 /tmp/dir/f 00 00 x 00 00 x 44  00 44 ${DIRECTORY} 00 00 x 00 00 32  69 44 44 `)
})

it('stages the links that a job makes, moves and replaces on the drive as a one-shot run does', async () => {
  const entries: Entry[] = [
    { path: '/', kind: 'dir' }, { path: '/d', kind: 'dir' }, { path: '/d/f', kind: 'file', text: 'A' },
    { path: '/l', kind: 'symlink', target: 'd' }, { path: '/m', kind: 'symlink', target: 'd/h' }, { path: '/n', kind: 'symlink', target: 'd/f' }, { path: '/old', kind: 'dir' },
  ]
  const { commands } = await everywhere([
    ['cat', 'mnt/l/f'], ['readlink', 'mnt/l'], ['make', 'mnt/l/g'], ['rmdir', 'mnt/old'], ['symlink', 'd/f', 'mnt/old'], ['cat', 'mnt/old'], ['rename', 'mnt/old', 'tmp/l'], ['mkdir', 'mnt/l'],
    // A link that was there becomes a file, and one is written through
    ['unlink', 'mnt/n'], ['make', 'mnt/n'], ['lstat', 'mnt/n'], ['make', 'mnt/m'], ['lstat', 'mnt/m'],
  ], entries)
  expect(commands).toEqual([
    { command: 'delete', arguments: { path: '/old' } }, { command: 'delete', arguments: { path: '/n' } },
    { command: 'symlink', arguments: { path: '/old', target: 'd/f' } },
    ...['/d/g', '/d/h', '/n'].map(path => ({ command: 'writeFile', arguments: { path, base64: btoa('x'), mode: 0o644 } })),
  ])
})

it('gives a job through a link only what it may reach by name', async () => {
  const entries: Entry[] = [
    { path: '/', kind: 'dir' }, { path: '/d', kind: 'dir' }, { path: '/d/f', kind: 'file', text: 'A' }, { path: '/d/in', kind: 'symlink', target: 'f' },
    { path: '/d/out', kind: 'symlink', target: '../secret' }, { path: '/d/up', kind: 'symlink', target: '..' }, { path: '/secret', kind: 'file', text: 'S' },
  ]
  const step = await job(program([
    ['cat', 'mnt/d/in'], ['open', 'mnt/d/out'], ['cat', 'mnt/d/out'], ['stat', 'mnt/d/up/secret'], ['make', 'mnt/d/out'], ['symlink', '/mnt/new', 'mnt/d/new'], ['make', 'mnt/d/new'], ['symlink', 'f', 'mnt/l'], ['readlink', 'mnt/d/out'],
  ]))
  const context = { drive: { treeRoot: await driveOf(step.cas, entries) } }, reads: JsonValue[] = []
  const output = await step({ quantumFuel: 100_000_000, vfsAllow: ['/mnt/d'] }, false, { context, reads: read => { reads.push(read) } })
  expect(output).toMatchObject({ status: 'exited', exitCode: 0, stdout: '00 A 32 76  76 00 76 00 76 76 00 ../secret ' })
  expect(output.commands).toEqual([{ command: 'symlink', arguments: { path: '/d/new', target: '/mnt/new' } }])
  expect(JSON.stringify(reads)).not.toContain('"/secret"')
})

/** A log with a drive and a process table, and `steps` as a job of it: `through` runs it to its end, `fuel` a step. */
async function onDrive(context: TestContext, steps: readonly Step[]) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), identity = createLogIdentity()
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: 2_500, intervalMs: 0 }), creator: identity, creatorAccountId: 'npm',
  })
  const open = async (who: typeof identity) => {
    const app = await LogApplicationSession.open({ genesis, identity: who, host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: { policy: { mode: 'execute' } } })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const app = await open(identity), std = await seedStandardModules(app.cas)
  const descriptor = await putWasiProcV3Descriptor(app.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...LIMITS,
    program: await putWasmContinuationProgram(app.cas, await compileWasmContinuation(program(steps), { allowWasi: true, residency: true, maxMemoryBytes: LIMITS.maxMemoryBytes, stackMemoryBytes: 64 * 1024 }), 'public'),
  })
  expect((await app.session.bindTopic({ topic: 'vfs', module: std['chronolog/vfs']!, imports: std, config: { takesFrom: ['procs'] } })).ok).toBe(true)
  expect((await app.session.bindTopic({ topic: 'procs', module: std['chronolog/proc-tree']!, imports: std, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  await app.sync()
  const submit = async (command: string, args: JsonValue, topic = 'procs') => {
    const op = await app.submit({ updates: [{ topic, input: { command, arguments: args } }] })
    await app.sync()
    expect((await op.finalized()).outcome).toBe('accepted')
  }
  const row = (on: LogApplicationSession) => on.query<{ status: string; stdout?: string }>('procs', { query: 'get', arguments: { pid: 'npm' } })
  const stat = (on: LogApplicationSession, path: string) => on.query<{ ino?: number } | null>('vfs', { query: 'stat', arguments: { path } })
  await submit('writeFile', { path: '/there', text: 'A' }, 'vfs')
  const through = async (quantumFuel: number): Promise<number> => {
    await submit('spawn', { pid: 'npm', capabilities: { vfsAllow: ['/mnt'] }, halt: { mode: 'quantum', quantumFuel }, spec: { format: 'chronolog-proc-spec/v1', program: { descriptor, entry: '_start' } } })
    let count = 1
    for (; (await row(app)).status !== 'exited' && count < 100; count++) await submit('step', { pid: 'npm' })
    return count
  }
  return { app, another: () => open(createLogIdentity()), row, stat, through }
}

it('keeps the links of a job on the drive from step to step, for every device', async context => {
  const steps: Step[] = [
    ['mkdir', 'mnt/m'], ['mkdir', 'mnt/m/.bin'], ['mkdir', 'mnt/m/tool'], ['make', 'mnt/m/tool/cli.js'], ['symlink', '../tool/cli.js', 'mnt/m/.bin/tool'], ['cat', 'mnt/m/.bin/tool'],
    ['symlink', 'none', 'mnt/m/.bin/old'], ['rename', 'mnt/m/.bin/tool', 'mnt/m/.bin/old'], ['readlink', 'mnt/m/.bin/old'], ['cat', 'mnt/m/.bin/old'],
    ['rename', 'mnt/m', 'mnt/n'], ['cat', 'mnt/n/.bin/old'], ['symlink', 'n/.bin', 'mnt/bin'], ['cat', 'mnt/bin/old'], ['unlink', 'mnt/bin/old'], ['cat', 'mnt/bin/old'], ['cat', 'mnt/n/tool/cli.js'],
  ]
  const { stdout } = await run(steps, { entries: [{ path: '/', kind: 'dir' }] })
  expect(stdout).toBe('00 00 00 00 00 00 x 00 00 00 ../tool/cli.js 00 x 00 00 x 00 00 x 00 44  00 x ')
  const { app, another, row, stat, through } = await onDrive(context, steps)
  expect(await through(300)).toBeGreaterThan(2)
  expect(await row(app)).toMatchObject({ status: 'exited', stdout })
  const peer = await another()
  expect(await stat(app, '/bin')).toMatchObject({ kind: 'symlink', target: 'n/.bin' })
  for (const path of ['/bin', '/n/.bin/old', '/n/tool/cli.js', '/m']) expect(await stat(peer, path)).toEqual(await stat(app, path))
  expect(await row(peer)).toEqual(await row(app))
})

// A program tells by the inode whether two names are one file (cp, SQLite), so it may not change when a step ends
for (const fuel of [2_500, 1_000_000]) it(`gives what a job makes on the drive inodes of their own, which they keep (${fuel} fuel a step)`, async context => {
  const { app, another, row, stat, through } = await onDrive(context, [
    ['mkdir', 'mnt/d'], ['inode', 'mnt/d'], ['make', 'mnt/a'], ['inode', 'mnt/a'], ['make', 'mnt/b'], ['inode', 'mnt/b'], ['symlink', 'b', 'mnt/l'], ['inode', 'mnt/l'], ['make', 'mnt/d/f'],
    // What it replaces goes, and it stays what it was; a directory takes along what the step has made in it
    ['rename', 'mnt/a', 'mnt/b'], ['inode', 'mnt/b'], ['rename', 'mnt/d', 'mnt/e'], ['inode', 'mnt/e'], ['inode', 'mnt/e/f'],
    // Another file at the place of one that was moved
    ['make', 'mnt/a'], ['inode', 'mnt/a'], ['make', 'mnt/there'], ['inode', 'mnt/there'],
    ['inode', 'mnt/a'], ['inode', 'mnt/b'], ['inode', 'mnt/l'], ['inode', 'mnt/e'], ['inode', 'mnt/e/f'],
  ])
  const before = await stat(app, '/there')
  expect(await through(fuel)).toBeGreaterThan(fuel === 2_500 ? 2 : 0)
  const seen = [...(await row(app)).stdout!.matchAll(/#([0-9a-f]{16})/gu)].map(([, hex]) => parseInt(hex!, 16))
  expect(seen).toHaveLength(14)
  const [d, a, b, l, renamed, moved, below, again, there] = seen
  expect([renamed, moved]).toEqual([a, d])
  expect(new Set([d, a, b, l, below, again, there]).size).toBe(7)
  expect(seen.slice(9)).toEqual([again, a, l, d, below])
  expect(there).toBe(before!.ino)
  const peer = await another()
  for (const on of [app, peer]) {
    expect(await Promise.all(['/a', '/b', '/l', '/e', '/e/f', '/there'].map(async path => (await stat(on, path))!.ino))).toEqual([again, a, l, d, below, there])
  }
})

it('has neither without the profile', async () => {
  expect((await run([['symlink', 'f', 'tmp/l'], ['mkdir', 'nix/store'], ['lstat', 'tmp/l']], { posix: false })).stdout).toBe('52 69 44 00 ')
})

it('opens a descriptor again by its name below /dev/fd, and has none for a number that is not open', async () => {
  // The first file opened is descriptor 4: what was read of it is read
  expect((await run([['make', 'tmp/f'], ['cat', 'tmp/f'], ['cat', 'dev/fd/5'], ['stat', 'dev/fd/5'], ['cat', 'dev/fd/9']])).stdout)
    .toBe(`00 00 x 00  00 ${REGULAR} 44  `)
})

it('gives a descriptor the lowest number that is free', async () => {
  const steps: Step[] = [['number', 'tmp/a'], ['number', 'tmp/b'], ['close', '4'], ['number', 'tmp/c'], ['close', '0'], ['number', 'tmp/d'], ['number', 'tmp/e']]
  expect((await run(steps)).stdout).toBe('04 05 00 04 00 00 06 ')
  // Without the profile the numbers go up, and only then start again
  expect((await run(steps, { posix: false })).stdout).toBe('04 05 00 06 00 07 08 ')
})

it('reads a command\'s program in /bin and /usr/bin, and finds none where there is no command', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const tool = await putPackageDag(cas, { name: 'tool', runtime: 'wasi-proc-v3', tool: { bin: { tool: 'lib/tool.wasm' } }, files: { 'lib/tool.wasm': utf8('its bytes') } }, 'public')
  expect((await run([['cat', 'bin/tool'], ['cat', 'usr/bin/tool'], ['cat', 'bin/none']], { cas, over: { packages: { tool: tool.ref } } })).stdout)
    .toBe('00 its bytes 00 its bytes 44  ')
})

it('shows a job the commands in /bin and /usr/bin and the packages in /usr, as it does a one-shot run', async () => {
  const packages: Packages = async cas => ({
    tool: (await putPackageDag(cas, { name: 'tool', runtime: 'wasi-proc-v3', tool: { bin: { tool: 'lib/tool.wasm' } }, files: { 'lib/tool.wasm': utf8('1'.repeat(1024) + 'the rest'), 'include/tool.h': utf8('a header') } }, 'public')).ref,
  })
  const body = [
    ...['/bin/tool', '/usr/bin/tool', '/bin', '/usr', '/usr/lib', '/usr/include/tool.h', '/bin/none', '/usr/none', '/usr/bin/tool/x'].map(path => $('stat', `'${path}'`)),
    ...['/bin', '/usr/bin', '/usr', '/usr/include', '/usr/share'].map(path => $('list', `'${path}'`)),
    // Read in two calls, between which the job is stopped and the file is opened again from its package
    `(local.set $n ${$('open', "'/usr/bin/tool'", 0)})`, $('show', '(local.get $n)'), $('show', '(local.get $n)'), $('show', '(local.get $n)'),
    // None of it can be written
    `(call $num (call $path_mkdir (i32.const 3) '/usr/new')) (call $num (call $path_unlink (i32.const 3) '/bin/tool'))`,
    `(call $num (call $path_open (i32.const 3) (i32.const 0) '/usr/bin/new' (i32.const 1) (i64.const 0x40) (i64.const 0x40) (i32.const 0) (i32.const 16)))`,
  ].join('\n')
  expect(await prints(body, 100, packages)).toBe(`0 4 1032 0 4 1032 0 3 0 0 3 0 0 3 0 0 4 8 44 44 54 tool tool bin include lib share tool.h ${'1'.repeat(1024)}the restEOF 69 69 69 `)
  // Without packages the directories are there and empty
  expect(await prints(`${$('list', "'/bin'")} ${$('list', "'/usr'")} ${$('stat', "'/usr/bin/tool'")}`)).toBe('bin include lib share 44 ')
})

it('shows in /usr/include, /usr/lib and /usr/share what the packages have there themselves, the first package by name first', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const library = await putTreeDag(cas, { 'six.py': utf8('python') }, 'public')
  const put = async (name: string, files: Record<string, string>, tool = {}) => (await putPackageDag(cas, { name, runtime: 'wasi-proc-v3',
    files: Object.fromEntries(Object.entries(files).map(([path, text]) => [path, utf8(text)])), tool }, 'public')).ref
  const packages = {
    'b-dev': await put('b-dev', { 'include/b/b.h': 'b.h', 'include/same.h': 'of b', 'lib/libb.a': 'libb', 'lib/pkgconfig/b.pc': 'b.pc' }),
    'a-dev': await put('a-dev', { 'include/a.h': 'a.h', 'include/same.h': 'of a', 'share/pkgconfig/a.pc': 'a.pc', 'bin/a': 'none' }),
    six: await put('six', { 'manifest.json': '{}' }, { libRoot: library.ref }),
  }
  expect((await run([['cat', 'usr/include/a.h'], ['cat', 'usr/include/b/b.h'], ['cat', 'usr/include/same.h'], ['cat', 'usr/lib/libb.a'], ['cat', 'usr/share/pkgconfig/a.pc'],
    ['cat', 'usr/include/none.h'], ['cat', 'usr/lib/six.py'], ['cat', 'usr/other/a.h'], ['stat', 'usr/include'], ['stat', 'usr/lib/pkgconfig'], ['make', 'usr/include/new.h']],
  { cas, over: { packages } })).stdout).toBe('00 a.h 00 b.h 00 of a 00 libb 00 a.pc 44  44  44  00 03 00 03 69 ')
  // Without packages the directories are there and empty
  expect((await run([['stat', 'usr/include'], ['cat', 'usr/include/a.h']])).stdout).toBe('00 03 44  ')

  const mounts = new PackageMounts({ cas, partition: 'public', packages, pathInodes: true })
  expect(mounts.sharedEntries('/include')!.map(({ name, kind }) => [name, kind])).toEqual([['a.h', 'file'], ['b', 'dir'], ['same.h', 'file']])
  expect(mounts.sharedEntries('/lib')!.map(entry => entry.name)).toEqual(['libb.a', 'pkgconfig'])
  for (const none of ['/include/none', '/include/a.h', '/bin']) expect(mounts.sharedEntries(none), none).toBeNull()
  // One file is one file, whichever way it is reached
  expect(mounts.sharedEntries('/include')!.map(entry => entry.ino)).toEqual(['/a-dev/include/a.h', '/b-dev/include/b', '/a-dev/include/same.h'].map(path => mounts.stat(path)!.ino))
})

it('deletes first what is replaced by something of another kind, which the drive writes over nothing else', async () => {
  const entries: Entry[] = [
    { path: '/', kind: 'dir' }, { path: '/f', kind: 'file', text: 'old' },
    { path: '/d', kind: 'dir' }, { path: '/d/x', kind: 'file', text: 'x' },
    { path: '/l', kind: 'symlink', target: 'f' },
  ]
  const did = async (...steps: Step[]) => (await run(steps, { entries, posix: false })).commands!.map(c => `${c.command} ${(c.arguments as { path: string }).path}`)
  const gone: Step[] = [['unlink', 'mnt/d/x'], ['rmdir', 'mnt/d']]
  expect(await did(['unlink', 'mnt/f'], ['mkdir', 'mnt/f'], ['make', 'mnt/f/n'])).toEqual(['delete /f', 'mkdir /f', 'writeFile /f/n'])
  expect(await did(...gone, ['make', 'mnt/d'])).toEqual(['delete /d/x', 'delete /d', 'writeFile /d'])
  expect(await did(['unlink', 'mnt/l'], ['mkdir', 'mnt/l'])).toEqual(['delete /l', 'mkdir /l'])
  expect(await did(['unlink', 'mnt/l'], ['make', 'mnt/l'])).toEqual(['delete /l', 'writeFile /l'])
  // What stood there first counts, whatever was there between
  expect(await did(['unlink', 'mnt/f'], ['mkdir', 'mnt/f'], ['rmdir', 'mnt/f'], ['make', 'mnt/f'])).toEqual(['writeFile /f'])
  expect(await did(...gone, ['make', 'mnt/d'], ['unlink', 'mnt/d'], ['mkdir', 'mnt/d'])).toEqual(['delete /d/x', 'mkdir /d'])
  // Of the same kind it is written over, and what the run made itself leaves nothing to delete
  expect(await did(['unlink', 'mnt/f'], ['make', 'mnt/f'])).toEqual(['writeFile /f'])
  expect(await did(['mkdir', 'mnt/n'], ['rmdir', 'mnt/n'], ['make', 'mnt/n'])).toEqual(['writeFile /n'])
})

it('makes no file of a name written as a directory, and steps out only of a directory that is there', async () => {
  for (const posix of [true, false]) {
    expect((await run([
      ['mkdir', 'tmp/d'], ['make', 'tmp/f'],
      // EISDIR, and nothing is made; a parent that is missing or a file says so
      ['make', 'tmp/new/'], ['open', 'tmp/new'], ['make', 'tmp/no/new/'], ['make', 'tmp/f/new/'], ['make', 'tmp/f/'],
      // ENOTDIR, and the file stays
      ['open', 'tmp/f/'], ['open', 'tmp/f/.'], ['unlink', 'tmp/f/'], ['rename', 'tmp/f', 'tmp/g/'], ['rename', 'tmp/f/', 'tmp/g'], ['open', 'tmp/f'],
      ['open', 'tmp/f/..'], ['open', 'tmp/no/..'], ['open', 'tmp/no/../f'], ['open', 'tmp/d/../f'], ['open', ''],
      ['unlink', 'tmp/d/'], ['mkdir', 'tmp/m/'], ['rename', 'tmp/m', 'tmp/e/'], ['open', 'tmp/e/'], ['rmdir', 'tmp/e/'],
    ], { posix })).stdout).toBe('00 00 31 44 44 54 31 54 54 54 54 54 00 54 44 44 00 44 31 00 00 00 00 ')
  }
  // A link written as a directory is followed where the call looks, and not where it takes the name
  expect((await run([
    ['mkdir', 'tmp/d'], ['symlink', 'd', 'tmp/l'], ['open', 'tmp/l/'], ['unlink', 'tmp/l/'], ['symlink', 'x', 'tmp/s/'], ['symlink', 'x', 'tmp/d/'],
  ])).stdout).toBe('00 00 00 54 44 20 ')
})

it('syncs what is open, and answers EBADF for what is not', async () => {
  for (const posix of [true, false]) {
    expect((await run([['make', 'tmp/f'], ['sync', '4'], ['datasync', '1'], ['close', '4'], ['sync', '4'], ['datasync', '4'], ['sync', '999']], { posix })).stdout)
      .toBe('00 00 00 00 08 08 08 ')
  }
})

it('answers for /sys/procs where the OS and its process table are topics nothing was written to', async () => {
  const d = await device()
  const look = async (path: string, topics: Record<string, unknown>) => {
    const wasm = program([['open', path]])
    const fn = await d.describeProgram(wasm, wasm, true)
    return ((await d.table(fn)({}, { topics, imports: {} } as never, { CHRONOLOG_OS_TOPIC: 'os' })).known.output as { stdout: string }).stdout
  }
  const listed = [{ number: 7, topic: 'procs', pid: 'x' }]
  expect(await look('sys/info/exe', { os: undefined, procs: undefined })).toBe('44 ')
  expect(await look('sys/procs/7/cmdline', { os: undefined, procs: undefined })).toBe('44 ')
  expect(await look('sys/procs/7/cmdline', { os: listed, procs: undefined })).toBe('44 ')
  expect(await look('sys/procs/7/cmdline', { os: listed, procs: { argv: ['x'] } })).toBe('00 ')
})

it('makes no second name of a file, and says so as a file system without hard links does', async () => {
  for (const posix of [true, false]) {
    // EPERM, and the name is not there: a program renames or copies instead
    expect((await run([['make', 'tmp/f'], ['link', 'tmp/f', 'tmp/g'], ['open', 'tmp/g'], ['make', 'mnt/f'], ['link', 'mnt/f', 'mnt/g'], ['open', 'mnt/g']], { posix, entries: [{ path: '/', kind: 'dir' }] })).stdout)
      .toBe('00 63 44 00 63 44 ')
  }
})
