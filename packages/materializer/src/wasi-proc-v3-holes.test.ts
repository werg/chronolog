// Files with holes: a run makes a file as large as it likes and holds only what is written in it, so
// `truncate -s 10G disk.img` ends the same on every device.
import { describe, expect, it } from 'vitest'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import type { JsonValue, TopicUpdate } from '@chronolog/protocol'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, MerklePageFile, parseCasRef, readBlobDag, contentListText } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { PagedFile, putStagedContent } from './paged-file.js'
import { seedStandardModules } from './std-modules.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'

const GiB = 2 ** 30, MiB = 2 ** 20, FBIG = 22, NOEXEC = 45, NOSPC = 51
/** What a run may hold: far less than the files it makes. */
const MEMORY = 8 * MiB
const missing = (hash: string): never => { throw new Error(`missing:${hash}`) }

const PATHS = ['/mnt/disk.img', '/mnt/copy.img', '/tmp/disk.img', '/tmp/other.img', '/mnt/old.img'] as const
type Path = typeof PATHS[number]
const at = (path: Path) => `(i32.const ${1024 + 32 * PATHS.indexOf(path)}) (i32.const ${path.length})`
const open = (path: Path, slot: number, flags = 0) => `(call $ok (call $open (i32.const 3) (i32.const 0) ${at(path)} (i32.const ${flags}) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const ${slot * 4})))`
const fd = (slot: number) => `(i32.load (i32.const ${slot * 4}))`
const size = (slot: number, bytes: number) => `(call $ok (call $size ${fd(slot)} (i64.const ${bytes})))`
/** `length` bytes that are not zero, in writes of 64 KiB. */
const fill = (slot: number, offset: number, length: number) => `(call $fill ${fd(slot)} (i64.const ${offset}) (i64.const ${length}))`
const copy = (from: number, to: number) => `(call $copy ${fd(from)} ${fd(to)})`
const close = (slot: number) => `(call $ok (call $close ${fd(slot)}))`
const WAIT = '(loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))'
/** Runs `steps`, and exits with the first errno. */
const program = (steps: string[]): Uint8Array => wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_seek" (func $seek (param i32 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_set_size" (func $size (param i32 i64) (result i32)))
  (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_snapshot_preview1" "fd_pwrite" (func $pwrite (param i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_allocate" (func $allocate (param i32 i64 i64) (result i32)))
  ${steps.includes(WAIT) ? '(import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))' : ''}
  ${steps.some(step => step.includes('$spawn')) ? '(import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))' : ''}
  (memory (export "memory") 4 8)
  ${PATHS.map((path, i) => `(data (i32.const ${1024 + 32 * i}) "${path}")`).join(' ')}
  (func $ok (param $rc i32) (if (local.get $rc) (then (call $exit (local.get $rc)))))
  (func $fill (param $fd i32) (param $at i64) (param $left i64)
    (memory.fill (i32.const 65536) (i32.const 7) (i32.const 65536))
    (call $ok (call $seek (local.get $fd) (local.get $at) (i32.const 0) (i32.const 512)))
    (loop $more
      (i32.store (i32.const 256) (i32.const 65536))
      (i32.store (i32.const 260) (select (i32.const 65536) (i32.wrap_i64 (local.get $left)) (i64.gt_u (local.get $left) (i64.const 65536))))
      (call $ok (call $write (local.get $fd) (i32.const 256) (i32.const 1) (i32.const 512)))
      (local.set $left (i64.sub (local.get $left) (i64.extend_i32_u (i32.load (i32.const 512)))))
      (br_if $more (i64.gt_u (local.get $left) (i64.const 0)))))
  (func $copy (param $from i32) (param $to i32)
    (loop $more
      (i32.store (i32.const 256) (i32.const 65536)) (i32.store (i32.const 260) (i32.const 131072))
      (call $ok (call $read (local.get $from) (i32.const 256) (i32.const 1) (i32.const 512)))
      (if (i32.load (i32.const 512)) (then
        (i32.store (i32.const 260) (i32.load (i32.const 512)))
        (call $ok (call $write (local.get $to) (i32.const 256) (i32.const 1) (i32.const 512)))
        (br $more)))))
  (func (export "_start") ${steps.join('\n')}))`)

type Device = Awaited<ReturnType<typeof device>>
interface Output { readonly status?: string; readonly exitCode?: number; readonly checkpointRoot?: string; readonly rejected?: string; readonly commands?: readonly { readonly command: string; readonly arguments: Record<string, JsonValue> }[]; readonly cumulativeFuelUsed?: string; readonly usage?: { readonly wasmOps: number } }
const LIMITS = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MEMORY, maxFuel: 50_000_000 } as const
const resident = async (cas: ContentAddressedStore, bytes: Uint8Array) => putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, { maxMemoryBytes: 4 * MiB, stackMemoryBytes: 64 * 1024, allowWasi: true }), 'public')
/** The outcome of `steps` as a one-shot run and as a resident process's step. */
async function both({ cas }: Device, steps: string[], context: JsonValue): Promise<Output[]> {
  const bytes = program(steps)
  const once = await executeWasiProcV3({ cas, partition: 'public', context, inputs: {}, descriptor: { ...LIMITS, program: casRef(await cas.put(bytes, [], 'public')) } })
  const step = await executeWasiProcV3({ cas, partition: 'public', context, inputs: { quantum: { entry: '_start' } }, descriptor: { ...LIMITS, program: await resident(cas, bytes) } })
  return [once.output as Output, step.output as Output]
}

/** The file a run recorded for `path`, read from the store its answer is in. */
function recorded(cas: ContentAddressedStore, output: Output, path: string): MerklePageFile {
  const write = output.commands!.find(c => c.command === 'writeFile' && c.arguments.path === path)!
  return new MerklePageFile({ dbRoot: parseCasRef(write.arguments.pageRoot as string), cas, partition: 'public', onMissingCas: missing })
}
/** The page root of a file with `length` bytes of 7 at `offset`. */
function expectedRoot(bytes: number, offset: number, length: number, pageSize: 4096 | 65536 = 65536): string {
  const file = new MerklePageFile({ dbRoot: null, cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), partition: 'public', pageSize, onMissingCas: missing })
  file.truncate(bytes)
  file.writeFrom(offset, new Uint8Array(length).fill(7))
  return casRef(file.commit())
}

it('makes a file of 10 GiB, writes 3 MB inside it, and records its pages, the same in a run and in a step', async () => {
  const d = await device(), context = await d.drive({})
  for (const output of await both(d, [open('/mnt/disk.img', 0, 9), size(0, 10 * GiB), fill(0, 5 * GiB + 123, 3 * MiB), close(0)], context)) {
    expect(output.exitCode).toBe(0)
    expect(output.commands).toEqual([{ command: 'writeFile', arguments: { path: '/disk.img', pageRoot: expectedRoot(10 * GiB, 5 * GiB + 123, 3 * MiB), mode: 0o644 } }])
    const file = recorded(d.cas, output, '/disk.img')
    expect([...file.readRange(5 * GiB + 121, 4)]).toEqual([0, 0, 7, 7])
    expect(file.readRange(10 * GiB - 1, 1)[0]).toBe(0)
  }
})

it('changes a file on the drive in place, its own page size kept, and copies it with its holes', async () => {
  const d = await device()
  const old = new MerklePageFile({ dbRoot: null, cas: d.cas, partition: 'public', pageSize: 4096, onMissingCas: missing })
  old.truncate(256 * MiB)
  old.writeFrom(100 * MiB, new Uint8Array(1000).fill(7))
  const context = await d.drive({ '/old.img': { kind: 'file', mode: 0o644, size: 256 * MiB, pageRoot: casRef(old.commit()), pageSize: 4096 } })
  const outputs = await both(d, [open('/mnt/old.img', 0), open('/mnt/copy.img', 1, 9), copy(0, 1), fill(0, 100 * MiB + 1000, 24), close(0), close(1)], context)
  for (const output of outputs) {
    expect(output.exitCode).toBe(0)
    expect(output.commands).toEqual([
      { command: 'writeFile', arguments: { path: '/copy.img', pageRoot: expectedRoot(256 * MiB, 100 * MiB, 1000), mode: 0o644 } },
      { command: 'writeFile', arguments: { path: '/old.img', pageRoot: expectedRoot(256 * MiB, 100 * MiB, 1024, 4096), mode: 0o644 } },
    ])
  }
})

it('reading a hole and writing it elsewhere costs what any content does', async () => {
  const d = await device()
  const fuel = async (content: Uint8Array) => {
    const [, step] = await both(d, [open('/mnt/old.img', 0), open('/mnt/copy.img', 1, 9), copy(0, 1)], await d.drive({ '/old.img': content }))
    return Number(step!.cumulativeFuelUsed)
  }
  const [hole, full, nothing] = [await fuel(new Uint8Array(4 * MiB)), await fuel(new Uint8Array(4 * MiB).fill(7)), await fuel(new Uint8Array(0))]
  expect(hole).toBe(full)
  expect(hole - nothing).toBeGreaterThan(2 * 4 * MiB / 32768)
})

it('a file made small again is recorded as its bytes, whatever it was in between', async () => {
  const d = await device(), context = await d.drive({})
  for (const output of await both(d, [open('/mnt/disk.img', 0, 9), size(0, 10 * GiB), fill(0, 0, 4), fill(0, 100, 50), size(0, 6), size(0, 8), close(0)], context)) {
    expect(output).toMatchObject({ exitCode: 0, commands: [{ command: 'writeFile', arguments: { path: '/disk.img', base64: Buffer.from([7, 7, 7, 7, 0, 0, 0, 0]).toString('base64') } }] })
  }
})

it('room asked for is a hole too, and a write at an offset leaves the position where it was', async () => {
  const d = await device(), context = await d.drive({})
  const poke = (offset: number) => `(i32.store (i32.const 256) (i32.const 1024)) (i32.store (i32.const 260) (i32.const 1)) (call $ok (call $pwrite ${fd(0)} (i32.const 256) (i32.const 1) (i64.const ${offset}) (i32.const 512)))`
  for (const output of await both(d, [open('/mnt/disk.img', 0, 9), `(call $ok (call $allocate ${fd(0)} (i64.const ${GiB}) (i64.const ${GiB})))`, poke(GiB), `(call $ok (call $write ${fd(0)} (i32.const 256) (i32.const 1) (i32.const 512)))`, close(0)], context)) {
    expect(output.exitCode).toBe(0)
    const file = recorded(d.cas, output, '/disk.img')
    expect([file.byteLength, ...[0, 1, GiB].map(offset => file.readRange(offset, 1)[0])]).toEqual([2 * GiB, 0x2f, 0, 0x2f])
  }
})

it('what is written is held to the run\'s memory, whatever the file\'s size, and a size costs what writing it would', async () => {
  const d = await device(), context = await d.drive({})
  const run = (...steps: string[]) => both(d, [open('/mnt/disk.img', 0, 9), ...steps], context)
  const exits = async (...steps: string[]) => (await run(size(0, 10 * GiB), ...steps)).map(output => output.exitCode)
  expect(await exits(fill(0, GiB, MEMORY))).toEqual([0, 0])
  expect(await exits(fill(0, GiB, MEMORY + 1))).toEqual([FBIG, FBIG])
  // One unit for 32 KiB: 1 TiB is within the fuel there is, 2 TiB is not
  expect((await run(size(0, 2 ** 40))).map(output => output.exitCode)).toEqual([0, 0])
  expect((await run(size(0, 2 ** 41))).map(output => output.rejected)).toEqual(['wasi:fuel_exhausted', 'wasi:wasm_continuation_fuel_exhausted'])
  // Started as a program it would have to be held whole
  expect(await exits(close(0), '(call $ok (call $spawn (i32.const 1024) (i32.const 13) (i32.const 1200) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 512)))')).toEqual([NOEXEC, NOEXEC])
})

it('the scratch directory takes a file with holes, and counts what is written in it', async () => {
  const d = await device(), context = await d.drive({})
  const disk = [open('/tmp/disk.img', 0, 9), size(0, 10 * GiB), fill(0, GiB, 5 * MiB), close(0), `(call $ok (call $rename (i32.const 3) ${at('/tmp/disk.img')} (i32.const 3) ${at('/tmp/other.img')}))`, open('/tmp/other.img', 1)]
  expect((await both(d, disk, context)).map(output => [output.exitCode, output.commands])).toEqual([[0, []], [0, []]])
  // A resident process's files share the cap; the room of one that is removed is free again
  const second = [open('/tmp/disk.img', 2, 9), size(2, GiB), fill(2, 0, 5 * MiB)]
  expect((await both(d, [...disk, ...second], context))[1]!.exitCode).toBe(NOSPC)
  expect((await both(d, [...disk, `(call $ok (call $unlink (i32.const 3) ${at('/tmp/other.img')}))`, ...second], context))[1]!.exitCode).toBe(0)
})

it('a process that waits keeps its large files in its checkpoint, open, on the drive and in /tmp, and a restored one goes on alike', async () => {
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const steps = (wait: string[]) => [
    open('/mnt/disk.img', 0, 9), size(0, 10 * GiB), fill(0, GiB, MiB),
    open('/tmp/disk.img', 1, 9), size(1, 2 * GiB), fill(1, 0, MiB), close(1),
    ...wait, fill(0, 2 * GiB, MiB), close(0),
    open('/tmp/disk.img', 1), fill(1, GiB, MiB), `(call $ok (call $rename (i32.const 3) ${at('/tmp/disk.img')} (i32.const 3) ${at('/tmp/other.img')}))`,
  ]
  const d = await device()
  const context = await d.drive({})
  for (const hash of await d.cas.reachable([parseCasRef((context as { drive: { treeRoot: string } }).drive.treeRoot)])) {
    const held = (await d.cas.get(hash, 'public'))!
    await cas.put(held.bytes, held.links, 'public')
  }
  const waits = await resident(cas, program(steps([WAIT]))), whole = await resident(cas, program(steps([])))
  const step = async (on: ContentAddressedStore, descriptor: string, quantum: Record<string, JsonValue>) =>
    (await executeWasiProcV3({ cas: on, partition: 'public', context, inputs: { quantum: { entry: '_start', ...quantum } }, descriptor: { ...LIMITS, program: descriptor } })).output as Output
  const first = await step(cas, waits, {})
  // The file still open reaches the drive when it is closed
  expect(first).toMatchObject({ status: 'suspended' })
  expect(first.commands).toBeUndefined()
  const go = { checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'message', data: 'go' }] }
  const warm = await step(cas, waits, go)
  clearPureWasiProcV3Memo()
  // The store alone: all the checkpoint names is in it
  const cold = await step(new ContentAddressedStore({ store }), waits, go)
  expect(warm.exitCode).toBe(0)
  expect(cold).toEqual(warm)
  const once = await step(cas, whole, {})
  expect(once.exitCode).toBe(0)
  expect(warm.commands).toMatchObject([{ command: 'writeFile', arguments: { path: '/disk.img' } }])
  expect(warm.commands).toEqual(once.commands)
  const file = recorded(cas, warm, '/disk.img')
  expect([GiB, 2 * GiB, 2 * GiB + MiB].map(offset => file.readRange(offset, 1)[0])).toEqual([7, 7, 0])
})

describe('a file written before a move and again after it, through the same descriptor, is stored as it was at each', () => {
  const write = (slot: number, byte: number, length: number) => `(memory.fill (i32.const 65536) (i32.const ${byte}) (i32.const ${length}))
    (call $ok (call $seek ${fd(slot)} (i64.const 0) (i32.const 0) (i32.const 512)))
    (i32.store (i32.const 256) (i32.const 65536)) (i32.store (i32.const 260) (i32.const ${length}))
    (call $ok (call $write ${fd(slot)} (i32.const 256) (i32.const 1) (i32.const 512)))`
  const move = `(call $ok (call $rename (i32.const 3) ${at('/mnt/old.img')} (i32.const 3) ${at('/mnt/copy.img')}))`
  const back = `(call $ok (call $rename (i32.const 3) ${at('/mnt/copy.img')} (i32.const 3) ${at('/mnt/old.img')}))`
  /** 900 files of 20 bytes with a file of the drive moved there and back after each 50, whose commands do not fit an output one by one. */
  const digit = (place: number, unit: number) => `(i32.store8 (i32.const ${2054 + place}) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (i32.load (i32.const 600)) (i32.const ${unit})) (i32.const 10))))`
  const many = `(i32.store (i32.const 2048) (i32.const 0x746e6d2f)) (i32.store16 (i32.const 2052) (i32.const 0x662f))
    (loop $files ${digit(0, 100)} ${digit(1, 10)} ${digit(2, 1)}
      (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 2048) (i32.const 9) (i32.const 9) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 8)))
      ${write(2, 5, 20)} ${close(2)}
      (i32.store (i32.const 600) (i32.add (i32.load (i32.const 600)) (i32.const 1)))
      (if (i32.eqz (i32.rem_u (i32.load (i32.const 600)) (i32.const 50))) (then ${back} ${move}))
      (br_if $files (i32.lt_u (i32.load (i32.const 600)) (i32.const 900))))`
  it.each([
    ['of 20,000 bytes', 20_000, []],
    ['of 100 bytes, in an output that fits only with every file by reference', 100, [many]],
  ] as const)('%s', async (_name, length, more) => {
    const d = await device(), context = await d.drive({ '/old.img': new Uint8Array(3) })
    const bytes = program([open('/mnt/disk.img', 0, 9), write(0, 1, length), move, write(0, 2, length), close(0), ...more])
    const { output } = await executeWasiProcV3({ cas: d.cas, partition: 'public', context, inputs: {}, descriptor: { ...LIMITS, program: casRef(await d.cas.put(bytes, [], 'public')) } })
    const commands = (output as Output).commands!
    expect(commands.map(c => c.command)).toEqual(['writeFile', 'move', ...more.length > 0 ? Array.from({ length: 18 }, () => ['writeTree', 'move', 'move']).flat() : ['writeFile']])
    const stored = (ref: unknown) => readBlobDag(d.cas, parseCasRef(ref as string), 'public')
    expect(await stored(commands[0]!.arguments.casRef)).toEqual(new Uint8Array(length).fill(1))
    const last = commands[2]!.arguments
    const list = async (tree: unknown) => stored(contentListText((await d.cas.get(parseCasRef(tree as string), 'public'))!))
    const ref = more.length === 0 ? last.casRef : (JSON.parse(new TextDecoder().decode((await list(last.tree))!)) as { files: [string, string, number][] }).files.find(([path]) => path === 'disk.img')![1]
    expect(await stored(ref)).toEqual(new Uint8Array(length).fill(2))
  })
})

it('a drive takes the pages a run recorded, and a peer that joins later reads the same file from it', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), identity = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: 2_500, intervalMs: 0 }),
    creator: identity, creatorAccountId: 'disk', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['procs', 'vfs'] }] })
  const join = async (who: typeof identity, trust = false) => {
    const app = await LogApplicationSession.open({
      genesis, identity: who, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: trust ? { policy: { mode: 'trust', trustedSigners: new Set([identity.publicKeyHex]), threshold: 1 } } : { policy: { mode: 'execute' }, attest: false },
    })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const app = await join(identity), std = await seedStandardModules(app.cas)
  const steps = [open('/mnt/disk.img', 0, 9), size(0, 10 * GiB), fill(0, 5 * GiB, 3 * MiB), close(0)]
  const descriptor = await putWasiProcV3Descriptor(app.cas, { ...LIMITS, program: await resident(app.cas, program(steps)) })
  expect((await app.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
  expect((await app.session.bindTopic({ domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  await app.sync()
  const update = (topic: string, command: string, args: JsonValue): TopicUpdate => ({ topic, input: { command, arguments: args } })
  const operation = await app.submit({ attest: true, updates: [
    update('procs', 'spawn', { pid: 'disk', capabilities: { vfsAllow: ['/mnt'] }, spec: { format: 'chronolog-proc-spec/v1', program: { descriptor, entry: '_start' } }, halt: { mode: 'runToCompletion', maxFuel: 50_000_000 } }),
  ] })
  await app.sync()
  expect(await operation.finalized()).toMatchObject({ outcome: 'accepted' })
  for (const peer of [app, await join(createLogIdentity()), await join(createLogIdentity(), true)]) {
    expect(await peer.query('vfs', { query: 'stat', arguments: { path: '/disk.img' } })).toMatchObject({ kind: 'file', size: 10 * GiB, pageRoot: expectedRoot(10 * GiB, 5 * GiB, 3 * MiB) })
    const read = async (offset: number) => (await peer.query<{ base64: string }>('vfs', { query: 'readRange', arguments: { path: '/disk.img', offset, length: 2 } })).base64
    expect([await read(5 * GiB - 1), await read(8 * GiB)]).toEqual([Buffer.from([0, 7]).toString('base64'), Buffer.from([0, 0]).toString('base64')])
  }
})

it('a file has the bytes of one written whole, and what stores it is theirs: a blob, or a page tree past 16 MiB', async () => {
  let seed = 5
  const random = (n: number): number => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return Math.floor(seed / 2 ** 32 * n) }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), store = { cas, partition: 'public' as const, onMissingCas: missing }
  const wholeRoot = (bytes: Uint8Array, pageSize: 4096 | 65536): string => {
    const file = new MerklePageFile({ dbRoot: null, cas, partition: 'public', pageSize, onMissingCas: missing })
    file.writeFrom(0, bytes)
    file.truncate(bytes.byteLength)
    return casRef(file.commit())
  }
  for (const pageSize of [4096, 65536] as const) {
    let model = new Uint8Array(300_000).map((_, i) => i % 5 === 0 ? 0 : i)
    const base = new MerklePageFile({ dbRoot: parseCasRef(wholeRoot(model, pageSize)), cas, partition: 'public', onMissingCas: missing })
    let file = PagedFile.over(pageSize === 4096 ? base : model.slice(), store)
    const kept: [PagedFile, Uint8Array][] = []
    for (let i = 0; i < 300; i++) {
      const offset = random(500_000), length = random(150_000), kind = random(8)
      if (kind < 5) {
        const bytes = new Uint8Array(length).fill(kind < 2 ? 0 : 1 + random(255))
        const next = new Uint8Array(Math.max(model.byteLength, offset + length))
        next.set(model)
        next.set(bytes, offset)
        model = next
        file.write(offset, bytes)
      } else if (kind === 5) {
        const next = new Uint8Array(offset)
        next.set(model.subarray(0, offset))
        model = next
        file.truncate(offset)
      } else if (kind === 6) {
        kept.push([file, model.slice()])
        file = file.snapshot()
      } else if (i % 5 === 0) {
        const large = file.snapshot(), padded = new Uint8Array(17 * MiB)
        large.truncate(padded.byteLength)
        padded.set(model)
        expect([file.staged(), large.staged()]).toMatchObject([{ ref: casRef(computeBlobDagHash(model)), pages: false }, { ref: wholeRoot(padded, 65536), pages: true }])
        await putStagedContent(cas, large.staged().content, 'public')
      }
      const out = new Uint8Array(file.byteLength)
      file.readInto(0, out)
      expect(Buffer.compare(out, model)).toBe(0)
    }
    for (const [snapshot, bytes] of kept) {
      const out = new Uint8Array(snapshot.byteLength)
      snapshot.readInto(0, out)
      expect(Buffer.compare(out, bytes)).toBe(0)
    }
  }
  // A large file already in pages is changed in place, in pages of its size
  const large = new Uint8Array(17 * MiB)
  large.fill(3, 5, 9)
  const inPages = PagedFile.over(new MerklePageFile({ dbRoot: parseCasRef(wholeRoot(large, 4096)), cas, partition: 'public', onMissingCas: missing }), store)
  large.fill(4, 9 * MiB, 9 * MiB + 3)
  inPages.write(9 * MiB, new Uint8Array(3).fill(4))
  expect(inPages.staged()).toMatchObject({ ref: wholeRoot(large, 4096), pages: true })
})
