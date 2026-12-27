// What others do to a drive that a job watches (docs/WASI_PROCESSES.md, "Watching files"), with a drive whose entries are as the `vfs` program has them.
import { afterEach, describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, type ContentAddressedStore } from '@chronolog/records'
import { $, drop, job, program, type Step } from './wasi-job-test-fixture.js'
import { clearWarmContinuationInstances, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import { validateWasiProcV3Reads } from './wasi-proc-v3.js'
import { watchedRegions } from './wasi-watch-drive.js'

afterEach(() => { clearWarmContinuationInstances() })

type Change = { readonly write: string; readonly mode?: number } | { readonly mkdir: string } | { readonly remove: string } | { readonly move: readonly [from: string, to: string] } | { readonly chmod: string; readonly mode: number }
/** A drive, by what its `vfs` topic does to its entries. */
class Drive {
  readonly #entries = new Map<string, Record<string, JsonValue>>([['/', { kind: 'dir', path: '/', ino: 1, mode: 0o755, version: 1, updatedAtMs: 0 }]])
  #ino = 2
  #root: string
  constructor(private readonly cas: ContentAddressedStore, private readonly ops = 0) {
    this.#root = createEmptyProllyTreeSync(cas, { keyMode: 'order-keyed', domain: 'chronolog/vfs/v1' })
    this.#set('/', this.#entries.get('/')!)
  }
  get root(): string { return casRef(this.#root) }
  get context(): JsonValue { return { drive: { treeRoot: this.root } } }
  #change(ops: Parameters<typeof mutateProllyTreeSync>[2]): void { this.#root = mutateProllyTreeSync(this.cas, this.#root, ops) }
  #set(path: string, entry: Record<string, JsonValue>): void {
    this.#entries.set(path, { ...entry, path })
    this.#change([{ type: 'set', key: utf8(path), value: utf8(JSON.stringify({ ...entry, path })) }])
  }
  /** Many files at once, which nobody has yet. */
  fill(entries: readonly (readonly [path: string, kind: 'file' | 'dir'])[]): void {
    this.#change(entries.map(([path, kind]) => {
      const entry = { kind, path, ino: this.#ino++, mode: kind === 'dir' ? 0o755 : 0o644, version: 1, updatedAtMs: 0, ...(kind === 'file' ? { opId: 'fill', size: 0 } : {}) }
      this.#entries.set(path, entry)
      return { type: 'set', key: utf8(path), value: utf8(JSON.stringify(entry)) }
    }))
  }
  does(opId: string, ...changes: readonly Change[]): void {
    for (const change of changes) {
      if ('write' in change) {
        const was = this.#entries.get(change.write)
        this.#set(change.write, { kind: 'file', ino: was?.ino ?? this.#ino++, mode: change.mode ?? was?.mode ?? 0o644, version: Number(was?.version ?? 0) + 1, updatedAtMs: 5, opId, size: 0 })
      } else if ('mkdir' in change) this.#set(change.mkdir, { kind: 'dir', ino: this.#ino++, mode: 0o755, version: 1, updatedAtMs: 5 })
      else if ('chmod' in change) this.#set(change.chmod, { ...this.#entries.get(change.chmod)!, mode: change.mode })
      else {
        const from = 'remove' in change ? change.remove : change.move[0]
        for (const [path, entry] of [...this.#entries]) {
          if (path !== from && !path.startsWith(`${from}/`)) continue
          this.#entries.delete(path)
          this.#change([{ type: 'delete', key: utf8(path) }])
          if ('move' in change) this.#set(change.move[1] + path.slice(from.length), { ...entry, version: Number(entry.version) + 1 })
        }
      }
    }
  }
  /** What a step has staged. */
  apply(opId: string, commands: WasiProcV3QuantumOutput['commands'] = []): void {
    for (const { command, arguments: { path, from, to, mode, ...rest } } of commands as readonly { command: string; arguments: Record<string, string & number> }[]) {
      if (command === 'writeFile') this.does(opId, { write: path!, mode: mode! })
      else if (command === 'mkdir') this.does(opId, { mkdir: path! })
      else if (command === 'delete') this.does(opId, { remove: path! })
      else if (command === 'move') this.does(opId, { move: [from!, to!] })
      else if (command === 'chmod') this.does(opId, { chmod: path!, mode: mode! })
      else throw new Error(`${command} ${JSON.stringify(rest)}`)
    }
  }
}

const w = '(local.get $m)', begin = `(local.set $m ${$('watcher', 0)})`
const watch = (path: string, mask = 0xfce) => drop(`(call $watch ${w} '${path}' (i32.const ${mask}))`)
const does = (name: string, ...paths: string[]) => drop(`(call $path_${name} ${paths.map(path => `(i32.const 3) '${path}'`).join(' ')})`)
const forever = `(loop $l ${$('events', w)} (br $l))`
const BITS = ['ACCESS', 'MODIFY', 'ATTRIB', 'CLOSE_WRITE', 'CLOSE_NOWRITE', 'OPEN', 'MOVED_FROM', 'MOVED_TO', 'CREATE', 'DELETE', 'DELETE_SELF', 'MOVE_SELF', , , 'Q_OVERFLOW', 'IGNORED'] // eslint-disable-line no-sparse-arrays
const said = (text: string): string[] => text.replaceAll('\0', '').split(';').filter(part => part !== '').map(part => {
  const [, wd, mask, , name] = /^(\d+) (\d+) (\d+) (.*)$/su.exec(part)!
  return `${wd} ${[...BITS.filter((_, i) => Number(mask) >> i & 1), ...(Number(mask) & 0x4000_0000 ? ['ISDIR'] : [])].join('|')}${name === '' ? '' : ` ${name}`}`
})

/** A job with a drive, and what it says after each turn of others: `runs` tells what it says of `changes`, of which nothing if it need not wake. */
async function watching(body: string, setup: (drive: Drive) => void, quantumFuel: number, cold: boolean) {
  const step: Step = await job(program(body)), drive = new Drive(step.cas)
  setup(drive)
  let last: WasiProcV3QuantumOutput | undefined, text = 0, n = 0
  const read: JsonValue[] = []
  const go = async (): Promise<string[]> => {
    do {
      const intentId = `op-${++n}`, { context } = drive
      last = await step({ quantumFuel, ...(last === undefined ? {} : { checkpointRoot: last.checkpointRoot! }) }, cold, { context, intentId, reads: reads => { read.push(reads) } })
      expect(await validateWasiProcV3Reads(step.cas, 'public', context, read.at(-1)!)).toBe(true)
      drive.apply(intentId, last.commands)
    } while (last.waitReason === 'quantum')
    const all = last.stdout!, news = all.slice(text)
    text = all.length
    return said(news)
  }
  const first = await go()
  return { step, drive, first, read, last: () => last!, others: async (...changes: readonly Change[]) => { drive.does('other', ...changes); return go() } }
}
/** The same in one step after each change, in many, and on devices that have only the checkpoints. */
const ways = [['whole', 100_000_000, false], ['cut', 400, false], ['loaded', 400, true]] as const

describe.each(ways)('changes by others, %s', (_, quantumFuel, cold) => {
  it('wake a job that waits, each once and in the order of their names', async () => {
    const run = await watching(`${begin} ${watch('/mnt/a')} ${watch('/mnt/a/f')} ${forever}`, drive => { drive.fill([['/a', 'dir'], ['/a/f', 'file'], ['/a/g', 'file'], ['/a/s', 'dir'], ['/b', 'dir']]) }, quantumFuel, cold)
    expect(run.first).toEqual([])
    expect(run.last()).toMatchObject({ status: 'suspended', waitReason: 'input', waitTimeoutMs: null, watching: { drive: run.drive.root, paths: ['/mnt/a/'] } })
    expect(await run.others({ write: '/a/new' }, { write: '/a/f' }, { chmod: '/a/g', mode: 0o600 }, { mkdir: '/a/d' })).toEqual(['1 CREATE|ISDIR d', '1 MODIFY f', '2 MODIFY', '1 CLOSE_WRITE f', '2 CLOSE_WRITE', '1 ATTRIB g', '1 CREATE new', '1 CLOSE_WRITE new'])
    // Nothing of these is watched: below a directory that is not, and beside
    expect(await run.others({ write: '/a/s/x' }, { write: '/b/y' }, { write: '/a-b' })).toEqual([])
    expect(await run.others({ move: ['/a/g', '/a/h'] })).toEqual(['1 MOVED_FROM g', '1 MOVED_TO h'])
    expect(await run.others({ remove: '/a/f' }, { remove: '/a/s' })).toEqual(['1 DELETE|ISDIR s', '2 ATTRIB', '1 DELETE f', '2 DELETE_SELF', '2 IGNORED'])
    expect(await run.others({ remove: '/a' })).toEqual(['1 DELETE new', '1 DELETE h', '1 DELETE|ISDIR d', '1 DELETE_SELF', '1 IGNORED'])
    expect(run.last().watching).toBeUndefined()
  })

  it('are told apart from its own, which are told when they are made', async () => {
    const run = await watching(`${begin} ${watch('/mnt/a')} (call $file '/mnt/a/x') ${does('mkdir', '/mnt/a/d')} ${watch('/mnt/a/d')} (call $file '/mnt/a/d/y') ${does('rename', '/mnt/a/old', '/mnt/a/d/new')} ${does('unlink', '/mnt/a/gone')}
      (drop (call $path_chmod (i32.const 3) '/mnt/a/kept' (i32.const 0x180))) ${does('rename', '/mnt/a/s', '/mnt/a/t')} ${watch('/mnt/a/t')} ${forever}`,
    drive => { drive.fill([['/a', 'dir'], ['/a/gone', 'file'], ['/a/kept', 'file'], ['/a/old', 'file'], ['/a/s', 'dir'], ['/a/s/in', 'file']]) }, quantumFuel, cold)
    expect(run.first).toEqual(['1 CREATE x', '1 MODIFY x', '1 CLOSE_WRITE x', '1 CREATE|ISDIR d', '2 CREATE y', '2 MODIFY y', '2 CLOSE_WRITE y', '1 MOVED_FROM old', '2 MOVED_TO new', '1 DELETE gone', '1 ATTRIB kept', '1 MOVED_FROM|ISDIR s', '1 MOVED_TO|ISDIR t'])
    expect(await run.others()).toEqual([])
    expect(await run.others({ write: '/a/x' }, { write: '/a/d/new' }, { write: '/a/t/in' }, { write: '/a/gone' })).toEqual(['2 MODIFY new', '2 CLOSE_WRITE new', '1 CREATE gone', '1 CLOSE_WRITE gone', '3 MODIFY in', '3 CLOSE_WRITE in', '1 MODIFY x', '1 CLOSE_WRITE x'])
  })

  it('that rename a directory take the watches below it along', async () => {
    const run = await watching(`${begin} ${['/mnt/a', '/mnt/a/d', '/mnt/a/d/e', '/mnt/b'].map(path => watch(path)).join(' ')} ${forever}`,
      drive => { drive.fill([['/a', 'dir'], ['/a/d', 'dir'], ['/a/d/e', 'dir'], ['/a/d/e/f', 'file'], ['/b', 'dir']]) }, quantumFuel, cold)
    expect(await run.others({ move: ['/a/d', '/b/c'] }, { write: '/b/c/e/f' }, { write: '/b/c/n' })).toEqual(['1 MOVED_FROM|ISDIR d', '4 MOVED_TO|ISDIR c', '2 MOVE_SELF', '3 MODIFY f', '3 CLOSE_WRITE f', '2 CREATE n', '2 CLOSE_WRITE n'])
    expect(await run.others({ remove: '/b/c/e/f' })).toEqual(['3 DELETE f'])
  })
})

it('a change made while a step runs is found by the next one, and before the job began to watch it is none', async () => {
  const run = await watching(`${begin} ${watch('/mnt/a')} ${forever}`, drive => { drive.fill([['/a', 'dir'], ['/a/f', 'file']]) }, 100_000_000, true)
  const before = run.last().watching!.drive
  run.drive.does('other', { write: '/a/f' })
  // Whoever compares the drive with what the job looked at sees that it has to wake, however long ago the change was
  expect(run.drive.root).not.toBe(before)
  expect(await run.others()).toEqual(['1 MODIFY f', '1 CLOSE_WRITE f'])
  expect(run.last().watching!.drive).toBe(run.drive.root)
})

it('looks at one path of thousands of directories where one file changed', async () => {
  const dirs = Array.from({ length: 5000 }, (_, i) => `/a/${String(i).padStart(4, '0')}`)
  // `/mnt/a/0000` and so on: the digits of its counter
  const every = `(memory.copy (i32.const 2048) '/mnt/a/0000') (local.set $n (i32.const 0)) (loop $d
    ${[0, 1, 2, 3].map(i => `(i32.store8 (i32.const ${2055 + i}) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (local.get $n) (i32.const ${10 ** (3 - i)})) (i32.const 10))))`).join(' ')}
    ${drop($('watch', w, 2048, 11, 0xfce))} (br_if $d (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const 5000))))`
  const run = await watching(`${begin} ${watch('/mnt/a')} ${every} ${forever}`, drive => { drive.fill([['/a', 'dir'], ...dirs.flatMap(dir => [[dir, 'dir'], [`${dir}/f`, 'file']] as const)]) }, 100_000_000, false)
  expect(run.last().watching).toEqual({ drive: run.drive.root, paths: ['/mnt/a/'] })
  run.drive.does('other', { write: '/a/2500/f' })
  const got = new Set<string>(), cas = run.step.cas, view = cas.getSyncView.bind(cas)
  vi.spyOn(cas, 'getSyncView').mockImplementation((...args) => { got.add(args[0]); return view(...args) })
  expect(await run.others()).toEqual(['2502 MODIFY f', '2502 CLOSE_WRITE f'])
  const entries = [...got].map(hash => view(hash)).filter(node => node !== null && utf8('{"kind"').every((byte, i) => node.bytes[i] === byte))
  // The file, and the root directory's entry, by which the paths begin
  expect(entries.length).toBeLessThan(4)
  vi.restoreAllMocks()
  expect(Object.keys((run.read.at(-1) as { trees: object }).trees)).toEqual(['/a'])
})

it('a read set holds where nothing changed that is watched, and only there', async () => {
  const run = await watching(`${begin} ${watch('/mnt/a')} ${forever}`, drive => { drive.fill([['/a', 'dir'], ['/a/f', 'file'], ...Array.from({ length: 300 }, (_, i) => [`/z${i}`, 'file'] as const)]) }, 100_000_000, false)
  const reads = run.read.at(-1)!, valid = () => validateWasiProcV3Reads(run.step.cas, 'public', run.drive.context, reads)
  run.drive.does('other', { write: '/z250' })
  expect(await valid()).toBe(true)
  run.drive.does('other', { write: '/a/f' })
  expect(await valid()).toBe(false)
})

it('names no more than 64 parts of a drive', () => {
  expect(watchedRegions(['/a/b', '/a', '/a/b/c', '/a-b'])).toEqual(['/a', '/a-b'])
  expect(watchedRegions(Array.from({ length: 100 }, (_, i) => `/a/b/${i}`))).toEqual(['/a/b'])
  expect(watchedRegions([...Array.from({ length: 100 }, (_, i) => `/a/b/${i}`), '/c'])).toEqual(['/a/b', '/c'])
})
