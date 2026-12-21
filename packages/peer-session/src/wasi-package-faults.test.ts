import { readFileSync } from 'node:fs'
import { describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  clearPureWasiProcV3Memo, putWasiImage, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly'
import { casRef, MemoryBytesStore, MerklePageFile, putBlobDag, putPackageDag, putTreeDag, type ContentAddressedStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

const SLACK_MS = 2_500
const PACKAGES = 8
/** Bytes of each package's file that no run here reads. */
const UNREAD_BYTES = 256 * 1024

/** Bytes that do not compress: a cold read of them shows in what crossed the wire. */
function noise(seed: number, length: number): Uint8Array {
  const out = new Uint8Array(length)
  let x = (seed * 0x9e3779b1) >>> 0 || 1
  for (let i = 0; i < length; i++) {
    x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0
    out[i] = x & 0xff
  }
  return out
}

/** A drive of `files` (path: text), as a committed tree of the run's drive (`context.drive`). */
function putDrive(cas: ContentAddressedStore, files: Readonly<Record<string, string>>): { readonly treeRoot: string; readonly pageRoots: Readonly<Record<string, string>> } {
  const onMissingCas = (hash: string): never => { throw new Error(`missing:${hash}`) }
  const pageRoots: Record<string, string> = {}
  const ops = [{ type: 'set' as const, key: utf8('/'), value: utf8(JSON.stringify({ kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, updatedAtMs: 0 })) }]
  let ino = 2
  for (const [path, text] of Object.entries(files)) {
    const bytes = utf8(text)
    const file = new MerklePageFile({ dbRoot: null, cas, partition: 'public', pageSize: 4096, onMissingCas })
    file.writeFrom(0, bytes)
    const pageRoot = casRef(file.commit())
    pageRoots[path] = pageRoot.slice('cas:sha256-'.length)
    ops.push({ type: 'set', key: utf8(path), value: utf8(JSON.stringify({ kind: 'file', ino: ino++, path, mode: 0o644, version: 1, size: bytes.byteLength, pageRoot, pageSize: 4096, updatedAtMs: 100 })) })
  }
  const empty = createEmptyProllyTreeSync(cas, { keyMode: 'order-keyed', domain: 'chronolog/vfs/dentry/v1', partition: 'public' })
  return { treeRoot: casRef(mutateProllyTreeSync(cas, empty, ops, { partition: 'public', readPartition: 'public', onMissingCas })), pageRoots }
}

/**
 * A log whose `tool` topic runs the proof fixture's tool over an image of PACKAGES library
 * packages (a `lib/` tree and a large file outside it), with `argv`; and a cold replica of it.
 */
async function packageLog(context: { onTestFinished(fn: () => unknown): void }, argv: (names: readonly string[]) => readonly string[],
  { write = true, drives = {} }: { readonly write?: boolean; readonly drives?: Readonly<Record<string, Readonly<Record<string, string>>>> } = {}) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const alice = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: alice, creatorAccountId: 'alice',
    domains: [{ domain: 'os', isDefaultDomain: true, topics: ['tool'] }] })
  const writer = await LogApplicationSession.open({ genesis, identity: alice, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
    derive: { policy: { mode: 'execute' }, attest: false } })
  context.onTestFinished(() => writer.close())
  await writer.sync()
  const tool = new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/tool.wasm', import.meta.url)))
  const packages: Record<string, string> = {}
  const unread = new Set<string>()
  /** Each package's library tree (its root, and every node of it), by name. */
  const libraries = new Map<string, ReadonlySet<string>>()
  const libraryRoots = new Map<string, string>()
  for (let i = 0; i < PACKAGES; i++) {
    const name = `lib${i}`
    const lib = await putTreeDag(writer.cas, { [`${name}/__init__.py`]: `name = '${name}'\n`, [`${name}/core.py`]: `size = ${i}\n` }, 'public')
    libraryRoots.set(name, lib.ref.slice('cas:sha256-'.length))
    libraries.set(name, await writer.cas.reachable([libraryRoots.get(name)!]))
    const big = noise(i + 1, UNREAD_BYTES)
    const bigRef = casRef((await putBlobDag(writer.cas, big, 'public')).hash)
    for (const hash of await writer.cas.reachable([bigRef.slice('cas:sha256-'.length)])) unread.add(hash)
    packages[name] = (await putPackageDag(writer.cas, {
      name, version: '1.0.0', runtime: 'wasi-proc-v3', files: { 'share/data.bin': big },
      tool: { libRoot: lib.ref, description: `library ${name}` },
    }, 'public')).ref
  }
  const image = await putWasiImage(writer.cas, packages)
  const program = (await putBlobDag(writer.cas, tool, 'public')).hash
  const descRef = await putWasiProcV3Descriptor(writer.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: casRef(program), image,
    maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 400_000_000,
  })
  const reducer = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    // A drive of the binding's the command names is the run's
    const context = tx.payload?.drive ? { drive: { format: 'chronolog-vfs/v2', treeRoot: ctx.config.drives[tx.payload.drive] } } : {};
    // A run the command numbers (\`n\`) is another derivation, with its own claims
    const inputs = { args: ${JSON.stringify(argv(Object.keys(packages)))}, ...(tx.payload?.n ? { env: { N: String(tx.payload.n) } } : {}) };
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs, context });
    if (out.rejected) return { ok: false, code: out.rejected };
    return { ok: true, state: { last: out.stdout, exitCode: out.exitCode, fuel: out.usage?.wasmOps ?? null } };
  },
  query(state) { return state; },
};`
  const modRef = casRef(await writer.cas.put(utf8(reducer), [], 'public'))
  const drive = Object.fromEntries(Object.entries(drives).map(([name, files]) => [name, putDrive(writer.cas, files)]))
  const config = { derive: { descriptors: [descRef] }, image, drives: Object.fromEntries(Object.entries(drive).map(([name, d]) => [name, d.treeRoot])) }
  expect((await writer.session.bindTopic({ domain: 'os', topic: 'tool', module: modRef, config })).ok).toBe(true)
  await writer.session.syncWithHost()
  // Without the write the log only binds the topic: a run happens where a scratchpad submits one
  if (write) expect((await (await writer.write('tool', 'run', {})).finalized()).outcome).toBe('accepted')
  const expected = write ? await writer.query('tool', null) : null

  /**
   * What a cold executing replica asks the host for: each request's hashes, as it leaves, and the
   * bytes and nodes it got. After `gate.arm(which)` the next request `which` matches waits for
   * `gate.release()`.
   */
  const requests: { readonly hashes: readonly string[]; readonly closure: boolean; bytes: number; got: readonly string[] }[] = []
  /** Nodes the host answers as absent, asked for or carried in a closure answer. */
  const withheld = new Set<string>()
  type Request = (typeof requests)[number]
  const gate = { armed: null as ((r: Request) => boolean) | null, held: false, release: () => {}, arm(which: (r: Request) => boolean) { this.armed = which } }
  // Lose one speculative request before it reaches the host. Count the
  // fallback requests separately from that failed transport attempt.
  const loss = { matches: (_r: Request) => false, dropped: 0 }
  const counted = new Proxy(host, {
    get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (key !== 'getContent') return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
      return async (...args: Parameters<LogService['getContent']>) => {
        const request = { hashes: [...args[1]], closure: args[2]?.closure === true, bytes: 0, got: [] as readonly string[] }
        if (loss.dropped === 0 && loss.matches(request)) {
          loss.dropped++
          throw new Error('test: lost prefetch')
        }
        requests.push(request)
        if (gate.armed?.(request) === true) {
          gate.armed = null
          gate.held = true
          await new Promise<void>(resolve => { gate.release = resolve })
        }
        const full = await target.getContent(...args)
        const answer = { ...full, nodes: full.nodes.filter(node => !withheld.has(node.hash)), absent: [...full.absent, ...args[1].filter(h => withheld.has(h))] }
        request.bytes = answer.nodes.reduce((sum, node) => sum + node.encoded.byteLength, 0)
        request.got = answer.nodes.map(node => node.hash)
        return answer
      }
    },
  })
  /** A replica that executes and holds nothing; it folds the log when `sync` is set. */
  const cold = async (options: { readonly sync?: false; readonly trust?: true; readonly idlePrefetch?: { readonly schedule: (work: () => void) => void; readonly saveData: false; readonly storageFree: () => Promise<undefined> } } = {}) => {
    clearPureWasiProcV3Memo()
    requests.length = 0
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: counted, store: new MemoryBytesStore(),
      syncIntervalMs: 0, derive: { policy: options.trust === true ? { mode: 'trust', trustedSigners: '*', threshold: 1 } : { mode: 'execute' }, attest: false },
      ...(options.idlePrefetch !== undefined ? { idlePrefetch: options.idlePrefetch } : { prefetch: false }) })
    context.onTestFinished(() => reader.close())
    if (options.sync !== false) await reader.sync()
    return reader
  }
  return { writer, image: image.slice('cas:sha256-'.length), program, drive, expected, cold, requests, gate, loss, withheld, packages, unread, libraries, libraryRoots }
}

const fetched = (requests: readonly { readonly got: readonly string[] }[]) => new Set(requests.flatMap(r => r.got))
const overlap = (a: ReadonlySet<string>, b: ReadonlySet<string>) => [...a].filter(h => b.has(h))

/**
 * A log whose writer ran the tool over one drive and claimed it, a second drive whose file is
 * larger, what a run over the second gives where all is held, and a replica that took the first
 * run's answer from its claim (holding none of what a run reads).
 */
async function claimedRun(context: { onTestFinished(fn: () => unknown): void }) {
  const log = await packageLog(context, () => ['tool', 'cat', '/mnt/notes.txt', ';;', 'stat', '/pkg/lib0/lib'],
    { write: false, drives: { first: { '/notes.txt': 'first notes\n' }, second: { '/notes.txt': 'second notes\n'.repeat(1000) } } })
  const { writer, cold, program, image, packages, drive } = log
  expect(await (await writer.submit({ updates: [{ topic: 'tool', command: 'run', input: { drive: 'first' } }], attest: true })).finalized()).toMatchObject({ outcome: 'accepted' })
  // Another derivation than the claimed one, of the same descriptor: no claim answers it
  const submission = { updates: [{ topic: 'tool', command: 'run', input: { drive: 'second', n: 2 } }] }
  const warm = await writer.branch({ domain: 'os', follow: false, scratchpad: true })
  context.onTestFinished(() => warm.close())
  expect(await warm.submit(submission)).toMatchObject({ accepted: true })
  const expected = await warm.query('tool', null)
  expect((expected as { last: string }).last).toContain('second notes')
  const reader = await cold({ trust: true })
  expect(reader.costs().trustedSteps).toBe(1)
  const roots = Object.values(packages).map(ref => ref.slice('cas:sha256-'.length))
  const file = drive.second!.pageRoots['/notes.txt']!
  for (const h of [program, image, file, ...roots]) expect(await reader.cas.get(h, 'public')).toBeNull()
  log.requests.length = 0
  const scratch = await reader.branch({ domain: 'os', follow: false, scratchpad: true })
  context.onTestFinished(() => scratch.close())
  return { ...log, reader, scratch, submission, expected, roots, file }
}

/**
 * Run `work` with the answer for the program held back: before the run's first attempt, the
 * program goes out first, then the package roots alone, and the drive file, all while it waits.
 */
async function whileProgramWaits(
  requests: readonly { readonly hashes: readonly string[]; readonly closure: boolean }[],
  gate: { held: boolean; release(): void; arm(which: (r: { readonly hashes: readonly string[] }) => boolean): void },
  { program, roots, file }: { readonly program: string; readonly roots: readonly string[]; readonly file: string },
  work: () => Promise<unknown>,
): Promise<void> {
  gate.arm(r => r.hashes.includes(program))
  try {
    const done = work()
    // Settled below; a failed wait leaves it to the branch's close
    done.catch(() => {})
    await vi.waitFor(() => {
      expect(gate.held).toBe(true)
      const asked = (h: string) => requests.findIndex(r => r.hashes.includes(h))
      expect(requests.filter(r => r.hashes.includes(roots[0]!)).map(r => r.closure)).toEqual([false])
      expect(asked(file)).toBeGreaterThanOrEqual(0)
      expect(asked(program)).toBeLessThan(asked(roots[0]!))
    }, { timeout: 20_000, interval: 20 })
    gate.release()
    await done
  } finally {
    gate.release()
  }
}

describe('a run\'s package faults', () => {
  for (const drop of [false, true]) it((drop ? '' : 'prefetched: ') + 'a cold run that stats every package\'s library asks once for the package roots, alone, and then for nothing of theirs', async context => {
    const { expected, cold, requests, packages, unread, libraries, loss } = await packageLog(context,
      names => ['tool', ...names.flatMap((name, i) => [...(i > 0 ? [';;'] : []), 'stat', `/pkg/${name}/lib`])])
    expect(expected).toMatchObject({ exitCode: 0 })
    expect((expected as { last: string }).last.split('\n').filter(line => line.includes('dir=true'))).toHaveLength(PACKAGES)
    if (drop) loss.matches = r => r.hashes.includes(packages.lib0!.slice('cas:sha256-'.length))
    const reader = await cold()
    // The output and the fuel of the run with everything held
    expect(await reader.query('tool', null)).toEqual(expected)
    const roots = new Set(Object.values(packages).map(ref => ref.slice('cas:sha256-'.length)))
    // Every package root in one request, each alone: one restart, not one per package
    const asking = requests.filter(r => r.hashes.some(h => roots.has(h)))
    expect(asking).toHaveLength(1)
    expect(new Set(asking[0]!.hashes)).toEqual(roots)
    expect(asking[0]!.closure).toBe(false)
    // A stat of `/lib` reads the package's root alone: none of its library or other files
    const got = fetched(requests)
    expect(overlap(got, unread)).toEqual([])
    for (const tree of libraries.values()) expect(overlap(got, tree)).toEqual([])
    expect(requests.reduce((sum, r) => sum + r.bytes, 0)).toBeLessThan(64 * 1024)
    expect(loss.dropped).toBe(Number(drop))
  }, 60_000)

  it('a cold run that stats every library, then lists one and reads a file in it, fetches the indexes alone and that library whole, and no other library\'s files', async context => {
    const { expected, cold, requests, unread, libraries, libraryRoots } = await packageLog(context,
      names => ['tool', ...names.flatMap(name => ['stat', `/pkg/${name}/lib`, ';;']), 'ls', '/pkg/lib3/lib/lib3', ';;', 'cat', '/pkg/lib3/lib/lib3/__init__.py'])
    expect(expected).toMatchObject({ exitCode: 0 })
    expect((expected as { last: string }).last).toContain("name = 'lib3'")
    const reader = await cold()
    // The output and the fuel of the run with everything held
    expect(await reader.query('tool', null)).toEqual(expected)
    const got = fetched(requests)
    // Listing a library the run looked at brings the index of each it looked at, alone, in one
    // request (a search path lists them in turn); reading a file in one brings the rest of that
    // library in one answer (a package whose root came alone is still read whole): no restart per file
    const indexes = new Set(libraryRoots.values())
    const tree = libraries.get('lib3')!
    const lib = libraryRoots.get('lib3')!
    expect(requests.filter(r => r.hashes.some(h => indexes.has(h))).map(r => [new Set(r.hashes), r.closure])).toEqual([[indexes, false]])
    expect(requests.filter(r => r.got.some(h => tree.has(h) && h !== lib)).map(r => [r.hashes, r.closure]))
      .toEqual([[[...tree].filter(h => h !== lib).sort(), true]])
    // No file of another library, nor any package's file outside its library
    for (const [name, nodes] of libraries) if (name !== 'lib3') expect(overlap(got, nodes).filter(h => !indexes.has(h))).toEqual([])
    expect(overlap(got, unread)).toEqual([])
    expect(requests.reduce((sum, r) => sum + r.bytes, 0)).toBeLessThan(64 * 1024)
  }, 60_000)

  for (const drop of [false, true]) it((drop ? '' : 'prefetched: ') + 'a run\'s fetch of package roots joins an idle prefetch of one already in flight, which goes on afterwards', async context => {
    const { expected, cold, requests, gate, packages, unread, loss } = await packageLog(context,
      names => ['tool', ...names.flatMap((name, i) => [...(i > 0 ? [';;'] : []), 'stat', `/pkg/${name}/lib`])])
    if (drop) loss.matches = r => !r.closure && r.hashes.includes(packages.lib1!.slice('cas:sha256-'.length))
    const tasks: (() => void)[] = []
    const reader = await cold({ sync: false, idlePrefetch: { schedule: work => { tasks.push(work) }, saveData: false, storageFree: async () => undefined } })
    const roots = Object.values(packages).map(ref => ref.slice('cas:sha256-'.length))
    // The page asks for the first package whole while idle; its request goes out (before the
    // catch-up open started on a timer folds anything) and waits
    reader.session.prefetch([packages.lib0!])
    gate.arm(r => r.closure && r.hashes.includes(roots[0]!))
    try {
      await vi.waitFor(() => {
        for (const task of tasks.splice(0)) task()
        expect(gate.held).toBe(true)
      }, { timeout: 10_000, interval: 20 })
      expect(requests.find(r => r.hashes.includes(roots[0]!))).toMatchObject({ hashes: [roots[0]], closure: true })
      // The run faults on a package root: it asks for the other roots and waits for the first's answer
      const synced = reader.sync()
      await vi.waitFor(() => expect(requests.some(r => !r.closure && r.hashes.includes(roots[1]!))).toBe(true), { timeout: 20_000 })
      gate.release()
      await synced
    } finally {
      gate.release()
    }
    expect(await reader.query('tool', null)).toEqual(expected)
    // Each root asked for once: the run joined the prefetch's request, which it did not repeat
    for (const root of roots) expect(requests.filter(r => r.hashes.includes(root))).toHaveLength(1)
    // Idle again, the prefetch goes on to the package's other files
    await vi.waitFor(async () => {
      for (const task of tasks.splice(0)) task()
      for (const h of unread) if (requests.some(r => r.got.includes(h))) return
      throw new Error('the prefetch did not go on')
    }, { timeout: 10_000, interval: 50 })
    expect(loss.dropped).toBe(Number(drop))
  }, 60_000)

  for (const drop of [false, true]) it((drop ? '' : 'prefetched: ') + 'a cold scratchpad\'s run fetches the image node alone, into the scratchpad, and no node of a package it does not read', async context => {
    const { writer, image, cold, requests, unread, libraries, loss } = await packageLog(context,
      names => ['tool', ...names.flatMap((name, i) => [...(i > 0 ? [';;'] : []), 'stat', `/pkg/${name}/lib`])], { write: false })
    const submission = { updates: [{ topic: 'tool', command: 'run', input: {} }] }
    // What the run gives where everything is held
    const warm = await writer.branch({ domain: 'os', follow: false, scratchpad: true })
    context.onTestFinished(() => warm.close())
    expect(await warm.submit(submission)).toMatchObject({ accepted: true })
    const expected = await warm.query('tool', null)
    expect(expected).toMatchObject({ exitCode: 0 })
    // A replica that holds the log's bindings and none of the image runs it in a scratchpad
    const reader = await cold()
    if (drop) loss.matches = r => r.hashes.includes(image)
    requests.length = 0
    const scratch = await reader.branch({ domain: 'os', follow: false, scratchpad: true })
    context.onTestFinished(() => scratch.close())
    await expect(scratch.submit(submission)).resolves.toMatchObject({ accepted: true })
    expect(await scratch.query('tool', null)).toEqual(expected)
    // The image node by itself, not with every package it links
    expect(requests.filter(r => r.hashes.includes(image)).map(r => r.closure)).toEqual([false])
    const got = fetched(requests)
    expect(overlap(got, unread)).toEqual([])
    for (const tree of libraries.values()) expect(overlap(got, tree)).toEqual([])
    expect(requests.reduce((sum, r) => sum + r.bytes, 0)).toBeLessThan(64 * 1024)
    // All it fetched went into the scratchpad: the replica's own store holds none of it
    for (const h of got) expect(await reader.cas.get(h, 'public')).toBeNull()
    expect(loss.dropped).toBe(Number(drop))
  }, 60_000)

  it('a cold scratchpad\'s run fetches a library it reads whole in one closure answer, into the scratchpad alone', async context => {
    const { writer, cold, requests, unread, libraries, libraryRoots } = await packageLog(context,
      names => ['tool', ...names.flatMap(name => ['stat', `/pkg/${name}/lib`, ';;']), 'ls', '/pkg/lib3/lib/lib3', ';;', 'cat', '/pkg/lib3/lib/lib3/__init__.py'], { write: false })
    const submission = { updates: [{ topic: 'tool', command: 'run', input: {} }] }
    const warm = await writer.branch({ domain: 'os', follow: false, scratchpad: true })
    context.onTestFinished(() => warm.close())
    expect(await warm.submit(submission)).toMatchObject({ accepted: true })
    const expected = await warm.query('tool', null)
    expect((expected as { last: string }).last).toContain("name = 'lib3'")
    const reader = await cold()
    requests.length = 0
    const scratch = await reader.branch({ domain: 'os', follow: false, scratchpad: true })
    context.onTestFinished(() => scratch.close())
    expect(await scratch.submit(submission)).toMatchObject({ accepted: true })
    expect(await scratch.query('tool', null)).toEqual(expected)
    // The library it reads a file of comes whole, in one closure answer, as on the replica itself
    const tree = libraries.get('lib3')!
    const lib = libraryRoots.get('lib3')!
    expect(requests.filter(r => r.got.some(h => tree.has(h) && h !== lib)).map(r => [r.hashes, r.closure]))
      .toEqual([[[...tree].filter(h => h !== lib).sort(), true]])
    const got = fetched(requests)
    expect(overlap(got, unread)).toEqual([])
    // Into the scratchpad's overlay: the replica's store holds none of it
    for (const h of got) expect(await reader.cas.get(h, 'public')).toBeNull()
  }, 60_000)

  it('a scratchpad\'s run asks for its program, its image and package roots, and the drive file its descriptor\'s claimed answer read, before its first attempt, each once', async context => {
    const { reader, scratch, submission, expected, requests, gate, program, image, roots, file } = await claimedRun(context)
    await whileProgramWaits(requests, gate, { program, roots, file }, async () => {
      expect(await scratch.submit(submission)).toMatchObject({ accepted: true })
    })
    // The output and the fuel of the run with everything held
    expect(await scratch.query('tool', null)).toEqual(expected)
    // Each asked for once (no attempt faulted on any of them): the image and roots alone, the
    // program and the file with what they link
    for (const h of [program, image, file, ...roots]) expect(requests.filter(r => r.hashes.includes(h))).toHaveLength(1)
    expect(requests.filter(r => r.hashes.includes(image) || r.hashes.includes(roots[0]!)).map(r => r.closure)).toEqual([false, false])
    // Into the scratchpad: the replica's own store holds none of it
    const got = fetched(requests)
    for (const h of [program, file, ...roots]) expect(got.has(h)).toBe(true)
    for (const h of got) expect(await reader.cas.get(h, 'public')).toBeNull()
  }, 60_000)

  it('a trusting replica that runs a step nobody claimed asks for what the run reads at once before its first attempt, the drive file as the claimed answer read', async context => {
    const { writer, reader, submission, expected, requests, gate, program, roots, file } = await claimedRun(context)
    expect((await (await writer.submit({ ...submission, attest: false })).finalized()).outcome).toBe('accepted')
    await whileProgramWaits(requests, gate, { program, roots, file }, () => reader.sync())
    expect(reader.costs().executedSteps).toBe(1)
    expect(await reader.query('tool', null)).toEqual(expected)
    for (const h of [program, file, ...roots]) expect(requests.filter(r => r.hashes.includes(h))).toHaveLength(1)
  }, 60_000)

  it('a run whose drive file the host lacks faults on it as without the prefetch, and gives the same answer once the host has it', async context => {
    const { scratch, submission, expected, requests, withheld, file } = await claimedRun(context)
    withheld.add(file)
    await expect(scratch.submit(submission)).rejects.toThrow('FOLD_INTERRUPTED')
    // The prefetch asked for it, and the run then did itself
    expect(requests.filter(r => r.hashes.includes(file)).length).toBeGreaterThanOrEqual(2)
    withheld.clear()
    expect(await scratch.submit(submission)).toMatchObject({ accepted: true })
    expect(await scratch.query('tool', null)).toEqual(expected)
  }, 60_000)

  it('a claim over one drive is checked against another drive by the entries it read, fetched alone: never that drive\'s closure, and taken where they match', async context => {
    // Bytes no run here reads, that a fetch of a drive's closure brings
    const unreadText = Array.from(noise(99, 48 * 1024), b => b.toString(16).padStart(2, '0')).join('')
    const log = await packageLog(context, () => ['tool', 'cat', '/mnt/notes.txt', ';;', 'stat', '/pkg/lib0/lib'], {
      write: false, drives: {
        first: { '/notes.txt': 'first notes\n' },
        // Other notes: the claim over `first` does not answer a run over it
        second: { '/notes.txt': 'second notes\n', '/unread.txt': unreadText },
        // The same notes: the claim answers a run over it
        third: { '/notes.txt': 'first notes\n', '/unread.txt': unreadText.split('').reverse().join('') },
      },
    })
    const { writer, cold, requests, program, drive } = log
    const unread = async (name: string) => await writer.cas.reachable([drive[name]!.pageRoots['/unread.txt']!])
    const over = async (name: string, attest: boolean) => expect(await (await writer.submit({ updates: [{ topic: 'tool', command: 'run', input: { drive: name } }], attest })).finalized()).toMatchObject({ outcome: 'accepted' })
    await over('first', true)
    const claimed = await writer.query('tool', null)
    const reader = await cold({ trust: true })
    expect(reader.costs()).toMatchObject({ trustedSteps: 1, executedSteps: 0 })
    expect(await reader.query('tool', null)).toEqual(claimed)
    const closureOf = (name: string) => requests.filter(r => r.closure && r.hashes.includes(drive[name]!.treeRoot.slice('cas:sha256-'.length)))

    // Over `second` (the same derivation, unclaimed): the reader runs it, with what a run where all is held gives
    await over('second', false)
    const second = await writer.query('tool', null)
    expect((second as { last: string }).last).toContain('second notes')
    requests.length = 0
    await reader.sync()
    expect(await reader.query('tool', null)).toEqual(second)
    expect(reader.costs()).toMatchObject({ trustedSteps: 1, executedSteps: 1 })
    expect(closureOf('second')).toEqual([])
    expect(overlap(fetched(requests), await unread('second'))).toEqual([])

    // Over `third`: the claim over `first` answers it, without the program and without the file it does not read
    await over('third', false)
    expect(await writer.query('tool', null)).toEqual(claimed)
    requests.length = 0
    await reader.sync()
    expect(await reader.query('tool', null)).toEqual(claimed)
    expect(reader.costs()).toMatchObject({ trustedSteps: 2, executedSteps: 1 })
    expect(closureOf('third')).toEqual([])
    expect(overlap(fetched(requests), await unread('third'))).toEqual([])
    expect(fetched(requests).has(program)).toBe(false)
  }, 90_000)

  it('a package root whose fellow root the host lacks is still fetched alone, never with its package', async context => {
    const { expected, cold, requests, withheld, packages, unread, libraries } = await packageLog(context,
      names => ['tool', ...names.flatMap((name, i) => [...(i > 0 ? [';;'] : []), 'stat', `/pkg/${name}/lib`])])
    const roots = Object.values(packages).map(ref => ref.slice('cas:sha256-'.length))
    // The host lacks the last package's root: the one request for every root fails
    const lacking = roots[roots.length - 1]!
    withheld.add(lacking)
    const reader = await cold()
    // The run stops at the root the host lacks, and asked for each other root by itself
    expect(reader.session.interruptedFolds.get('os')).toMatchObject({ reason: 'missing-content', missing: [lacking] })
    for (const root of roots) expect(requests.some(r => r.hashes.includes(root) && !r.closure)).toBe(true)
    expect(requests.filter(r => r.closure && r.hashes.some(h => roots.includes(h)))).toEqual([])
    // Nothing below any root: no package's files, no library
    const got = fetched(requests)
    expect(overlap(got, unread)).toEqual([])
    for (const tree of libraries.values()) expect(overlap(got, tree)).toEqual([])
    // Once the host has it, the run goes on from there with the same output as where all is held
    withheld.clear()
    await reader.sync()
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect(await reader.query('tool', null)).toEqual(expected)
    expect(overlap(fetched(requests), unread)).toEqual([])
  }, 60_000)
})
