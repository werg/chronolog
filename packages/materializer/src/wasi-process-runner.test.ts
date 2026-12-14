import { Buffer } from 'node:buffer'
import { describe, expect, it, vi } from 'vitest'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import {
  casRef, ContentAddressedStore, decodeDerivationNode, decodeTreeNode, DEFAULT_CAS_MAX_CHUNK_BYTES, derivationInputRefs, MemoryBytesStore,
  MerklePageFile, parseCasRef, putBlobDag, putDerivationNode, putTreeDag, readBlobDag,
  type ChronologDerivationNode,
} from '@chronolog/records'
import { evaluateDerivation, verifyDerivationOutput } from './derivation.js'
import { createWasiProcessRunner, decodeWasiProcessResultNode, readWasiProcessResultNode } from './wasi-process-runner.js'
import { buildInvocationWasiProcWasm, buildManyFilesWasiProcWasm, buildTestWasiProcWasm } from './wasi-process-test-fixture.js'

const params = { args: ['tool', '--arg'], env: { A: '1', B: '2' }, intentId: 'invocation-1', authorTimestampMs: 1_700_000_000_123, pageRoots: [] }
const runner = createWasiProcessRunner()
const runners = { 'wasi-proc-v2': { '*': runner } }
async function descriptor(cas: ContentAddressedStore, wasm = buildTestWasiProcWasm()): Promise<ChronologDerivationNode> {
  const code = await putBlobDag(cas, wasm, 'public')
  return {
    format: 'chronolog-drv/v2', profile: 'wasi-proc-v2', fn: casRef(code.hash), inputs: [], params,
    limits: { maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000 }, verifiable: true,
  }
}
async function evaluate(cas: ContentAddressedStore, drv: ChronologDerivationNode) {
  const stored = await putDerivationNode(cas, drv, 'public')
  return evaluateDerivation({ cas, drvRefOrHash: stored.ref, runners })
}
async function blobText(cas: ContentAddressedStore, ref: string): Promise<string> {
  const bytes = await readBlobDag(cas, parseCasRef(ref), 'public')
  if (bytes === null) throw new Error('test blob missing')
  return decodeUtf8(bytes)
}

describe('canonical WASI process derivations', () => {
  it('refuses a wasi-proc-v1 record: it cannot be stored, and one stored raw is refused before any runner', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const current = await descriptor(cas)
    await expect(putDerivationNode(cas, { ...current, profile: 'wasi-proc-v1' } as unknown as typeof current))
      .rejects.toThrow('DRV_PROFILE_INVALID:wasi-proc-v1')
    // The canonical v2 node's bytes with its profile spelled v1 (same length, still canonical CBOR)
    const stored = await putDerivationNode(cas, current)
    const node = (await cas.get(stored.hash))!
    const at = Buffer.from(node.bytes).indexOf(Buffer.from('wasi-proc-v2'))
    expect(at).toBeGreaterThan(0)
    const bytes = Uint8Array.from(node.bytes)
    bytes.set(new TextEncoder().encode('wasi-proc-v1'), at)
    expect(() => decodeDerivationNode(bytes, node.links)).toThrow('DRV_PROFILE_INVALID:wasi-proc-v1')
    const legacy = await cas.put(bytes, node.links, 'public')
    const before = cas.listKnownHashes('public').slice().sort()
    // Not even a runner supplied under the v1 name is reached
    await expect(evaluateDerivation({ cas, drvRefOrHash: legacy, runners: { 'wasi-proc-v1': { '*': runner } } as unknown as typeof runners }))
      .rejects.toThrow('DRV_PROFILE_INVALID:wasi-proc-v1')
    expect(cas.listKnownHashes('public').slice().sort()).toEqual(before)
  })

  it('pins argv/env/stdin/files and captures stdout/stderr/files/usage even for a nonzero exit', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const initial = await putTreeDag(cas, Object.fromEntries([['keep.txt', 'kept'], ['__proto__', 'ordinary file']]), 'public')
    const stdin = await putBlobDag(cas, utf8('input bytes'), 'public')
    const drv = {
      ...await descriptor(cas, buildInvocationWasiProcWasm(7)),
      inputs: [{ name: 'files', ref: initial.ref }, { name: 'stdin', ref: casRef(stdin.hash) }],
      params: { ...params, env: Object.fromEntries([['B', '2'], ['__proto__', 'p'], ['A', '1']]) },
    }
    const evaluated = await evaluate(cas, drv)
    const result = await readWasiProcessResultNode(cas, evaluated.outputRef)
    expect(result.exitCode).toBe(7)
    expect(await blobText(cas, result.stdoutRef)).toBe('tool\0--arg\0A=1\0B=2\0__proto__=p\0input bytes')
    expect(await blobText(cas, result.stderrRef)).toBe('tool\0--arg\0')
    const filesNode = await cas.get(parseCasRef(result.filesRef), 'public')
    const files = decodeTreeNode(filesNode!.bytes).entries
    expect(Object.keys(files).sort()).toEqual(['__proto__', 'keep.txt', 'out.txt'])
    expect(await blobText(cas, files.__proto__!)).toBe('ordinary file')
    expect(await blobText(cas, files['keep.txt']!)).toBe('kept')
    expect(await blobText(cas, files['out.txt']!)).toBe('input bytes')
    expect(result.usage.wasmOps).toBeGreaterThan(0)
    expect(result.usage.casBytes).toBeGreaterThan(0)
    expect(result.committedPageRoots).toEqual({})
    expect(await verifyDerivationOutput({ cas, drvRefOrHash: evaluated.drvRef, expectedOutputRef: evaluated.outputRef, runners })).toMatchObject({ valid: true })
    expect(await verifyDerivationOutput({ cas, drvRefOrHash: evaluated.drvRef, expectedOutputRef: initial.ref, runners })).toMatchObject({ valid: false })
  })

  it('preserves clock/RNG/page roots across cold replay with an undersized caller cache', async () => {
    const store = new MemoryBytesStore()
    const warm = new ContentAddressedStore({ store })
    const pageFile = new MerklePageFile({ dbRoot: null, cas: warm, partition: 'public', pageSize: 4096,
      onMissingCas: hash => { throw new Error(`missing ${hash}`) } })
    pageFile.writeFrom(0, utf8('kept'))
    const pageRoot = pageFile.commit()
    await warm.looseSettled
    const drv = { ...await descriptor(warm, buildTestWasiProcWasm({ pageSlot: 0 })),
      inputs: [{ name: 'pages', ref: casRef(pageRoot) }], params: { ...params, pageRoots: ['pages'] } }
    const first = await evaluate(warm, drv)
    const cold = new ContentAddressedStore({ store, maxCacheEntries: 1, maxCacheBytes: 1 })
    const second = await evaluateDerivation({ cas: cold, drvRefOrHash: first.drvRef, runners })
    expect(second.outputHash).toBe(first.outputHash)
    const result = await readWasiProcessResultNode(warm, first.outputRef)
    const stdout = await readBlobDag(warm, parseCasRef(result.stdoutRef), 'public')
    expect(new DataView(stdout!.buffer, stdout!.byteOffset).getBigUint64(0, true)).toBe(BigInt(params.authorTimestampMs) * 1_000_000n)
    expect(result.usage.pageWrites).toBeGreaterThan(0)
    const after = new MerklePageFile({ dbRoot: parseCasRef(result.committedPageRoots['1']!), cas: warm, partition: 'public', pageSize: 4096,
      onMissingCas: hash => { throw new Error(`missing ${hash}`) } })
    const preserved = new Uint8Array(4)
    expect(after.readInto(0, preserved)).toBe(true)
    expect(decodeUtf8(preserved)).toBe('kept')
    const changed = await evaluate(warm, { ...drv, params: { ...drv.params, intentId: 'another-invocation' } })
    expect(changed.outputHash).not.toBe(first.outputHash)
  })

  it.each(['trap', 'loop'] as const)('publishes no guest page writes when execution ends in a %s', async afterCommit => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const drv = await descriptor(cas, buildTestWasiProcWasm({ afterCommit }))
    const stored = await putDerivationNode(cas, drv, 'public')
    const before = [...await store.keys('')].sort()
    await expect(evaluateDerivation({ cas, drvRefOrHash: stored.ref, runners })).rejects.toThrow(afterCommit === 'loop' ? 'WASI_FUEL_EXHAUSTED' : 'unreachable')
    expect([...await store.keys('')].sort()).toEqual(before)
  })

  it('rejects unknown/missing parameters, runtime overrides and unbound inputs before execution', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const drv = await descriptor(cas)
    for (const invalid of [
      { ...params, maxWallMs: 1 }, { ...params, metering: 'none' }, { ...params, jetRegistry: {} },
      { ...params, args: undefined }, { ...params, intentId: '' }, { ...params, authorTimestampMs: -1 },
      { ...params, args: ['has\0nul'] }, { ...params, pageRoots: ['missing'] },
    ]) await expect(runner({ ...drv, params: invalid }, {}, cas, 'public')).rejects.toThrow(/WASI_PROCESS_(PARAMS|INPUTS)_INVALID/u)
    for (const env of [{ 'bad=key': 'value' }, { K: 'bad\0value' }]) {
      await expect(runner({ ...drv, params: { ...params, env } }, {}, cas, 'public')).rejects.toThrow('WASI_PROCESS_ENV_INVALID')
    }
    await expect(runner({ ...drv, inputs: [{ name: 'stdin', ref: drv.fn }] }, { stdin: casRef('a'.repeat(64)) }, cas, 'public'))
      .rejects.toThrow('WASI_PROCESS_INPUT_BINDING_INVALID')
    await expect(runner({ ...drv, inputs: [{ name: 'unused', ref: drv.fn }] }, { unused: drv.fn }, cas, 'public'))
      .rejects.toThrow('WASI_PROCESS_INPUTS_INVALID')
    await expect(runner({ ...drv, profile: 'wasi-cas-v1' }, {}, cas, 'public')).rejects.toThrow('WASI_PROCESS_PROFILE_INVALID')
  })

  it('bounds hydrated inputs before allocating a large blob and rejects missing inputs', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const drv = await descriptor(cas)
    const large = await putBlobDag(cas, new Uint8Array(65_536), 'public')
    const bounded = { ...drv, inputs: [{ name: 'stdin', ref: casRef(large.hash) }], limits: { ...drv.limits, maxMemoryBytes: 65_536 } }
    await expect(runner(bounded, derivationInputRefs(bounded), cas, 'public')).rejects.toThrow('WASI_PROCESS_INPUT_LIMIT')
    const missing = { ...drv, inputs: [{ name: 'stdin', ref: casRef('a'.repeat(64)) }] }
    await expect(runner(missing, derivationInputRefs(missing), cas, 'public')).rejects.toThrow('WASI_PROCESS_INPUT_MISSING:stdin')
  })

  it('requires canonical result metadata and exact retention links', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const evaluated = await evaluate(cas, await descriptor(cas))
    const stored = await cas.get(evaluated.outputHash, 'public')
    expect(decodeWasiProcessResultNode(stored!.bytes)).toEqual(await readWasiProcessResultNode(cas, evaluated.outputRef))
    const unlinked = await cas.put(stored!.bytes, [], 'public')
    await expect(readWasiProcessResultNode(cas, unlinked)).rejects.toThrow('WASI_PROCESS_RESULT_LINKS_INVALID')
    expect(() => decodeWasiProcessResultNode(utf8('{}'))).toThrow()
  })

  it('refuses oversized final tree metadata from a real guest before publishing any output nodes', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const wasm = buildManyFilesWasiProcWasm()
    expect(WebAssembly.validate(wasm as BufferSource)).toBe(true)
    const drv = { ...await descriptor(cas, wasm), limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 10_000_000 } }
    const before = cas.listKnownHashes('public').slice().sort()
    await expect(runner(drv, {}, cas, 'public')).rejects.toMatchObject({
      name: 'WasiProcessRejectedError', rejection: 'wasi:output_limit', message: 'WASI_PROCESS_OUTPUT_TREE_LIMIT',
    })
    expect(cas.listKnownHashes('public').slice().sort()).toEqual(before)
    // At 530 encoded bytes per pathname/reference pair, 7,913 files fit and 7,914 do not.
    // The limit counts actual canonical metadata rather than rejecting useful small files by count.
    const largest = { ...await descriptor(cas, buildManyFilesWasiProcWasm(7913)), limits: drv.limits }
    const accepted = await readWasiProcessResultNode(cas, await runner(largest, {}, cas, 'public'))
    const tree = (await cas.get(parseCasRef(accepted.filesRef), 'public'))!
    expect(tree.bytes.byteLength).toBeLessThanOrEqual(DEFAULT_CAS_MAX_CHUNK_BYTES)
    expect(Object.keys(decodeTreeNode(tree.bytes).entries)).toHaveLength(7913)
    const next = { ...await descriptor(cas, buildManyFilesWasiProcWasm(7914)), limits: drv.limits }
    await expect(runner(next, {}, cas, 'public')).rejects.toMatchObject({
      rejection: 'wasi:output_limit', message: 'WASI_PROCESS_OUTPUT_TREE_LIMIT',
    })
  })

  it('keeps a device-local CAS ceiling below the profile bound as a host interruption', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), maxChunkBytes: 2048 })
    const drv = await descriptor(cas, buildManyFilesWasiProcWasm(4))
    const before = cas.listKnownHashes('public').slice().sort()
    const execution = runner(drv, {}, cas, 'public')
    await expect(execution).rejects.toThrow('CAS_CHUNK_TOO_LARGE')
    await expect(execution).rejects.not.toHaveProperty('rejection')
    expect(cas.listKnownHashes('public').slice().sort()).toEqual(before)
  })

  it('bounds distinct blob links in a files tree before publishing and cold-reads the accepted boundary', async () => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const acceptedDrv = { ...await descriptor(cas, buildManyFilesWasiProcWasm(7500, true)),
      limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 10_000_000 } }
    const accepted = await runner(acceptedDrv, {}, cas, 'public')
    const cold = new ContentAddressedStore({ store, maxCacheEntries: 1, maxCacheBytes: 1 })
    const result = await readWasiProcessResultNode(cold, accepted)
    const files = await cold.get(parseCasRef(result.filesRef), 'public')
    expect(files!.links).toHaveLength(7500)
    expect(Object.keys(decodeTreeNode(files!.bytes).entries)).toHaveLength(7500)
    const refused = { ...await descriptor(cas, buildManyFilesWasiProcWasm(7913, true)), limits: acceptedDrv.limits }
    const before = new Set(await store.keys(''))
    await expect(runner(refused, {}, cas, 'public')).rejects.toMatchObject({ rejection: 'wasi:output_limit' })
    expect((await store.keys('')).filter(key => !before.has(key))).toEqual([])
  }, 30_000)

  it('refuses input trees whose files are not retained by their explicit links', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const drv = await descriptor(cas)
    const tree = await putTreeDag(cas, { 'input.txt': 'bytes' }, 'public')
    const stored = await cas.get(tree.hash, 'public')
    const unlinked = await cas.put(stored!.bytes, [], 'public')
    const input = { ...drv, inputs: [{ name: 'files', ref: casRef(unlinked) }] }
    await expect(runner(input, derivationInputRefs(input), cas, 'public')).rejects.toThrow('WASI_PROCESS_FILES_TREE_INVALID')
  })

  it('reuses bounded trusted compiled modules while running fresh instances with exact cold-run outputs and usage', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const cached = createWasiProcessRunner()
    const localRunners = { 'wasi-proc-v2': { '*': cached } }
    const drv = await descriptor(cas, buildInvocationWasiProcWasm())
    const stored = await putDerivationNode(cas, drv, 'public')
    const compile = vi.spyOn(WebAssembly, 'compile')
    try {
      const first = await evaluateDerivation({ cas, drvRefOrHash: stored.ref, runners: localRunners })
      const second = await evaluateDerivation({ cas, drvRefOrHash: stored.ref, runners: localRunners })
      expect(second.outputHash).toBe(first.outputHash)
      expect(compile).toHaveBeenCalledTimes(1)
      const cold = await evaluateDerivation({ cas, drvRefOrHash: stored.ref, runners: { 'wasi-proc-v2': { '*': createWasiProcessRunner() } } })
      expect(cold.outputHash).toBe(first.outputHash)
      const differentArgs = await putDerivationNode(cas, { ...drv, params: { ...params, args: ['new-instance'] } }, 'public')
      const changed = await evaluateDerivation({ cas, drvRefOrHash: differentArgs.ref, runners: localRunners })
      expect(await blobText(cas, (await readWasiProcessResultNode(cas, changed.outputRef)).stderrRef)).toBe('new-instance\0')
      expect(compile).toHaveBeenCalledTimes(2)
      const beforeLimitChange = compile.mock.calls.length
      const otherLimit = await putDerivationNode(cas, { ...drv, limits: { ...drv.limits, maxMemoryBytes: 2 * 1024 * 1024 } }, 'public')
      await evaluateDerivation({ cas, drvRefOrHash: otherLimit.ref, runners: localRunners })
      expect(compile.mock.calls.length).toBe(beforeLimitChange + 1)
      // The factory retains at most eight entries, not every program ever executed.
      for (let exitCode = 1; exitCode <= 9; exitCode++) {
        const distinct = await putDerivationNode(cas, await descriptor(cas, buildInvocationWasiProcWasm(exitCode)), 'public')
        await evaluateDerivation({ cas, drvRefOrHash: distinct.ref, runners: localRunners })
      }
      const beforeEvicted = compile.mock.calls.length
      const replay = await evaluateDerivation({ cas, drvRefOrHash: stored.ref, runners: localRunners })
      expect(replay.outputHash).toBe(first.outputHash)
      expect(compile.mock.calls.length).toBe(beforeEvicted + 1)
    } finally { compile.mockRestore() }
  })
})
