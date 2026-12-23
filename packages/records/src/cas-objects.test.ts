import { describe, expect, it } from 'vitest'
import { Buffer } from 'node:buffer'
import {
  casRef,
  computeBlobDagHash,
  ContentAddressedStore,
  decodeDerivationNode,
  derivationInput,
  derivationInputRefs,
  decodeEncBlobManifest,
  decodePackageNode,
  decodeTreeNode,
  encodeEncBlobManifest,
  MemoryBytesStore,
  parseCasRef,
  putBlobDag,
  putDerivationNode,
  putPackageDag,
  putTreeDag,
  readBlobDag,
  readBlobDagSync,
  resolvePackageRelativePath,
  statBlobDag,
  streamBlobDag,
} from './index.js'

describe('Unified CAS Merkle-DAG objects', () => {
  it('round-trips the WASI process profile, prototype-named files and invocation environment keys', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const names = ['__proto__', 'constructor', 'toString']
    const tree = await putTreeDag(cas, Object.fromEntries(names.map(name => [name, `file:${name}`])))
    const decodedTree = decodeTreeNode((await cas.get(tree.hash))!.bytes)
    expect(Object.getPrototypeOf(decodedTree.entries)).toBe(Object.prototype)
    expect(Object.keys(decodedTree.entries).sort()).toEqual(names)
    for (const name of names) {
      expect(Object.hasOwn(tree.tree.entries, name)).toBe(true)
      expect(new TextDecoder().decode((await readBlobDag(cas, parseCasRef(decodedTree.entries[name]!)))!)).toBe(`file:${name}`)
    }
    const params = {
      args: ['process'],
      env: Object.fromEntries(names.map(name => [name, `env:${name}`])),
      intentId: 'process-input',
      authorTimestampMs: 0,
      pageRoots: [],
    }
    const program = await putBlobDag(cas, Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0))
    const stored = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2', profile: 'wasi-proc-v2', fn: casRef(program.hash),
      inputs: [{ name: 'files', ref: tree.ref }], params,
      limits: { maxFuel: 1000, maxMemoryBytes: 65_536 }, verifiable: true,
    })
    const decoded = decodeDerivationNode((await cas.get(stored.hash))!.bytes)
    expect(decoded.profile).toBe('wasi-proc-v2')
    expect(decoded.params).toEqual(params)
    expect(Object.getPrototypeOf(decoded.params.env)).toBe(Object.prototype)
    expect(Object.hasOwn(decoded.params.env as object, '__proto__')).toBe(true)
    expect((await cas.reachable([stored.hash])).has(tree.hash)).toBe(true)

    const namedInputs = derivationInputRefs({
      ...decoded,
      profile: 'quickjs-inline',
      inputs: names.map(name => ({ name, ref: tree.ref })),
    })
    expect(Object.keys(namedInputs)).toEqual(names)
    expect(Object.hasOwn(namedInputs, '__proto__')).toBe(true)
    expect(namedInputs.__proto__).toBe(tree.ref)
  })

  it('keeps a package file and an environment variable called __proto__', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const named = (value: string) => Object.fromEntries([['__proto__', value], ['constructor', value]])
    const pkg = await putPackageDag(cas, { name: 'p', version: '1', runtime: 'esm-quickjs', files: { ...named('text'), 'index.js': 'export default 1' }, exports: { '.': 'index.js' }, builtins: [],
      tool: { bin: named('index.js'), env: named('v') } })
    const node = decodePackageNode((await cas.get(pkg.hash))!.bytes)
    expect(Object.keys(node.files).sort()).toEqual(['__proto__', 'constructor', 'index.js'])
    expect([node.tool!.env, node.tool!.bin].map(v => JSON.stringify(v))).toEqual([JSON.stringify(named('v')), JSON.stringify(named('index.js'))])
  })

  it('refuses a wasi-proc-v1 derivation node at encode and at decode, DRV_PROFILE_INVALID', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const program = await putBlobDag(cas, Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0))
    const node = { format: 'chronolog-drv/v2', profile: 'wasi-proc-v2', fn: casRef(program.hash), inputs: [], params: {},
      limits: { maxFuel: 1000, maxMemoryBytes: 65_536 }, verifiable: true } as const
    const refused = await putDerivationNode(cas, { ...node, profile: 'wasi-proc-v1' } as unknown as typeof node).then(() => null, (e: unknown) => e)
    expect(String(refused)).toContain('DRV_PROFILE_INVALID:wasi-proc-v1')
    // The same canonical bytes with the profile spelled v1 (same length, so still canonical CBOR)
    const stored = await putDerivationNode(cas, node)
    const bytes = (await cas.get(stored.hash))!.bytes
    const v2 = new TextEncoder().encode('wasi-proc-v2')
    const at = Buffer.from(bytes).indexOf(Buffer.from(v2))
    expect(at).toBeGreaterThan(0)
    const v1 = Uint8Array.from(bytes)
    v1.set(new TextEncoder().encode('wasi-proc-v1'), at)
    expect(() => decodeDerivationNode(v1)).toThrow('DRV_PROFILE_INVALID:wasi-proc-v1')
  })

  it('pins portable tool schemas without changing the hash of packages that omit them', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const base = {
      runtime: 'wasi-proc-v3' as const, files: { 'bin/run.wasm': Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0) },
      tool: { bin: { run: 'bin/run.wasm' } },
    }
    const schema = { format: 'chronolog-tool/v1', input: { type: 'number', minimum: 0.5 }, examples: [null, false, 1] }
    const put = (value: typeof schema) => putPackageDag(cas, { ...base, tool: { ...base.tool, schema: value } })
    const stored = await put(schema)
    expect(decodePackageNode((await cas.get(stored.hash))!.bytes).tool?.schema).toEqual(schema)
    expect((await put({ examples: schema.examples, input: schema.input, format: schema.format })).hash).toBe(stored.hash)
    expect((await putPackageDag(cas, base)).hash).not.toBe(stored.hash)
    await expect(put({ ...schema, examples: [NaN] })).rejects.toThrow('PKG_TOOL_SCHEMA_INVALID')
    await expect(put({ ...schema, examples: [Infinity] })).rejects.toThrow('PKG_TOOL_SCHEMA_INVALID')
  })

  it('pins per-program limits in the package and refuses limits a run could not apply', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const base = {
      runtime: 'wasi-proc-v3' as const, files: { 'bin/cc.wasm': Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0) },
      tool: { bin: { cc: 'bin/cc.wasm' } },
    }
    const put = (limits: Record<string, unknown>) =>
      putPackageDag(cas, { ...base, tool: { ...base.tool, limits: limits } })
    const limits = { maxMemoryBytes: 2 ** 32, maxFuel: 20_000_000_000 }
    const stored = await put(limits)
    expect(decodePackageNode((await cas.get(stored.hash))!.bytes).tool?.limits).toEqual(limits)
    // The limits are part of the package's content: other limits, another package.
    expect((await put({ maxFuel: limits.maxFuel, maxMemoryBytes: limits.maxMemoryBytes })).hash).toBe(stored.hash)
    expect((await put({ maxFuel: limits.maxFuel })).hash).not.toBe(stored.hash)
    expect((await putPackageDag(cas, base)).hash).not.toBe(stored.hash)
    for (const bad of [{}, { maxMemoryBytes: 65_536 + 1 }, { maxMemoryBytes: 0 }, { maxMemoryBytes: 2 ** 32 + 65_536 }, { maxFuel: 0 },
      { maxFuel: 1.5 }, { maxFuel: 2 ** 53 }, { maxFuel: 1, stack: 1 }]) {
      await expect(put(bad)).rejects.toThrow('PKG_TOOL_LIMITS_INVALID')
    }
  })

  it('pins builds in the package by build key, as lazy refs that are not links, and refuses a key that is not one', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const base = {
      runtime: 'wasi-proc-v3' as const, files: { 'bin/cc.wasm': Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0) },
      tool: { bin: { cc: 'bin/cc.wasm' } },
    }
    // A build this store does not hold: storing the package does not need it.
    const build = casRef(computeBlobDagHash(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0, 0)))
    const key = 'a'.repeat(64)
    const stored = await putPackageDag(cas, { ...base, tool: { ...base.tool, builds: { [key]: build } } })
    const node = (await cas.get(stored.hash))!
    expect(decodePackageNode(node.bytes).tool?.builds).toEqual({ [key]: build })
    // Lazy: the build is not a link, so the package's closure leaves it out.
    expect(node.links).not.toContain(parseCasRef(build))
    // The builds are part of the package's content: without them, another package.
    expect((await putPackageDag(cas, base)).hash).not.toBe(stored.hash)
    for (const bad of ['A'.repeat(64), 'a'.repeat(63), 'cc']) {
      await expect(putPackageDag(cas, { ...base, tool: { ...base.tool, builds: { [bad]: build } } })).rejects.toThrow('PKG_TOOL_BUILD_KEY_INVALID')
    }
  })

  it('stores, stats, reads, and streams small and multi-chunk chronolog-blob/v1 DAGs', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

    const small = new TextEncoder().encode('hello chronolog cas')
    const smallStored = await putBlobDag(cas, small, 'public')
    expect(smallStored.hash).toBe(computeBlobDagHash(small))
    expect(await statBlobDag(cas, smallStored.hash, 'public')).toEqual({
      hash: smallStored.hash,
      bytes: small.byteLength,
      chunked: false,
    })
    expect(await readBlobDag(cas, smallStored.hash, 'public')).toEqual(small)

    // 200 KiB (> 3 chunks of 64 KiB)
    const large = new Uint8Array(200_000).map((_, i) => (i * 17 + 3) & 0xff)
    const largeStored = await putBlobDag(cas, large, 'public')
    expect(largeStored.hash).toBe(computeBlobDagHash(large))
    expect(await statBlobDag(cas, largeStored.hash, 'public')).toEqual({
      hash: largeStored.hash,
      bytes: large.byteLength,
      chunked: true,
    })
    expect(await readBlobDag(cas, largeStored.hash, 'public')).toEqual(large)
    expect(readBlobDagSync(cas, largeStored.hash, 'public', h => { throw new Error(`missing:${h}`) })).toEqual(large)

    const streamed: Uint8Array[] = []
    for await (const chunk of streamBlobDag(cas, largeStored.hash, 'public')) streamed.push(chunk)
    expect(streamed.length).toBe(4)
    expect(streamed.reduce((a, b) => a + b.byteLength, 0)).toBe(large.byteLength)
  })

  it('encodes chronolog-pkg/v1 with transitive links for files+deps; provenance lives outside the package', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const dep = await putPackageDag(cas, {
      name: 'helper-lib',
      version: '1.0.0',
      files: { 'index.js': 'export const double = x => x * 2;' },
      builtins: [],
    })
    const srcTree = await putTreeDag(cas, { 'src/index.ts': 'export const x: number = 1;' })
    const drv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: dep.ref,
      inputs: [{ name: 'src', ref: srcTree.ref }],
      params: { mode: 'prod' },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 100_000 },
      verifiable: true,
    })

    const appPkg = await putPackageDag(cas, {
      name: '@app/demo',
      version: '2.0.0',
      files: {
        'index.js': 'import { double } from "helper-lib"; export default { double };',
        'sub/util.js': 'export const ok = true;',
      },
      exports: { '.': 'index.js', './util': 'sub/util.js' },
      dependencies: { 'helper-lib': dep.ref },
      builtins: ['chronolog:crypto'],
    })

    const rawNode = await cas.get(appPkg.hash, 'public')
    expect(rawNode).not.toBeNull()
    const decoded = decodePackageNode(rawNode!.bytes)
    expect(decoded.name).toBe('@app/demo')
    expect(decoded.builtins).toEqual(['chronolog:crypto'])

    // Reachable executable subgraph includes files + dependency pkg + dependency files, NOT derivation/source tree!
    const reachable = await cas.reachable([appPkg.hash])
    expect(reachable.has(appPkg.hash)).toBe(true)
    expect(reachable.has(dep.hash)).toBe(true)
    expect(reachable.has(parseCasRef(dep.manifest.files['index.js']!))).toBe(true)
    expect(reachable.has(drv.hash)).toBe(false)
    expect(reachable.has(srcTree.hash)).toBe(false)

    // collectSubgraph collects the full executable package DAG in one call
    const sub = await cas.collectSubgraph([appPkg.hash], { allowedPartition: 'public' })
    expect(sub.map(n => n.hash).sort()).toEqual([...reachable].sort())

    // Derivation and tree roundtrip cleanly
    const drvNode = await cas.get(drv.hash, 'public')
    expect(derivationInput(decodeDerivationNode(drvNode!.bytes), 'src')).toBe(srcTree.ref)
    expect(reachable.has(drv.hash)).toBe(false)
    const treeNode = await cas.get(srcTree.hash, 'public')
    expect(Object.keys(decodeTreeNode(treeNode!.bytes).entries)).toEqual(['src/index.ts'])

    // Relative path resolution guards against path escape
    expect(resolvePackageRelativePath('sub/util.js', '../index.js')).toBe('index.js')
    expect(() => resolvePackageRelativePath('index.js', '../escape.js')).toThrow('PACKAGE_PATH_ESCAPE')
  })

  it('encodes chronolog-enc-blob/v1 manifests and honors pin/unpin + deleteNodes during GC', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const c1 = await cas.put(new Uint8Array([1, 2, 3]), [], 'public')
    const c2 = await cas.put(new Uint8Array([4, 5, 6]), [], 'public')
    const enc = encodeEncBlobManifest({
      format: 'chronolog-enc-blob/v1',
      applicationId: 'aa'.repeat(32),
      epoch: 0,
      bytes: 6,
      mediaType: 'application/octet-stream',
      chunks: [
        { hash: c1, bytes: 3, plainBytes: 3 },
        { hash: c2, bytes: 3, plainBytes: 3 },
      ],
    })
    const root = await cas.put(enc.bytes, enc.links, 'public')
    const decoded = decodeEncBlobManifest((await cas.get(root, 'public'))!.bytes)
    expect(decoded.chunks.map(c => c.hash)).toEqual([c1, c2])

    // Pin root -> GC with empty roots still keeps root + both chunks!
    await cas.pin(root)
    const gc1 = await cas.collectGarbage([])
    expect(gc1.kept).toBe(3)
    expect(gc1.deleted).toBe(0)
    expect(casRef(root)).toBe(`cas:sha256-${root}`)

    // Unpin -> deleteNodes removes them cleanly
    await cas.unpin(root)
    const deleted = await cas.deleteNodes([root, c1, c2], 'public')
    expect(deleted).toBe(3)
    expect(await cas.get(root, 'public')).toBeNull()
  })
})

describe('blob DAG index (per-leaf verification)', () => {
  it('round-trips a multi-level index and rejects tampered, reordered or truncated nodes', async () => {
    const { blobDagIndex, putBlobDag, verifyBlobDagIndex, CAS_BLOB_CHUNK_BYTES, computeCasHash } = await import('./index.js')
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const bytes = new Uint8Array(CAS_BLOB_CHUNK_BYTES * 70 + 5).map((_, i) => i % 253)
    const { hash } = await putBlobDag(cas, bytes, 'public')
    const index = (await blobDagIndex(cas, hash, 'public'))!
    expect(index.nodes).toHaveLength(3) // root + two level-1 nodes (64 + 7 leaves)
    const { leaves, interior } = verifyBlobDagIndex(hash, bytes.length, index.nodes)
    expect(leaves).toEqual(index.leaves)
    expect(interior.map(node => node.hash)[0]).toBe(hash)
    expect(computeCasHash(bytes.subarray(0, CAS_BLOB_CHUNK_BYTES))).toBe(leaves[0]!.hash)
    const tampered = index.nodes.map(node => node.slice()); const last = tampered[2]!; last[last.length - 1] = last[last.length - 1]! ^ 1
    expect(() => verifyBlobDagIndex(hash, bytes.length, tampered)).toThrow('CAS_BLOB_INDEX_INVALID')
    expect(() => verifyBlobDagIndex(hash, bytes.length, [index.nodes[0]!, index.nodes[2]!, index.nodes[1]!])).toThrow('CAS_BLOB_INDEX_INVALID')
    expect(() => verifyBlobDagIndex(hash, bytes.length, index.nodes.slice(0, 2))).toThrow('CAS_BLOB_INDEX_INVALID')
    expect(() => verifyBlobDagIndex(hash, bytes.length + 1, index.nodes)).toThrow('CAS_BLOB_INDEX_INVALID')
    const small = await putBlobDag(cas, bytes.subarray(0, 10), 'public')
    expect(verifyBlobDagIndex(small.hash, 10, []).leaves).toEqual([{ hash: small.hash, bytes: 10 }])
    expect(() => verifyBlobDagIndex(small.hash, 10, [index.nodes[0]!])).toThrow('CAS_BLOB_INDEX_INVALID')
  })
})

describe('derivation params codec', () => {
  it('never reads an object as a number: an object whose only key is $f round-trips and differs from the float', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const program = await putBlobDag(cas, Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0))
    const put = (params: Record<string, unknown>) => putDerivationNode(cas, {
      format: 'chronolog-drv/v2', profile: 'wasi-proc-v2', fn: casRef(program.hash), inputs: [], params,
      limits: { maxFuel: 1000, maxMemoryBytes: 65_536 }, verifiable: true,
    })
    const asObject = await put({ v: { $f: '1.5' } })
    const asNumber = await put({ v: 1.5 })
    // These were one node: the object {"$f":"1.5"} encoded as, and decoded to, the number 1.5
    expect(asObject.hash).not.toBe(asNumber.hash)
    expect(decodeDerivationNode((await cas.get(asObject.hash))!.bytes).params).toEqual({ v: { $f: '1.5' } })
    expect(decodeDerivationNode((await cas.get(asNumber.hash))!.bytes).params).toEqual({ v: 1.5 })
    for (const params of [{ v: { $f: 2 } }, { v: { $f: { $f: 0.25 } } }, { v: { $f: 'x', w: 1 } }]) {
      expect(decodeDerivationNode((await cas.get((await put(params)).hash))!.bytes).params).toEqual(params)
    }
  })
})
