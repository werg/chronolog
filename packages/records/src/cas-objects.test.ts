import { describe, expect, it } from 'vitest'
import {
  casRef,
  computeBlobDagHash,
  ContentAddressedStore,
  decodeDerivationNode,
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
  type CasMissingNodeError,
  resolvePackageRelativePath,
  CAS_BLOB_CHUNK_BYTES,
  PUBLIC_CAS_STORE_PREFIX,
  decodeCasBody,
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
      timeMs: 0,
    }
    const program = await putBlobDag(cas, Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0))
    const stored = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2', profile: 'wasi-proc-v3', fn: casRef(program.hash),
      inputs: [{ name: 'files', ref: tree.ref }], params,
      limits: { maxFuel: 1000, maxMemoryBytes: 65_536 }, verifiable: true,
    })
    const decoded = decodeDerivationNode((await cas.get(stored.hash))!.bytes)
    expect(decoded.profile).toBe('wasi-proc-v3')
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
    for (const bad of ['A'.repeat(64), 'a'.repeat(63), 'cc']) {
      await expect(putPackageDag(cas, { ...base, tool: { ...base.tool, builds: { [bad]: build } } })).rejects.toThrow('PKG_TOOL_BUILD_KEY_INVALID')
    }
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
      epoch: 'e0'.repeat(32),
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

describe('a file that is not held', () => {
  it('names its tree when nothing under its root is here, so one fetch brings it, and only the node it lacks otherwise', async () => {
    const full = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const bytes = new Uint8Array(CAS_BLOB_CHUNK_BYTES * 130).map((_, i) => (i / CAS_BLOB_CHUNK_BYTES) & 255)
    const { hash } = await putBlobDag(full, bytes, 'public')
    const root = (await full.get(hash, 'public'))!, [first, second] = root.links as [string, string]
    const here = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hold = async (id: string) => { const node = (await full.get(id, 'public'))!; await here.put(node.bytes, node.links, 'public') }
    await hold(hash)
    const lacking = async () => readBlobDag(here, hash, 'public').then(() => { throw new Error('read it') }, (error: unknown) => error as CasMissingNodeError)
    expect(await lacking()).toMatchObject({ code: 'CAS_MISSING_NODE', hash: first, treeRoot: hash })
    // With one subtree here whole, the next is all that is asked for
    for (const id of await full.reachable([first])) await hold(id)
    const next = await lacking()
    expect(next.hash).toBe(second)
    expect(next.treeRoot).toBeUndefined()
  })
})

describe('derivation params codec', () => {
  it('never reads an object as a number: an object whose only key is $f round-trips and differs from the float', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const program = await putBlobDag(cas, Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0))
    const put = (params: Record<string, unknown>) => putDerivationNode(cas, {
      format: 'chronolog-drv/v2', profile: 'wasi-proc-v3', fn: casRef(program.hash), inputs: [], params,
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

describe('nodes stored at the same time', () => {
  /** A store that counts its transactions with content, and refuses those with a value it is told to. */
  function counted(refuses: (value: Uint8Array) => boolean = () => false) {
    const store = new MemoryBytesStore(), sizes: number[] = []
    const batch = store.conditionalBatch.bind(store)
    store.conditionalBatch = async (condition, changes, options) => {
      const content = changes.filter(c => c.value !== null && c.key.startsWith(PUBLIC_CAS_STORE_PREFIX))
      if (content.some(c => refuses(c.value!))) throw new Error('REFUSED')
      if (content.length > 0) sizes.push(content.length)
      return batch(condition, changes, options)
    }
    return { store, sizes }
  }
  const chunk = (n: number) => new Uint8Array(CAS_BLOB_CHUNK_BYTES).fill(n)

  it('go in one transaction, and a file of many chunks in few', async () => {
    const { store, sizes } = counted(), cas = new ContentAddressedStore({ store })
    const bytes = new Uint8Array(100 * CAS_BLOB_CHUNK_BYTES)
    for (let i = 0; i < 100; i++) bytes.fill(i + 1, i * CAS_BLOB_CHUNK_BYTES, (i + 1) * CAS_BLOB_CHUNK_BYTES)
    const { hash } = await putBlobDag(cas, bytes, 'public')
    expect(hash).toBe(computeBlobDagHash(bytes))
    // 100 chunks in two windows, the two nodes above them, the root
    expect(sizes).toEqual([64, 36, 2, 1])
    expect(Buffer.compare((await readBlobDag(new ContentAddressedStore({ store }), hash, 'public'))!, bytes)).toBe(0)
  })

  it('are each stored when their own put resolves, and one that is refused fails alone', async () => {
    const { store, sizes } = counted(value => decodeCasBody(value, 1 << 20)[1_000] === 7), cas = new ContentAddressedStore({ store })
    const said = await Promise.allSettled([5, 6, 7, 8].map(async n => {
      const hash = await cas.put(chunk(n), [], 'public')
      return await store.get(`${PUBLIC_CAS_STORE_PREFIX}${hash}`) !== null
    }))
    expect(said.map(s => s.status === 'fulfilled' ? s.value : (s.reason as Error).message)).toEqual([true, true, 'REFUSED', true])
    expect(sizes).toEqual([1, 1, 1])
  })
})
