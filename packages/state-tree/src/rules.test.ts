/** Rules at the border of the module, each with the smallest case that would break it. */
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { check as checkAlone } from './check.js'
import { changes, check, checkWhole, type Edit, keyOf, Tree, treeNodes } from './index.js'
import { type CheckExports, lazily, TreeModule } from './module.js'
import { TREE_CHECK_WASM_BASE64 } from './tree-check-wasm.js'
import { Bytes, type Path } from './value.js'

type Building = CheckExports & { build(size: number): number }

describe('rules', () => {
  it('a path of any length arrives whole, and one deeper than a state leads nowhere', () => {
    const tree = Tree.of({ a: 1 })
    // 65,536 would be 0 in two bytes
    for (const steps of [257, 65_535, 65_536, 65_537]) {
      const path = Array.from({ length: steps }, () => 'a')
      for (const read of [check, checkAlone]) expect(read(tree.root, path, tree.prove(['a']))).toEqual({ found: false })
      expect(tree.get(path)).toEqual({ found: false })
      expect(() => tree.with([{ path, value: null }])).toThrow('STATE_TREE_EDIT')
    }
    tree.release()
  })

  it('a call with bytes that nobody reads does nothing', () => {
    const module = whole()
    const list = build(module, [1])
    const nodes = module.run(e => e.nodes())
    const call = (args: Bytes, run: (e: Building, size: number) => number) => () => module.call(args, run)
    expect(call(new Bytes().path([0]).byte(0), (e, size) => e.get(list, size))).toThrow('nobody reads')
    expect(call(new Bytes().path([0]).byte(0).byte(0), (e, size) => e.get(list, size))).toThrow('nobody reads')
    expect(call(new Bytes().byte(1), (e, size) => e.get(list, size))).toThrow('ends too early')
    expect(call(new Bytes().byte(0).byte(1).byte(1), (e, size) => e.build(size))).toThrow('STATE_TREE_VALUE')
    expect(module.run(e => e.nodes())).toBe(nodes)
  })

  it('a state 256 steps deep is built, changed, proven and checked', () => {
    let deep: unknown = 1
    for (let i = 0; i < 256; i++) deep = i % 2 ? { a: deep } : [deep]
    const path: Path = Array.from({ length: 256 }, (_, i) => (i % 2 ? 0 : 'a'))
    const edits: Edit[] = [{ path, value: 'x'.repeat(5000) }]
    for (const own of [undefined, [keyOf(new Uint8Array(32))]]) {
      const tree = Tree.of(deep, own)
      const proof = tree.prove(path)
      for (const read of [check, checkAlone]) expect(read(tree.root, path, proof)).toMatchObject({ found: 'value', value: 1 })
      const keys = own && tree.keysFor(edits)
      const witness = tree.record(t => { (t.with(edits) as Tree).release() })
      const judge = Tree.open(tree.root, witness, { maxBytes: witness.length, maxNodes: 2000 }, keys)
      expect(judge.covered(edits)).toBe(true)
      const [after, again] = [judge.with(edits) as Tree, tree.with(edits) as Tree]
      expect(after.root).toEqual(again.root)
      expect(checkWhole(tree.root, [], tree.proveWhole([], deep), deep)).toBe(true)
      for (const t of [tree, judge, after, again]) t.release()
    }
    expect(() => Tree.of([deep])).toThrow('STATE_TREE_VALUE')
    expect(treeNodes()).toBe(0)
  })

  it('a record is not the byte string with the same bytes', () => {
    const bytes = new Uint8Array(64).fill(7)
    const empty = Tree.of({})
    const [record, value] = [empty.with([{ path: ['a'], record: bytes }]) as Tree, empty.with([{ path: ['a'], value: bytes }]) as Tree]
    expect(Buffer.compare(record.root, value.root)).not.toBe(0)
    expect([record, value].map(t => checkWhole(t.root, ['a'], t.prove(['a']), bytes))).toEqual([false, true])
    for (const t of [empty, record, value]) t.release()
  })

  it('a proof made while a witness is recorded does not empty that witness', () => {
    const tree = Tree.of({ a: 1, b: 2 })
    const witness = tree.record(t => { t.get(['a']); t.prove(['b']) })
    expect(check(tree.root, ['a'], witness)).toMatchObject({ found: 'value', value: 1 })
    // Nor does a run that breaks off: its own error comes out, and the next witness has nothing of it
    expect(() => tree.record(t => { t.get(['b']); throw new Error('mine') })).toThrow('mine')
    expect(tree.record(t => { t.get(['a']) })).toEqual(tree.prove(['a']))
    tree.release()
  })

  it('a private witness shows neighbours only with leave', () => {
    const tree = Tree.of({ alice: 1 }, [keyOf(new Uint8Array(32))])
    expect(() => tree.prove(['bob'])).toThrow('STATE_TREE_NEIGHBOUR')
    expect(check(tree.root, ['bob'], tree.prove(['bob'], { neighbours: true }))).toEqual({ found: false })
    expect(check(tree.root, ['alice'], tree.prove(['alice']))).toMatchObject({ value: 1 })
    tree.release()
  })

  it('a value too large for the memory is this device\'s fault, and leaves the other trees as they were', () => {
    // The same module, with room for 4 MB instead of 4 GB
    const module = whole(64)
    const small = build(module, [1, 2, 3])
    const nodes = module.run(e => e.nodes())
    let size = 1000
    for (;; size += 1000) {
      try { module.release(build(module, Array.from({ length: size }, (_, i) => `t${i}`))) } catch (error) { expect((error as Error).message).toMatch(/^STATE_TREE_MEMORY/u); break }
    }
    expect(size).toBeGreaterThan(5000)
    expect([module.lost, module.run(e => e.nodes())]).toEqual([false, nodes])
    expect(module.get(small, [1])).toMatchObject({ value: 2 })
    expect(module.get(build(module, [4]), [0])).toMatchObject({ value: 4 })
  })

  it('a module that broke off is given up, its trees say so by name, and the next use has a new one', () => {
    const host = lazily('tree', TREE_CHECK_WASM_BASE64, m => new TreeModule(m))
    const old = host.load()
    const root = Tree.of([]).root
    const list = Uint8Array.of(0, 4, ...new Uint8Array(8))
    const tree = old.open(root, list, { maxBytes: 100, maxNodes: 10 })
    // There is no such tree
    expect(() => { old.run(e => { e.digest(1_000_000) }) }).toThrow('STATE_TREE_LOST')
    expect(() => old.get(tree, [])).toThrow('STATE_TREE_LOST')
    expect(() => { old.release(tree) }).not.toThrow()
    expect(host.load()).not.toBe(old)
    expect(host.load().check(root, [], list)).toMatchObject({ found: 'list', count: 0 })
  })

  it('what is no value is refused, and does not become an empty map', () => {
    class Mine { a = 1 }
    for (const [a, b] of [[new Date(1), new Date(2)], [new Set([1]), new Set([2])], [new Mine(), new Mine()], [new Uint16Array(1), new Uint16Array(2)]] as const) {
      expect(() => Tree.of({ v: a }), a.constructor.name).toThrow('STATE_TREE_VALUE')
      // Nor may a change from one to the other look like none
      const tree = Tree.of({ v: 1 })
      expect(() => tree.with(changes({ v: a }, { v: b })), a.constructor.name).toThrow('STATE_TREE_VALUE')
      expect(() => tree.next({ v: {} }, { v: b }), a.constructor.name).toThrow('STATE_TREE_VALUE')
      tree.release()
    }
    const bare = Tree.of({ v: Object.assign(Object.create(null) as object, { a: 1 }) })
    expect(checkWhole(bare.root, ['v'], bare.prove(['v']), { a: 1 })).toBe(true)
    bare.release()
  })

  it('a key may begin with U+FEFF, as a value may', () => {
    const tree = Tree.of({ '\ufeffa': '\ufeffb', a: 1 })
    expect(tree.get(['\ufeffa'])).toMatchObject({ value: '\ufeffb' })
    expect(tree.get(['a'])).toMatchObject({ value: 1 })
    tree.release()
  })

  it('works on when the memory passes 2 GB', () => {
    // The module starts with 2 GB that nobody touched, so what it asks for lies above. Its addresses come back as negative numbers there
    const module = whole(65536, 32768)
    const tree = build(module, ['a', { b: 2 }])
    expect(module.run(e => { e.digest(tree); return e.output() })).toBeLessThan(0)
    expect(module.get(tree, [1, 'b'])).toMatchObject({ value: 2 })
  })
})

const whole = (pages = 65536, least = 0): TreeModule<Building> => new TreeModule<Building>(new WebAssembly.Module(withMost(new Uint8Array(readFileSync(new URL('../wasm/tree.wasm', import.meta.url))), pages, least)))
function build(module: TreeModule<Building>, value: unknown): number {
  const args = new Bytes().byte(0)
  args.value(value)
  return module.call(args, (e, size) => e.build(size)) as number
}

/** The module with a greatest size of its memory, and a first one, in pages of 64 KB. */
function withMost(bytes: Uint8Array, pages: number, least = 0): Uint8Array<ArrayBuffer> {
  const leb = (n: number): number[] => (n < 128 ? [n] : [n & 127 | 128, ...leb(n >>> 7)])
  const read = (at: number): [number, number] => { const b = bytes[at]!; if (b < 128) return [b, at + 1]; const [n, end] = read(at + 1); return [b & 127 | n << 7, end] }
  for (let at = 8; ;) {
    const [size, body] = read(at + 1)
    if (bytes[at] === 5) {
      const section = [1, 1, ...leb(Math.max(least, read(body + 2)[0])), ...leb(pages)]
      return Uint8Array.from([...bytes.subarray(0, at), 5, ...leb(section.length), ...section, ...bytes.subarray(body + size)])
    }
    at = body + size
  }
}
