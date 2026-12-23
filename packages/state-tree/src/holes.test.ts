/** What the review found on this side of the module: each test says how it should be, and fails today. */
import { readFileSync } from 'node:fs'
import { ANYONE, NEVER } from '@chronolog/authority/model'
import { type AuthorityState, can } from '@chronolog/authority/evaluator'
import { describe, expect, it } from 'vitest'
import { check, checkWhole, Tree } from './index.js'
import { TreeModule } from './module.js'
import { canByPaths, heldRow, targetRow } from './rights.js'
import { Bytes } from './value.js'

describe('holes', () => {
  it('a path of 65,536 steps leads nowhere', () => {
    // The number of steps is written in two bytes, so this one arrives as the empty path, and what is left of the call is not looked at
    const tree = Tree.of({ a: 1 })
    const path = Array.from({ length: 65536 }, () => 'a')
    let found: unknown
    try { found = check(tree.root, path, tree.prove([])).found } catch { found = 'refused' }
    expect(found === false || found === 'refused', `found ${String(found)}`).toBe(true)
  })

  it('an edit at such a path does not replace the whole state', () => {
    // What is left of the call is read as the edit: the low byte of the first step's length says "a value", the rest of it and the step's kind its size,
    // and the step has the value. 33 MB, chosen by whoever chooses the path
    const tree = Tree.of({ a: 1 })
    const others = 65535
    const rest = others * (4 + 1) + 1 + 4 + 1
    let length = 0x0200_0000 - rest
    // size = 2 << 24 | (1 + length) >> 8, and 1 + length ends in the byte 1
    while ((1 + length) % 256 !== 1 || length < 0) length += 1
    const first = new Uint8Array(length)
    const size = 2 * 2 ** 24 + Math.floor((1 + length) / 256)
    const tail = size - length - (others - 1) * 5
    // The last step takes up what is missing: its own length (4), its kind, and before the edit's value 1 byte `1`, 4 of size and 1 of null
    const last = new Uint8Array(tail - 4 - 1 - 6)
    first.set([0x5a, ...[24, 16, 8, 0].map(s => (size - 5) >>> s & 255)])
    const path = [first, ...Array.from({ length: others - 1 }, () => new Uint8Array(0)), last]
    let after: unknown
    try { after = (tree.with([{ path, value: null }]) as Tree).get([]) } catch (error) { after = (error as Error).message }
    expect(after).not.toMatchObject({ found: 'bytes' })
  })

  it('a record and a byte string are not the same whole', () => {
    const bytes = new Uint8Array(64).fill(7)
    const empty = Tree.of({})
    const [record, value] = [empty.with([{ path: ['a'], record: bytes }]) as Tree, empty.with([{ path: ['a'], value: bytes }]) as Tree]
    expect(Buffer.compare(record.root, value.root)).not.toBe(0)
    // Two states that differ, and one answer for both
    expect([record, value].map(t => checkWhole(t.root, ['a'], t.prove(['a']), bytes))).not.toEqual([true, true])
  })

  it('a proof made while a witness is recorded does not empty that witness', () => {
    const tree = Tree.of({ a: 1, b: 2 })
    const witness = tree.record(t => { t.get(['a']); t.prove(['b']) })
    expect(check(tree.root, ['a'], witness)).toMatchObject({ found: 'value', value: 1 })
  })

  it('a value too large for the memory leaves the other trees as they were', () => {
    // The same module, with room for 4 MB instead of 4 GB
    const bytes = new Uint8Array(readFileSync(new URL('../wasm/tree.wasm', import.meta.url)))
    const module = new TreeModule<never>(new WebAssembly.Module(withMost(bytes, 64))) as unknown as TreeModule<{ build(n: number): number } & TreeModule['exports']>
    const build = (value: unknown): number => {
      const args = new Bytes().byte(0)
      args.value(value)
      return module.call(args, (e, size) => e.build(size)) as number
    }
    const small = build([1, 2, 3])
    // One value that is too large, which a fold would refuse; the trap leaves its nodes and the call's bytes where they are
    let size = 1000
    const outgrown = (): boolean => { try { module.exports.release(build(Array.from({ length: size }, (_, i) => `t${i}`))); return false } catch { return true } }
    while (!outgrown()) size += 1000
    expect(() => module.get(small, [1]), 'reading a tree from before').not.toThrow()
    expect(() => build([4]), 'making a small one').not.toThrow()
  })

  it('what is no value is refused, and does not become an empty map', () => {
    // Two states that differ under one root. The sandbox refuses such values in a state today (materializer/src/vm-json-bridge.ts)
    for (const [a, b] of [[new Date(1), new Date(2)], [new Set([1]), new Set([2])]] as const) {
      let same: boolean
      try { same = Buffer.compare(Tree.of({ v: a }).root, Tree.of({ v: b }).root) === 0 } catch { same = false }
      expect(same, a.constructor.name).toBe(false)
    }
  })

  it('a key may begin with U+FEFF, as a value may', () => {
    // A key that is not ASCII is written by the kernel's encoder, whose check for well-formed text drops the mark and then finds another text
    expect(() => Tree.of('\ufeffa')).not.toThrow()
    expect(() => Tree.of({ '\ufeffa': 1 })).not.toThrow()
  })

  it('works on when the memory passes 2 GB', () => {
    // The module starts with 2 GB that nobody touched, so what it asks for lies above. Its addresses come back as negative numbers there
    const bytes = new Uint8Array(readFileSync(new URL('../wasm/tree.wasm', import.meta.url)))
    const module = new TreeModule(new WebAssembly.Module(withMost(bytes, 65536, 32768)))
    const list = Uint8Array.of(4, ...new Uint8Array(8))
    const root = Tree.of([]).root
    expect(() => module.check(root, [], Uint8Array.of(0, ...list))).not.toThrow()
  })

  it('a banned account may do no more by paths than by the kernel', () => {
    const none = (): readonly never[] => []
    const state: AuthorityState = {
      subjectCap: (s, c, t) => (s === ANYONE && c === 'read' && t === 'topic:chat' ? [NEVER] : []),
      subjectCapsOf: s => (s === ANYONE ? [['read', 'topic:chat', NEVER]] : []),
      isBanned: s => s === 'acct:eve',
      isRevoked: () => false, isCut: () => false, isPrivateDomain: () => false,
      accountOf: () => undefined, keyringScopeOf: () => undefined, domainOfTopic: () => undefined, roleCaps: () => undefined,
      devicesOf: none, keyringsOf: none, attestedGroupsOf: none, membersOf: none, groupsOf: none, subjectCapsOn: none, holdersOf: none,
    }
    const tree = Tree.of({ held: { 'acct:eve': heldRow(state, 'acct:eve'), [ANYONE]: heldRow(state, ANYONE) }, target: { 'topic:chat': targetRow(state, 'topic:chat') } })
    const shown = (path: readonly string[]): unknown => { const a = check(tree.root, path, tree.prove(path)); return a.found === 'value' ? a.value : undefined }
    expect(can(state, 'acct:eve', 'read', 'topic:chat', 1)).toBe(false)
    expect(canByPaths(shown, 'acct:eve', 'read', 'topic:chat', 1)).toBe(false)
  })
})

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
