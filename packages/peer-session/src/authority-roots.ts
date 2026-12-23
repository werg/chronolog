/**
 * What a batch header says of the authority, as two roots every member computes for itself: the authority's
 * state at the batch's cut, and which program each topic of the domain runs from there.
 */
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { Tree } from '@chronolog/state-tree'
import type { AuthorityRegistersRecord, BindRegister } from './datalog-authority.js'

/** A register's value as the state tree has it: maps and sets by key, nothing for what is undefined. */
function plain(value: unknown): unknown {
  if (value instanceof Map) return new Map([...value as Map<unknown, unknown>].map(([key, v]) => [key, plain(v)]))
  if (value instanceof Set) return new Map([...value as Set<unknown>].map(key => [key, true]))
  if (Array.isArray(value)) return value.map(plain)
  if (value === null || typeof value !== 'object' || value instanceof Uint8Array) return value
  return new Map(Object.entries(value).filter(([, v]) => v !== undefined).map(([key, v]) => [key, plain(v)]))
}

const roots = new WeakMap<object, string>()
function rootOf(of: object, value: () => unknown): string {
  let root = roots.get(of)
  if (root === undefined) {
    const tree = Tree.of(value())
    root = bytesToHex(tree.root)
    tree.release()
    roots.set(of, root)
  }
  return root
}

/** The root of the authority's state: its registers by name. */
export function authorityRoot(registers: { toRecord(): AuthorityRegistersRecord }): string {
  return rootOf(registers, () => plain(registers.toRecord()))
}

/** The root of `domain`'s topics with the program each is bound to. */
export function programsRoot(bindings: ReadonlyMap<string, BindRegister>, domain: string): string {
  const tree = Tree.of(new Map([...bindings.values()].filter(b => b.domain === domain).flatMap(b => b.topics.map(t => [t, hexToBytes(b.programHash)] as const))))
  try { return bytesToHex(tree.root) } finally { tree.release() }
}
