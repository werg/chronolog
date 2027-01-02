/**
 * What a batch header says of the authority, as two roots every member computes for itself: the authority's
 * state at the batch's cut, and which program each topic of the domain runs from there.
 */
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { Tree } from '@chronolog/state-tree'
import { AuthorityTree } from './authority-tree.js'
import type { AuthorityRegisters, BindRegister } from './authority-registers.js'

/**
 * The roots of one log's authority. It keeps the tree of the state it was asked for last, and makes that of
 * another from it by what differs: after a fact in a log of 100,000 people a few rows, not all of them.
 */
export class AuthorityRoots {
  #tree: AuthorityTree | null = null
  readonly #roots = new WeakMap<AuthorityRegisters, string>()

  /** The tree of these registers. It is good until the next call. */
  treeOf(registers: AuthorityRegisters): AuthorityTree {
    const had = this.#tree
    if (had?.registers === registers) return had
    this.#tree = had === null ? AuthorityTree.of(registers) : had.next(registers)
    had?.release()
    return this.#tree
  }

  rootOf(registers: AuthorityRegisters): string {
    let root = this.#roots.get(registers)
    if (root === undefined) this.#roots.set(registers, root = bytesToHex(this.treeOf(registers).root))
    return root
  }


  close(): void {
    this.#tree?.release()
    this.#tree = null
  }
}

/** The root of the authority's state. Whoever asks for more than one of a log keeps `AuthorityRoots`. */
export function authorityRoot(registers: AuthorityRegisters): string {
  const roots = new AuthorityRoots()
  try { return roots.rootOf(registers) } finally { roots.close() }
}

/** The root of `domain`'s topics with the program each is bound to. */
export function programsRoot(bindings: ReadonlyMap<string, BindRegister>, domain: string): string {
  const tree = Tree.of(new Map([...bindings.values()].filter(b => b.domain === domain).flatMap(b => b.topics.map(t => [t, hexToBytes(b.programHash)] as const))))
  try { return bytesToHex(tree.root) } finally { tree.release() }
}
