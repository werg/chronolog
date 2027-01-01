/**
 * What a batch header says of the authority, as two roots every member computes for itself: the authority's
 * state at the batch's cut, and which program each topic of the domain runs from there.
 */
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { Tree } from '@chronolog/state-tree'
import { AuthorityTree } from './authority-tree.js'
import { type AuthorityRegisters, beginsUnder, type BindRegister } from './datalog-authority.js'
import { GENESIS_POSITION } from './domain-records.js'
import { REGISTRY_0_22_4, SEQUENCE_REF_0_22_4, SEQUENCE_REGISTRY } from './program-registry.js'

/** `registers` as release 0.22.4 had them: with its standard programs from the start of the log (`AuthorityRegisters.inThisForm`). */
function asOf0224(registers: AuthorityRegisters): AuthorityRegisters {
  const r = registers.clone()
  const begins = [...REGISTRY_0_22_4, ...[...SEQUENCE_REGISTRY].flatMap(([name, entry]) => beginsUnder(registers, name) ? [[name, { ...entry, ref: SEQUENCE_REF_0_22_4 }] as const] : [])]
  for (const [name, entry] of begins) {
    const own = registers.registry.get(name) ?? []
    // The genesis named a builtin so, which came first then too
    if (own[0]?.from !== GENESIS_POSITION) r.registry.set(name, [{ from: GENESIS_POSITION, ...entry }, ...own])
  }
  return r
}

/**
 * The roots of one log's authority. It keeps the tree of the state it was asked for last, and makes that of
 * another from it by what differs: after a fact in a log of 100,000 people a few rows, not all of them.
 */
export class AuthorityRoots {
  #tree: AuthorityTree | null = null
  readonly #roots = new WeakMap<AuthorityRegisters, string>()
  readonly #before = new WeakMap<AuthorityRegisters, AuthorityRegisters>()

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

  /**
   * The registers that `root` is of: these, or these as release 0.22.4 had them. Null if it is of neither: whoever signed it means another state.
   * So what was signed before goes on counting, and nobody has to sign one cut twice.
   */
  signedAs(registers: AuthorityRegisters, root: string): AuthorityRegisters | null {
    if (this.rootOf(registers) === root) return registers
    let before = this.#before.get(registers)
    if (before === undefined) this.#before.set(registers, before = asOf0224(registers))
    return this.rootOf(before) === root ? before : null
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
