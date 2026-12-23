import { bytesToHex, equalBytes } from '@chronolog/canonical'
import type { MaybePromise } from './domain-fold.js'
import type { SignedFact } from './codec.js'

/** A state that lies as a tree of nodes in the content store: its root, which counts, and where this device finds it. */
export interface TreeState {
  readonly root: Uint8Array
  readonly top: unknown
}

/**
 * The state of a topic of a batch program, in a fold (docs/BATCH_PROGRAMS.md). What commands only
 * added is kept beside the last state and merged when somebody needs the sum: a topic that every
 * payment adds to costs nothing until then. The object stands for the value, as any topic state does:
 * whoever has the same one has the same state.
 */
export class TopicTree {
  /** Null: nothing is in it. Undefined until what was added is merged. */
  #state: TreeState | null | undefined
  #before: TopicTree | null = null
  #added: readonly Uint8Array[] = []
  #merging: Promise<TreeState | null> | null = null
  /** What `with` gave, as long as somebody has what was added: two folds that add the same come to the same object, merged once. */
  readonly #next = new WeakMap<readonly Uint8Array[], TopicTree>()

  constructor(state: TreeState | null) { this.#state = state }

  get merged(): boolean { return this.#state !== undefined }
  /** Its state, once `merged`. */
  get state(): TreeState | null {
    if (this.#state === undefined) throw new Error('TOPIC_ADDS_UNMERGED')
    return this.#state
  }
  get digest(): string | null { return this.state === null ? null : bytesToHex(this.state.root) }

  with(added: readonly Uint8Array[]): TopicTree {
    if (added.length === 0) return this
    const held = this.#next.get(added)
    if (held !== undefined) return held
    const tree = new TopicTree(null)
    tree.#state = undefined
    tree.#before = this
    tree.#added = added
    this.#next.set(added, tree)
    return tree
  }

  /** The state with all that was added, in the order of the log; `merge` puts it in. */
  async merge(merge: (state: TreeState | null, added: readonly Uint8Array[]) => MaybePromise<TreeState | null>): Promise<TreeState | null> {
    if (this.#state !== undefined) return this.#state
    return this.#merging ??= (async () => {
      const added: (readonly Uint8Array[])[] = []
      let from: TopicTree = this
      while (from.#state === undefined) { added.push(from.#added); from = from.#before! }
      this.#state = await merge(from.#state, added.reverse().flat())
      this.#before = null
      this.#added = []
      return this.#state
    })().finally(() => { this.#merging = null })
  }

  /** Whether both are known to be the same: by their roots, or as the same added to the same. */
  same(other: TopicTree): boolean {
    let a: TopicTree = this, b = other
    while (a !== b) {
      if (a.#state !== undefined && b.#state !== undefined) return a.#state === null || b.#state === null ? a.#state === b.#state : equalBytes(a.#state.root, b.#state.root)
      if (a.#state !== undefined || b.#state !== undefined) return false
      const x = a.#added, y = b.#added
      if (x !== y && (x.length !== y.length || x.some((add, i) => !equalBytes(add, y[i]!)))) return false
      a = a.#before!
      b = b.#before!
    }
    return true
  }
}
export const EMPTY_TREE = new TopicTree(null)

/** What follows from a command's bytes alone. */
export interface BatchCommandBound {
  readonly fuel: number
  /** The topics it uses, each once. None for bytes that are no command of the program. */
  readonly uses: readonly { readonly name: string; readonly how: 'read' | 'write' | 'add' }[]
}
export interface BatchCommand {
  readonly fact: SignedFact
  readonly factId: string
  readonly input: Uint8Array
  /** The time that counts. */
  readonly atMs: number
}
/** What came of one command: a refused one may have changed topics too (a fee). */
export interface BatchCommandDone {
  readonly code: string
  readonly stage: string
  readonly fuel: number
  readonly answer: Uint8Array
  /** The topics it wrote, as they are after it. */
  readonly states: readonly (readonly [string, TreeState | null])[]
  readonly adds: readonly (readonly [string, Uint8Array])[]
}

/**
 * A program over several topics at once, called with several commands (`BatchProgram` of the
 * materializer, with its binding and this device's content). It throws only what is a fault of this
 * device or of the program, never a command's outcome.
 */
export interface BatchDomainProgram {
  readonly hash: string
  /** Null for a command to which the program doesn't come to an end. */
  bound(inputs: readonly Uint8Array[]): readonly (BatchCommandBound | null)[]
  /**
   * Run `commands`, in log order. `topics`: the state of every topic that one of them reads or writes; those that
   * they only add to are missing. `done` is called for each in turn, and the nodes of its states are stored by then.
   * Where it rejects, those it was called for stay done.
   */
  run(commands: readonly BatchCommand[], topics: ReadonlyMap<string, TreeState | null>, sinceMs: number, done: (result: BatchCommandDone) => void): Promise<void>
  merge(topic: string, state: TreeState | null, adds: readonly Uint8Array[]): MaybePromise<TreeState | null>
}
