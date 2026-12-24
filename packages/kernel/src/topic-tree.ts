import { bytesToHex, equalBytes } from '@chronolog/canonical'
import type { MaybePromise } from './domain-fold.js'
import type { LogEntry } from './log-entry.js'
import type { Given } from './shown.js'

/** A state that lies as a tree of nodes in the content store: its root, which counts, and where this device finds it. */
export interface TreeState {
  readonly root: Uint8Array
  readonly top: unknown
}

const NONE: readonly Uint8Array[] = []
const sameBytes = (a: readonly Uint8Array[], b: readonly Uint8Array[]): boolean => a === b || a.length === b.length && a.every((bytes, i) => equalBytes(bytes, b[i]!))

/** What `merge` of a program made of a topic. */
export interface TreeMerged {
  readonly state: TreeState | null
  /** Which of the adds the program failed to put in, by their place in the list. */
  readonly waiting: readonly number[]
}

/**
 * The state of a topic of a batch program, in a fold (docs/BATCH_PROGRAMS.md). What commands only
 * added is kept beside the last state and merged when somebody needs the sum: a topic that every
 * payment adds to costs nothing until then. The object stands for the value, as any topic state does:
 * whoever has the same one has the same state.
 *
 * What the program failed to put in is `waiting`, in the order of the log. It is part of the value: the program doesn't
 * get it again, and the next one gets it before anything else.
 */
export class TopicTree {
  /** Null: nothing is in it. Undefined until what was added is merged. */
  #state: TreeState | null | undefined
  #waiting: readonly Uint8Array[]
  #before: TopicTree | null = null
  #added: readonly Uint8Array[] = []
  #merging: Promise<void> | null = null
  /** What `with` gave, as long as somebody has what was added: two folds that add the same come to the same object, merged once. */
  readonly #next = new WeakMap<readonly Uint8Array[], TopicTree>()

  constructor(state: TreeState | null, waiting: readonly Uint8Array[] = NONE) {
    this.#state = state
    this.#waiting = waiting
  }

  get merged(): boolean { return this.#state !== undefined }
  /** Its state, once `merged`. */
  get state(): TreeState | null {
    if (this.#state === undefined) throw new Error('TOPIC_ADDS_UNMERGED')
    return this.#state
  }
  /** What was added and could not be put in, once `merged`. */
  get waiting(): readonly Uint8Array[] {
    if (this.#state === undefined) throw new Error('TOPIC_ADDS_UNMERGED')
    return this.#waiting
  }
  /** Nothing is in it: it is as one that never was. */
  get empty(): boolean { return this.#state === null && this.#waiting.length === 0 }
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

  /** Puts in all that was added, in the order of the log. */
  async merge(merge: (state: TreeState | null, added: readonly Uint8Array[]) => MaybePromise<TreeMerged>): Promise<void> {
    if (this.#state !== undefined) return
    await (this.#merging ??= (async () => {
      const added: (readonly Uint8Array[])[] = []
      let from: TopicTree = this
      while (from.#state === undefined) { added.push(from.#added); from = from.#before! }
      const all = added.reverse().flat(), { state, waiting } = await merge(from.#state, all)
      this.#waiting = waiting.length === 0 ? from.#waiting : [...from.#waiting, ...waiting.map(i => all[i]!)]
      this.#state = state
      this.#before = null
      this.#added = []
    })().finally(() => { this.#merging = null }))
  }

  /** Whether both are known to be the same: by their roots, or as the same added to the same. */
  same(other: TopicTree): boolean {
    let a: TopicTree = this, b = other
    while (a !== b) {
      if (a.#state !== undefined && b.#state !== undefined) return sameBytes(a.#waiting, b.#waiting) && (a.#state === null || b.#state === null ? a.#state === b.#state : equalBytes(a.#state.root, b.#state.root))
      if (a.#state !== undefined || b.#state !== undefined) return false
      if (!sameBytes(a.#added, b.#added)) return false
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
  /** The topics it uses, each once. None for bytes that are no command of the program. `fixed`, `spends` and `turn` are for members that agree topic by topic. */
  readonly uses: readonly { readonly name: string; readonly how: 'read' | 'write' | 'add'; readonly fixed?: true; readonly spends?: true; readonly turn?: number }[]
  /** Whose signatures it holds beside its author's, by the ids of their keys. */
  readonly signers: readonly Uint8Array[]
}
export interface BatchCommand {
  readonly entry: LogEntry
  readonly input: Uint8Array
  /** The time that counts: its batch's where the log orders in batches, else its author's date. From entry to entry it never goes back. */
  readonly atMs: number
  /** Its place in the log, by which it is known what was bound then and which key a private state is written with. From entry to entry it never goes back. */
  readonly placeMs: number
  /** What the entry showed of other logs, already checked against the domain's sources and proofs. */
  readonly shown?: readonly Given[]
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
  /** What of that the program failed to put into a topic whose state it was given: it is in none of the states from here on. */
  readonly waiting: readonly (readonly [string, Uint8Array])[]
}

/**
 * A program over several topics at once, called with several commands (`BatchProgram` of the
 * materializer, with its binding and this device's content). It throws only what is a fault of this
 * device or of the program, never a command's outcome.
 */
export interface BatchDomainProgram {
  readonly hash: string
  /** Its commands count only where their author was asked about them (`LogEntry.approved`). */
  readonly approves?: boolean
  /** Null for a command to which the program doesn't come to an end. */
  bound(inputs: readonly Uint8Array[]): readonly (BatchCommandBound | null)[]
  /**
   * Run `commands`, in log order. `topics`: the state of every topic that one of them reads or writes; those that
   * they only add to are missing. `done` is called for each in turn, and the nodes of its states are stored by then.
   * Where it rejects, those it was called for stay done.
   */
  run(commands: readonly BatchCommand[], topics: ReadonlyMap<string, TreeState | null>, sinceMs: number, done: (result: BatchCommandDone) => void): Promise<void>
  merge(topic: string, state: TreeState | null, adds: readonly Uint8Array[]): MaybePromise<TreeMerged>
}
