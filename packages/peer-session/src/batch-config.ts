/** What whoever binds or asks a batch program (docs/BATCH_PROGRAMS.md) writes. What runs one is in batch-binding.ts, which only a log with such a binding loads. */
import { bytesToHex } from '@chronolog/canonical'
import type { FactLabel } from '@chronolog/kernel'
import type { BatchChanges, BatchHeld, BatchLimits } from '@chronolog/materializer/batch-program'
import { putBlobDag, type CasNode, type ContentAddressedStore } from '@chronolog/records'
import type { BatchBinding } from './batch-binding.js'
import type { LogProgram } from './log-programs.js'
import type { TopicKeys } from './log-session-states.js'
import type { TopicNodes } from './topic-nodes.js'

/** Limits for a binding that has no reason for others. A verdict costs less than a quarter of what a fact may take at most. */
export const BATCH_LIMITS: BatchLimits = Object.freeze({ maxGuard: 2 ** 33, memoryBytes: 128 * 1024 * 1024, judgeFuel: 200_000 })
/** `config` of a binding under the interpreter `batch`: the program's own bytes, which only it reads, and where the host stops it. */
export interface BatchBindingConfig {
  /** In hex. */
  readonly program: string
  readonly limits: BatchLimits
  /**
   * The name that the program stands below, where that isn't the root. It names topics from its commands' bytes alone, as if it stood at the root: its host puts
   * this before each name that it gives, and takes it from each that it is told. All that it is bound to lies below this name.
   */
  readonly below?: string
  /**
   * Programs (`cas:sha256-…`) that begin with this one, by what `program` or the genesis says. The host reads neither, so here they are named in the clear. A device that starts with
   * nothing asks for them by these names, in a private domain too.
   */
  readonly names?: readonly string[]
}
export const batchConfig = (program: Uint8Array, limits: BatchLimits = BATCH_LIMITS, below?: string, names: readonly string[] = []): BatchBindingConfig =>
  ({ program: bytesToHex(program), limits: { ...limits }, ...(below === undefined ? {} : { below }), ...(names.length === 0 ? {} : { names }) })

/** Stores what a program begins with, for `initialState` of its binding. */
export const putGenesis = async (cas: ContentAddressedStore, genesis: Uint8Array): Promise<string> => `cas:sha256-${(await putBlobDag(cas, genesis)).hash}`

/** Where a batch program finds what it needs on this device. */
export interface BatchAccess {
  /** The id of the key that made the log. */
  creator(): Promise<Uint8Array>
  /** The whole key behind an id, or null where this device lacks it. */
  key(by: Uint8Array): Uint8Array | null
  /** Who reads the domain: `public`, or its group. */
  label(domain: string): FactLabel
  topics(domain: string): TopicNodes
  /** Loads what `topics` needs. */
  topicsReady(): Promise<void>
  /** The epoch whose key a private state is written with at this place of the log; null for a public domain. */
  epoch(domain: string, atMs: number): number | null
  /** The keys for whoever writes with the one of `epoch`: it throws when this device lacks that. Without `epoch` all that are here, to read with. Null for a public domain. */
  keys(domain: string, epoch?: number): TopicKeys | null
  /** Parts of the domain's state, from here or from elsewhere. It throws when one is not to be had. */
  parts(domain: string, hashes: readonly string[]): Promise<readonly CasNode[]>
  /** This part is a damaged or wrong one: from now on `parts` looks elsewhere for it. */
  bad(domain: string, hash: string): void
  /** Brings this content of a program of `domain` into the store with all it links, if it isn't there. It throws when it is not to be had. What a public domain runs is asked for by its name: nothing else in the log need say it in the clear. */
  content(domain: string, hash: string): Promise<void>
  /** Which contents a fact of a private domain means that declares these (`OwnContent.declared`). */
  declared(domain: string, ids: readonly string[], atMs: number): Promise<readonly string[]>
}

/** What a query of a batch program asks: `name` is an interface it offers, with version, and `topics` are those that it will need, as far as the caller knows. */
export interface BatchQuery {
  readonly name: string
  readonly ask: Uint8Array
  readonly topics?: readonly string[]
  /** For a program that stands below the bound one. */
  readonly at?: PlaceBelow
}
/** A topic with a program of its own below another program ("Programs below a program" in docs/BATCH_PROGRAMS.md), and the time for which it is asked: a program that was announced holds from its time on. */
export interface PlaceBelow {
  readonly topic: string
  readonly atMs: number
}

/** Gets what differs in `topic`, in parts (`LogSession.changes`). `by`: the program that says it and the topic where that stands, if it isn't the one that was asked. */
export type TakeChanges = (topic: string, part: BatchChanges, by?: BatchHeld & { readonly topic: string }) => void

/** The program doesn't offer this interface: another version of it may. */
export class BatchInterfaceUnknownError extends Error {
  readonly code = 'BATCH_INTERFACE_UNKNOWN' as const
  constructor(readonly asked: string, readonly offers: readonly string[]) {
    super(`BATCH_INTERFACE_UNKNOWN: ${asked} (it offers ${offers.join(', ')})`)
    this.name = 'BatchInterfaceUnknownError'
  }
}

/** Whether a batch program runs here, and no module of JavaScript. */
export const isBatch = (program: LogProgram | undefined): program is BatchBinding => program !== undefined && 'ask' in program
