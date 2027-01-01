/**
 * Batch programs, as the fold sees them: a runner takes the states of some topics and a batch of facts, and gives their new
 * states, one outcome for each fact and the nodes that are new. What a fact does is said by a WebAssembly module, which gets one fact at a time and asks the runner for all it
 * wants to know of the states (batch-words.ts). `loadBatchProgram(module, bytes, limits)` in batch-program.ts compiles one and gives a `BatchProgram`.
 *
 * Everything here is synchronous and a function of what goes in. Nothing is stored: the caller stores `nodes`, or drops them with the
 * result. **A refused fact may change topics** (what `admit` wrote stays, and so does what a `run` wrote that says no by itself), so take what a run gives whatever the outcomes say.
 *
 * ## Topics
 * Each topic has a state tree of its own, and `bound` says from a fact's bytes alone which topics it uses and how. A program sees the
 * topics that the fact names and no others. What the facts of one call do to each other goes through the states of the topics and nothing else, so
 * any cut of them into calls comes to the same. The root over all topics is the caller's; a program never sees the list of them.
 *
 * ## What a call throws
 * Whatever is thrown is no outcome, and nobody may record it as one. The call did nothing, and can be made again.
 * - `MissingPartsError`: parts of a state this device does not hold. `parts` names all that are known to be needed; load them and call again.
 *   From a `run` that had finished facts before it, it is a `BatchInterruptedError`, which brings what came of those.
 * - `WrongNodeError`: the content is here and is not the node that the state names. Loading it again gives the same bytes, so this copy
 *   of the state has to go: take another one, or make it again from an earlier state that is trusted.
 * - `HostFaultError`: this device failed (no memory, a storage error, the engine).
 * - `BatchFaultError`: the call cannot be answered: a config or a state that is not the program's, a key of the state that this device lacks, or a topic
 *   that was not given.
 * - `BatchProgramError`: the module broke the interface: a message that is none, a trap or no end where no fact is judged.
 */
import type { Given } from '@chronolog/kernel'
import type { CasNode, PreparedCasNode } from '@chronolog/records'
import type { ProcessProofVerifier } from './process-proof-verifier.js'
import { MissingContentNodesError } from './sandbox-errors.js'
import type { StatePart } from './state-node.js'

/** Where the state stands. The host says it, never the binding, and adds the module's own hash when it tells the module. */
export interface BatchPlace {
  /** The log's id (32 bytes). */
  readonly log: Uint8Array
  readonly domain: string
  /** The id of the key that made the log (32 bytes): `BatchFact.author` of what it writes. */
  readonly creator: Uint8Array
}

/** The two keys of a topic's place in the domain's tree, under one of the numbers its state was written with. */
export interface BatchKey {
  /** From 1 to 2^32 - 1. */
  readonly number: number
  readonly secret: Uint8Array
  readonly inside: Uint8Array
}

/** What stays the same from batch to batch. */
export interface BatchContext {
  /** The bytes of the binding. Only the program knows what they say. */
  readonly config: Uint8Array
  readonly place: BatchPlace
  /** For private states, and only for them: the number of the key that this call writes under. */
  readonly stateKey?: number
  /** The topic where the program stands if that is below another program. By its own names that one is the topic with the empty name, and all else lies below it. What callers give and are told has whole names. */
  readonly at?: string
}

/** The state of a topic: copying it is copying this. */
export interface BatchState {
  /** The root of its tree (32 bytes): what is signed and compared. */
  readonly root: Uint8Array
  /**
   * Its top node: how this device finds it. It is only a hint. Two devices may have the same root and other nodes, so it must never be
   * signed or compared.
   */
  readonly top: StatePart
}

/** The longest name of a topic, in bytes of UTF-8. */
export const MAX_BATCH_NAME_BYTES = 512
/** The most memory of a program that a batch program keeps in its state and asks (whole pages), and the longest answer of one. */
export const ASKED_MEMORY_BYTES = 16 * 1024 * 1024
export const MAX_ASKED_ANSWER_BYTES = 128 * 1024
/** The most topics one fact may use. */
export const MAX_BATCH_USES = 512

/** A topic for a call. */
export interface BatchTopic {
  /** As the program names it (`account/…`), at most `MAX_BATCH_NAME_BYTES`. */
  readonly name: string
  /** Null: nothing is in it. */
  readonly state: BatchState | null
  /** In a private log: all the keys its state was written with, rising by number. */
  readonly keys?: readonly BatchKey[]
}
/** A topic of a `run` whose state is not given, because the facts only add to it. */
export interface BatchUnseenTopic {
  readonly name: string
  readonly state: 'unseen'
}

/**
 * What a fact does to a topic. `read`: the outcome may depend on what is there. `write`: what is there afterwards is new. `add`: something
 * there grows, and nothing depends on what was there; only this one does not get in the way of another of its kind.
 */
export type BatchHow = 'read' | 'write' | 'add'
export interface BatchUse {
  readonly name: string
  readonly how: BatchHow
  /** Something it reads that never changes once it is there, such as a program under its hash. Whoever reads it needn't wait for what others may still write there. */
  readonly fixed?: true
  /**
   * Only which program stands there matters to it, which the runner looks up for whoever asks that program. No announcement changes that sooner than `LEAST_NOTICE_MS` after it, so it
   * needn't wait for what others may still write there since. The runner alone says so.
   */
  readonly row?: true
  /** It writes there, and nothing that others add before it can make it fail, as with a payment out of a balance. Without this it may, and then it isn't sure of its effect before that time is closed. */
  readonly spends?: true
  /**
   * Where members agree topic by topic: the fact comes next in this topic only once it stands in those it writes in an earlier turn. Without a number it is the first, 0.
   * So put what belongs to its signers first, and what others use too after that: then a fact that can't go through keeps nobody else waiting.
   */
  readonly turn?: number
}

/** What a fact says of itself if it can come into the log without an envelope around it, that is, if it bears its author's signature. */
export interface BatchEntry {
  readonly id: Uint8Array
  readonly request: Uint8Array
  /** Whose it is. */
  readonly by: Uint8Array
  /** The date its author wrote. The time that counts is `BatchFact.atMs`. */
  readonly datedMs: number
  /** When it may come in: from the start and without end if they are missing. */
  readonly fromMs?: number
  readonly untilMs?: number
  /** The last batch its author had seen, if it names one. */
  readonly seen?: { readonly recovery: number; readonly height: number; readonly digest: Uint8Array }
  /** The device's chain: its card, and the entry before this one. Without `after` it is the first. */
  readonly chain: { readonly card: Uint8Array; readonly after?: Uint8Array }
  /** What the caller still has to check: it comes in only if all of these are valid. */
  readonly signatures: readonly BatchSignature[]
}
export interface BatchSignature {
  /** The id of the key that is to have made it (32 bytes). */
  readonly by: Uint8Array
  readonly message: Uint8Array
  readonly signature: Uint8Array
}

/** What follows from a fact's bytes alone, without any state or key. */
export interface BatchBound {
  /** The most fuel it may take (`WASM_INSTRUCTIONS_PER_FUEL` instructions each). A fact that would take more is refused, and has taken all of it. */
  readonly fuel: number
  /** The topics it uses, sorted by the bytes of their names, each once. None for bytes that the program will refuse as garbage. */
  readonly uses: readonly BatchUse[]
  /**
   * Whose signatures it holds beside its author's, evidence included, by the ids of their keys: ascending, each once. The caller runs it only with the keys of
   * all of them, since without one nobody can tell whether that person signed.
   */
  readonly signers: readonly Uint8Array[]
  readonly entry?: BatchEntry
  /**
   * Whom it asks below its program, in the order of the topics. Then `fuel`, `uses` and `signers` are those of all of them together, and `own` has what the program
   * says of itself.
   */
  readonly asks?: readonly BatchAsk[]
  readonly own?: Pick<BatchBound, 'fuel' | 'uses' | 'signers'>
}
/** What a fact asks of a program below the one that it is for ("Programs below a program" in docs/BATCH_PROGRAMS.md). */
export interface BatchAsk {
  /** As the one above names it. */
  readonly topic: string
  readonly program: string
  /** For all that happens there and below. */
  readonly fuel: number
  /** The payload for that one. */
  readonly input: Uint8Array
  /** What it may touch and whose signatures it holds, all below it included, by its own names for its topics. */
  readonly uses: readonly BatchUse[]
  readonly signers: readonly Uint8Array[]
  /**
   * The topic begins with this fact. `unlessBegun`: where it has begun already with this program and config, under no shorter notice and no fewer laws, the ask goes on there as one without `begins`.
   * Whoever concludes from `begins` that the topic is fresh has to look for that word.
   */
  readonly begins?: BatchBegins & { readonly unlessBegun?: true }
}
/** A runtime-tested `'answer'` law on a child topic (Spec 17 §13, Spec 28 §4.2 part 3). Skipped when `law` is already shown (`lawShown`). */
export interface BatchTestedLaw {
  /** Optional 32-byte hex law id: if already shown of the child program, the runtime test is skipped. */
  readonly law?: string
  /** 32-byte hex content hash of the deterministic Wasm checker module (declared in `fact.content`). */
  readonly module: string
}
export interface BatchBegins {
  readonly config: Uint8Array
  /** So long before it holds has a change to be announced (ms). */
  readonly notice: number
  /** Proved laws required of this child topic's program (Spec 28 §4.2 part 2: C5 `kind`). Monotonic on exchange. */
  readonly laws?: readonly string[]
  /** Runtime-tested `'answer'` laws run against each child answer unless already proved (Spec 28 §4.2 part 3). */
  readonly tested?: readonly BatchTestedLaw[]
}
/** Maximum proved or tested laws declared on a single child topic. */
export const MAX_BATCH_LAWS = 16
/** A topic below another program that begins during `start`. */
export interface BatchStartBelow extends BatchBegins {
  /** As the one above names it. */
  readonly topic: string
  readonly program: string
  readonly genesis: Uint8Array
}
/** The most programs that one asks for one fact, how many layers there can be with the topmost, and the longest config of one below. */
export const MAX_BATCH_ASKS = 16, MAX_BATCH_LAYERS = 4, MAX_BELOW_CONFIG_BYTES = 64 * 1024
/** What a topic below a program is held by: its row, as it holds at some time. */
export interface BatchHeld extends BatchBegins {
  readonly program: string
  readonly ended: boolean
  /** What was announced and doesn't hold yet. */
  readonly next?: BatchNext
}
/** What of a row is another from `fromMs` on. */
export interface BatchNext extends Partial<BatchBegins> {
  readonly fromMs: number
  readonly program?: string
  readonly end?: true
}
/** The most signers of one fact. */
export const MAX_BATCH_SIGNERS = 512

/** The bytes of a fact, as they were signed. */
export interface BatchBytes {
  readonly payload: Uint8Array
  /** What proves the payload and is not in the fact's id: the signature of an entry that bears its author's own (`BatchEntry`). Else empty. */
  readonly seal: Uint8Array
}
export interface BatchFact extends BatchBytes {
  /** The entry's (32 bytes). The ids of its effects are made from it (`effectId` in @chronolog/kernel). */
  readonly id: Uint8Array
  /** The id of the key that signed the entry (32 bytes, `principalIdSync`), if one did. */
  readonly author?: Uint8Array
  /** The time that counts (ms): the one of its batch, for all its facts alike, where a log orders in batches; never the author's date there. */
  readonly atMs: number
  /**
   * Content that its author declares, by hash: a log orders a fact once that is there. Only these modules may the fact ask, below it or for a verdict. For any other there is
   * none, without anybody looking for it, so a name that leads nowhere holds up no log. Whether a hash is in it a program asks with `declared`. The id has to cover the list.
   */
  readonly content?: readonly string[]
  /** Checked rows of other logs carried by this entry (`docs/SHOWN.md`). Omitted when none. */
  readonly shown?: readonly Given[]
  /** Whether `program` is shown to keep `law` at this fact's authority position (`AuthorityRegisters.shown`). */
  readonly lawShown?: (program: string, law: string) => boolean
}

/** What came of a fact: the same on every device, and what is recorded. */
export interface BatchOutcome {
  /** `accepted`, or why not. */
  readonly code: string
  readonly stage: string
  /** The topic whose program said no, if that is one below. */
  readonly at?: string
  /** What the runner counted: the program's instructions, its words and the bytes of its messages. For `program:work_limit` all that the fact might take. */
  readonly fuel: number
  readonly answer: Uint8Array
  /** It is refused for good: by its word this program, with the same config, refuses the entry in every later state and at any later time. */
  readonly lasts?: true
}

/**
 * The runner's own refusal: the fact took more fuel than it may, or the program failed at it. Whatever it does wrong with it comes to this, so that no fact and no mistake of a
 * program stops a log. It leaves everything as it was, but for what an `admit` had written before.
 */
export const WORK_LIMIT = 'program:work_limit'
/** The stage of `WORK_LIMIT`. */
export const WORK_LIMIT_STAGE = 'program'

/** What a run hands out for a judge: only what a signer commits to, or all that is needed to run the step again. */
export type BatchTraceKind = 'edits' | 'evidence'
export interface BatchTrace {
  /** In a private log: the hash of the keys of the edit (none for `program:work_limit`, which edits nothing). */
  readonly editKeys?: Uint8Array
  /** With `evidence`: all that was read in its topics, and in a private log the keys of this one edit. */
  readonly witness?: Uint8Array
  readonly keys?: Uint8Array
  /** With `traceAt`: the topics it is about, by the names there, and what the program there was given. Missing where it wasn't asked. */
  readonly topics?: readonly string[]
  readonly given?: GivenBelow
}
/** What a program gave to one below: to all that it asked, to this one, and the fuel of the ask. Without `fuel` it is what the program says itself that it needs. */
export interface GivenBelow { readonly all?: Uint8Array; readonly each?: Uint8Array; readonly fuel?: number }

/** A new node, ready for `cas.putPrepared(node.prepared, partition)`. Its hash is `node.prepared.hash`. */
export interface BatchNode extends CasNode {
  readonly prepared: PreparedCasNode
  /** Where it lies: the name of its topic, and what a link to it says. */
  readonly topic: string
  readonly level: number
  readonly near: number
}

/** What a call made of its topics, in their order. */
export interface BatchMade {
  /** Null: nothing is in it any more. A topic that is used and emptied is as one that never was. */
  readonly states: readonly (BatchState | null)[]
  /** The nodes under them that the states before didn't have at the same place, the lower ones first (none if nothing changed). */
  readonly nodes: readonly BatchNode[]
}
/** What `merge` made of a topic. */
export interface BatchMerged {
  readonly state: BatchState | null
  readonly nodes: readonly BatchNode[]
}
/** The first states: the program says which topics there are. */
export interface BatchStarted {
  readonly topics: readonly { readonly name: string; readonly state: BatchState }[]
  readonly nodes: readonly BatchNode[]
}
/** The program does not take this genesis, or does not follow another program here. Every device comes to the same, so it is recorded. */
export interface BatchRefused {
  readonly refused: string
}
/** The host's word for a module that did not answer: it trapped, did not end, broke the interface, or takes no such config or state. */
export const PROGRAM_FAILED = 'program:failed'

/** The program that ran before. */
export interface BatchBefore {
  readonly module: string
  readonly config: Uint8Array
}
/** One topic after one step of its conversion. */
export interface BatchAdopted {
  /** So far. Unless `next` is missing it is no state that anything else may be asked about. */
  readonly state: BatchState | null
  /** The nodes under it that this step made. Later steps may leave some of them out again. */
  readonly nodes: readonly BatchNode[]
  /** Where to go on, in the bytes of the program, and how many steps are left at most: fewer with each. Missing: this was the last. */
  readonly next?: BatchPlaceToGoOn
  /** If it was asked for. */
  readonly trace?: BatchTrace
}
export interface BatchPlaceToGoOn {
  readonly at: Uint8Array
  readonly left: number
}
/** The most steps for one topic. */
export const MAX_ADOPT_STEPS = 2 ** 20

export interface BatchRun {
  /** Every topic that a fact here uses, each once. */
  readonly topics: readonly (BatchTopic | BatchUnseenTopic)[]
  /** The `atMs` of the fact before the first of these, whatever came of it; 0 if there was none. It serves to check the order, and no outcome may depend on it: `judge` has none. */
  readonly sinceMs: number
  /** In log order, so none before the one ahead of it; all under one binding and one `stateKey`. Any number: `run` cuts them as it likes, which changes nothing. */
  readonly facts: readonly BatchFact[]
  /** What `bound` says of each fact under this config. */
  readonly bounds: readonly (BatchBound | null)[]
  /** Also give the states after each fact, and their nodes. */
  readonly each?: boolean
  /** Then every topic has to be given with its state. */
  readonly trace?: BatchTraceKind
  /** A topic below that the facts ask: the trace is of what its program and those below that one did, by the names that it has for its topics. */
  readonly traceAt?: string
  /** The witnesses of a private state may show the places of neighbouring rows. Without it `evidence` may end as the fault `neighbours`. */
  readonly neighbours?: boolean
}
/** Something added to a topic, with the place where it belongs: `merge` puts it into the state. `topic` is the topic's number in the call. */
export interface BatchAdd {
  readonly topic: number
  readonly add: Uint8Array
}
export interface BatchResult {
  /** The last state of each topic with all that was added, or `unseen` as it was given. */
  readonly states: readonly (BatchState | null | 'unseen')[]
  readonly nodes: readonly BatchNode[]
  /** One for each fact, in order. */
  readonly outcomes: readonly BatchOutcome[]
  /** One for each fact: what it added, also if it was refused. */
  readonly adds: readonly (readonly BatchAdd[])[]
  /** With `each`, one for each fact: the topics it wrote, as they were after it. One that it left as it was may be missing. With a `trace` also those it only added to, if their state was given. */
  readonly each?: readonly (readonly { readonly topic: number; readonly state: BatchState | null }[])[]
  /** With `trace`, one for each fact. */
  readonly traces?: readonly BatchTrace[]
}

/** One disputed step. */
export interface BatchStep {
  /** The topics the fact uses, by the roots before it. Without a root nothing is in it. That these are the roots is for the caller to check. */
  readonly topics: readonly { readonly name: string; readonly root?: Uint8Array }[]
  readonly fact: BatchFact
  readonly evidence: Uint8Array
  /** In a private state: the keys of the edit, and the hash of them that the signer put into the step. */
  readonly editKeys?: Uint8Array
  readonly committed?: Uint8Array
  /**
   * The step is only what a program that the topmost one asked did, with those below it, and this is what it was given. All names are those that it has. Its own topic (the empty name) is among the topics, with
   * the row that says it stands there, and there may be topics that it doesn't use. Whether anybody above said no isn't judged.
   */
  readonly given?: GivenBelow
}
/** One disputed step of a conversion. */
export interface BatchAdoptStep extends Omit<BatchStep, 'fact' | 'given'> {
  readonly before: BatchBefore
  /** Where the step begins, unless it is the first: what the step before it left. The one entry in `topics` is the topic as it was before all of them. */
  readonly so?: BatchPlaceToGoOn & { readonly root?: Uint8Array }
}
export type BatchVerdict =
  /** This is no evidence for the step; it shows too little; the signer committed to keys that do not fit. */
  | { readonly says: 'none' | 'short' | 'keys' }
  | BatchJudged
/**
 * What the step comes to: the whole outcome, its `answer` too, and the roots after it. Whoever signed something else in any part of it is wrong. The
 * `answer` of a step of a conversion is empty.
 */
export interface BatchJudged extends BatchOutcome {
  readonly says: 'outcome'
  readonly roots: readonly (Uint8Array | null)[]
  /** After a step of a conversion that is not the last. */
  readonly next?: BatchPlaceToGoOn
}

/** A row that differs between two states, in the words of an interface. Without `value` it is gone. */
export interface BatchRow {
  readonly table: string
  readonly key: Uint8Array
  readonly value?: Uint8Array
  /** The names under which the row is filed. */
  readonly labels: ReadonlyMap<string, readonly Uint8Array[]>
}

/** One part of what differs between two states. Whoever keeps the rows drops all they have of the `emptied` tables, and then applies `rows`. */
export interface BatchChanges {
  /** Tables in which everything went at once. Those rows are not listed. */
  readonly emptied: readonly string[]
  readonly rows: readonly BatchRow[]
}

export type BatchFunction = 'admit' | 'run' | 'settle'
/** What a program says of itself. */
export interface BatchAbout {
  /** What `query` and `changes` can be asked by, with version (`ledger/read/1`). */
  readonly interfaces: readonly string[]
  /** The modules (content hashes) it can follow: with their state as it is, or after `adopt`. One that is not here it cannot follow. */
  readonly adopts: readonly {
    readonly module: string
    readonly how: 'same' | 'converts'
    /** Tables of amounts of that program which this one doesn't have. In each topic the conversion moves all that is in them elsewhere. */
    readonly moves: readonly string[]
  }[]
  /** The names of its tables of amounts. It can write in no other, so a program that follows it knows what it has to carry over. */
  readonly amounts: readonly string[]
  /** What the runner calls it for with a fact. */
  readonly functions: readonly BatchFunction[]
  /** Where it keeps topics with programs of their own: names, in which a last `*` stands for one more. */
  readonly below: readonly string[]
  /**
   * Its commands count only in an entry whose part `approved` says that its author was asked about exactly them. The host sees to
   * that, at the entry's place, before the program runs. The module writes the field only as `true`.
   */
  readonly approves: boolean
}

/** What a call may ask of the caller. All answer at once, or throw one of the errors above. */
export interface BatchHost {
  /**
   * The whole key behind an id, of a fact's author or of one of its `signers`; about others nobody asks. Null: it isn't here, so the call can't go on. That
   * the id is the key's is looked at here.
   */
  key?(by: Uint8Array): Uint8Array | null
  /** The content node of this part of a topic, from memory, or null if it is not there. It is only read, never changed. */
  node(part: StatePart, topic: string): CasNode | null
  /**
   * Another module of the log, by its content hash, for a step it has to judge (`asks` without `instructions`). Throws while it is not loaded. Null: this content is no program, on any
   * device, so nothing is judged.
   */
  program?(module: string): BatchProgram | null
  /** Whether `program` (hex) is currently shown to keep `law` (hex) in the log's authority (`AuthorityRegisters.shown`). */
  lawShown?(program: string, law: string): boolean
  /**
   * A raw declared content blob of the log by its 32-byte hex hash (e.g. a runtime-tested law module or a `wasm-native/v1` proof bundle).
   * Throws `MissingContentNodesError` while not yet loaded; returns null if the content is invalid or unavailable.
   */
  blob?(hash: string): Uint8Array | null
  /** Pinned synchronous `wasm-native/v1` proof verifier (`wasm-native-checker.wasm`) for `state.zk_verify`. Throws `MissingContentNodesError` until loaded. */
  zkVerifier?(): ProcessProofVerifier
}

/**
 * Where the line runs at which the host stops a program. Every device of a log must draw it at the same place, so it is pinned with the
 * log, as the meter's own rules are.
 */
export interface BatchLimits {
  /** The most instructions one fact may take, whatever `bound` says. */
  readonly maxGuard: number
  /** The most memory of an instance, in bytes (whole pages of 64 KiB). */
  readonly memoryBytes: number
  /** The units of fuel that a verdict on another program's step costs, whatever that step says. A step that takes more has none. */
  readonly judgeFuel: number
}

/**
 * A module that is compiled and has said what it is, with its runner. That keeps the nodes it has read or made and the instances, which saves time and changes no answer: the
 * module itself begins every call as it was compiled.
 */
export interface BatchProgram {
  /** Its content hash. */
  readonly module: string
  readonly about: BatchAbout
  readonly limits: BatchLimits
  /**
   * What follows from each fact's bytes alone: the most fuel it may take, the topics it uses, and what it says as an entry of its own. Null
   * for one whose answer does not come in time: such a fact uses nothing and is refused
   * with `program:work_limit`. Another config may give another answer. `stopped` hears why, which is for people alone and never an outcome.
   */
  bound(context: Pick<BatchContext, 'config' | 'place'>, facts: readonly BatchBytes[], stopped?: (reason: string, detail: string) => void): readonly (BatchBound | null)[]
  /**
   * What an ask of this program has to say (`BatchAsk`) if it stands below another one: `fuel` is what its `bound` says it may take, with its asks, and what the runner takes for calling it. Null: it would
   * be refused. The names in `uses` are its own.
   */
  needs(context: Pick<BatchContext, 'config' | 'place'>, input: Uint8Array): Pick<BatchBound, 'fuel' | 'uses' | 'signers'> | null
  /** The first states. In a private log `keysOf` gives the keys of each topic's place, since only the program knows which topics there will be. */
  start(context: BatchContext, genesis: Uint8Array, host: BatchHost, keysOf?: (name: string) => readonly BatchKey[]): BatchStarted | BatchRefused
  run(context: BatchContext, run: BatchRun, host: BatchHost): BatchResult
  /**
   * Put into `topic` what was added to it, all under the one `stateKey` of `context`: with adds from several, one call for each, rising. The runner does that
   * itself, and it never fails. Among adds of one key the order changes nothing, and the state is the one that `run` gives.
   */
  merge(context: BatchContext, topic: BatchTopic, adds: readonly Uint8Array[], host: BatchHost): BatchMerged
  /** Run one step again from its evidence alone, that of a fact or of a conversion. No key of the log is needed. */
  judge(context: Pick<BatchContext, 'config' | 'place'>, step: BatchStep | BatchAdoptStep, host: BatchHost): BatchVerdict
  /**
   * What another program hears of this one when it asks for a verdict: `message` is the question (`judge`), and so is the answer one of bytes. Null: there is none. For whoever
   * plays the log around that other program, such as its suites. Each signature that the step rests on counts as named by the asking fact, which only a log can tell.
   */
  verdict(message: Uint8Array, host: BatchHost): Uint8Array | null
  /** If it needs a topic that is not among `topics`, it throws `BatchFaultError` with the reason `topics` and the topic's name. */
  query(context: BatchContext, topics: readonly BatchTopic[], name: string, ask: Uint8Array, host: BatchHost): Uint8Array
  /**
   * What differs between the state `from` (null: the empty one) and that of `topic`, in parts to be applied in this order. If it throws,
   * what `take` was given so far is incomplete and has to be dropped.
   */
  changes(context: BatchContext, from: BatchState | null, topic: BatchTopic, name: string, host: BatchHost, take: (part: BatchChanges) => void): void
  /**
   * Whether it can go on from `before` with the config of `context`: with the states as they are, or once `adopt` has converted each.
   * `was`: what `before` says of itself. A table of amounts that this program neither has nor moves is refused, so that no update loses a balance, and so is one that no longer keeps programs
   * where that one did.
   */
  follows(context: Pick<BatchContext, 'config' | 'place'>, before: BatchBefore, was: Pick<BatchAbout, 'amounts' | 'below'>): 'same' | 'converts' | BatchRefused
  /** What a topic below this program is held by at a time, or null if nothing began there. */
  held(topic: BatchTopic, atMs: number, host: BatchHost): BatchHeld | null
  /**
   * One step of converting a topic of `before`; `so` is what the step before this one gave. The program cuts a large topic into steps, so that
   * no topic is too large: a step may take 2^32 instructions, however many there are. What it makes of a topic
   * depends on the topic, its name and the two configs alone, so it can be made as soon as the change is known and stays right until
   * the topic is written again. If one topic is refused, the program follows in none.
   *
   * A program that does not answer is refused with `PROGRAM_FAILED`, since otherwise it would stop the log for good. That holds for what it
   * does itself; whatever this device or its copy of the state is to blame for is thrown, as everywhere.
   */
  adopt(context: BatchContext, before: BatchBefore, topic: BatchTopic, host: BatchHost, so?: BatchAdopted, trace?: BatchTraceKind): BatchAdopted | BatchRefused
  /** Drop all that is kept: instances, nodes and any key. */
  forget(): void
}

/** Parts of a state are missing. `nodes` has their content hashes, as for any content. */
export class MissingPartsError extends MissingContentNodesError {
  constructor(readonly parts: readonly { readonly topic: string; readonly part: StatePart }[]) {
    super(parts[0]!.part.hash, parts.map(p => p.part.hash))
    this.name = 'MissingPartsError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return value instanceof MissingContentNodesError && 'parts' in value
  }
}

/** Nodes are missing for fact number `done.outcomes.length` of a `run`, and maybe for others after it, and `done` is what came of the facts before it: go on from there. */
export class BatchInterruptedError extends MissingContentNodesError {
  /** Empty where another module is missing. */
  readonly parts: MissingPartsError['parts']
  constructor(missing: MissingContentNodesError, readonly done: BatchResult) {
    super(missing.hash, missing.nodes)
    this.parts = missing instanceof MissingPartsError ? missing.parts : []
    this.name = 'BatchInterruptedError'
  }
  // The one it would inherit takes any missing content for this
  static override [Symbol.hasInstance](value: unknown): boolean {
    return value instanceof MissingContentNodesError && 'done' in value
  }
}

/**
 * The content of a node is here, and is not the node the state names. A root covers digests and no content hashes, so whoever served a
 * state can have put wrong links into it. Nodes that this device made have right ones, but they link what was there before them: the
 * fault may lie in the state from which this one was made, however far back that came from elsewhere.
 * It may also lie in the node above (`parent`), if that says something of this one that isn't so. Another copy has to bring both.
 */
export class WrongNodeError extends Error {
  readonly code = 'BATCH_NODE_WRONG' as const
  constructor(
    /** The `top` of each state the call was about. */
    readonly tops: readonly string[],
    /** The digest the state names, in hex. */
    readonly digest: string,
    /** Where something else was found. */
    readonly part: StatePart,
    /** The content hash of the node that links it, or null for the top. */
    readonly parent: string | null,
  ) {
    super(`BATCH_NODE_WRONG: ${part.hash} is not the node ${digest} (state ${tops.join(' or ')})`)
    this.name = 'WrongNodeError'
  }
}

/**
 * Why there is no answer. The program says: the runner sent something it may not; the config is none of this program; the tables are none that any version of it
 * wrote; it does not offer this interface. The runner says: a witness would show neighbours; no key opens a place; a fact is dated before the one ahead of it, so the
 * caller has the order wrong; a topic is used that was not given, or only as `unseen`.
 */
export type BatchFaultReason = 'message' | 'config' | 'state' | 'interface' | 'neighbours' | 'key' | 'time' | 'topics'
export class BatchFaultError extends Error {
  readonly code = 'BATCH_FAULT' as const
  constructor(
    readonly reason: BatchFaultReason,
    /** For `key` the place that none of the keys opens, in hex; for `topics` the name of the topic. */
    readonly what?: string,
  ) {
    super(`BATCH_FAULT: ${reason}${what === undefined ? '' : ` ${what}`}`)
    this.name = 'BatchFaultError'
  }
}

/** What the module did instead of keeping to the interface. */
export type BatchProgramFault = 'module' | 'trap' | 'work' | 'message' | 'size'
export class BatchProgramError extends Error {
  readonly code = 'BATCH_PROGRAM' as const
  constructor(readonly module: string, readonly fault: BatchProgramFault, readonly detail: string) {
    super(`BATCH_PROGRAM: ${fault}: ${detail} (${module})`)
    this.name = 'BatchProgramError'
  }
}
