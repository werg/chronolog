import { ROOT_TOPIC } from '@chronolog/canonical'
import type { BatchHeld } from '@chronolog/materializer/batch-program'
import type { Path } from '@chronolog/state-tree'
import type { BatchCalls } from './batch-calls.js'
import type { TakeChanges } from './batch-config.js'
import type { StateRef } from './domain-tree.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionCommands } from './log-session-commands.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFinalReads } from './log-session-final-reads.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { BatchBoundBelow, BatchFinalState, BatchPayloadBound, FinalCut, LogSessionSnapshot } from './log-session-types.js'

/** What `SessionBatchReads` uses of the session. */
export interface SessionBatchReadsParts extends Pick<SessionBase, 'modulePrograms' | 'now' | 'states'> {
  readonly programs: Pick<SessionPrograms, 'programFor' | 'registryOf'>
  readonly final: Pick<SessionFinalReads, 'atFinal'>
  readonly commands: Pick<SessionCommands, 'logRows'>
  readonly authority: Pick<SessionAuthority, 'view'>
  readonly folding: Pick<SessionFolding, 'settledEngines'>
  readonly refolding: Pick<SessionRefolding, 'deferredFoldDomains' | 'flushDeferredFolds'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines' | 'specs'>
  readonly life: Pick<SessionLife, 'assertOpen'>
}

/** What batch programs answer: bounds, changes, final states and proofs. */
export class SessionBatchReads {
  readonly #parts: SessionBatchReadsParts

  constructor(parts: SessionBatchReadsParts) {
    this.#parts = parts
  }

  /**
   * What `payload`, a command of the batch program that runs `topic`, may do under the binding in force: the most fuel it can count, and the topics it uses, none
   * for bytes that the program doesn't know. A write names one of them as its topic. Null: the program comes to no end with these bytes, or could need too much
   * memory, so they would be refused with `program:work_limit`.
   */
  async boundOf(topic: string, payload: Uint8Array): Promise<BatchPayloadBound | null> {
    this.#parts.life.assertOpen()
    return (await this.batchCalls()).boundOf(this.#parts.domains.domainOf(topic), topic, payload)
  }

  /**
   * What the program `ask.module` says of `ask.input` if it stands below the batch program that runs `topic`: the `fuel`, `uses` and `signers` for the ask that an entry makes of it
   * (docs/BATCH_PROGRAMS.md, "Programs below a program"). Null as with `boundOf`.
   */
  async boundBelow(topic: string, ask: { readonly module: string; readonly config: Uint8Array; readonly input: Uint8Array }): Promise<BatchBoundBelow | null> {
    this.#parts.life.assertOpen()
    return (await this.batchCalls()).boundBelow(this.#parts.domains.domainOf(topic), topic, ask)
  }

  /** The topics of a batch program that fit `template` and have anything in them, or anything that waits, in order. */
  async batchTopics(template: string, at: 'live' | 'final' = 'live'): Promise<readonly string[]> {
    this.#parts.life.assertOpen()
    return (await this.batchCalls()).batchTopics(this.#parts.domains.domainOf(template), template, at)
  }

  /**
   * What differs between two states in the topics of the batch program that runs `topic`, in the words of its interface `name`. `take` gets it topic by topic, each
   * in parts to be applied in this order; `from` null is the state with nothing in it. A state is a snapshot, or one that `finalState` gave and that may have
   * been written down: then the parts of it have to be there still, or this throws. Where it throws, what `take` was given so far is to be dropped.
   * It throws `BATCH_CHANGES_OTHER_PROGRAM` when another module wrote `from`: whoever keeps a copy begins again from nothing.
   * Topics that have a program of their own below it are left out, unless `below` says otherwise: then each of those tells its own, and `take` hears of which program it is.
   * One that doesn't know the interface has a part with nothing in it. If `topic` has a program of its own below another, it is about that one.
   */
  async changes(topic: string, name: string, from: LogSessionSnapshot | StateRef | null, to: LogSessionSnapshot | StateRef, take: TakeChanges, { below = false }: { readonly below?: boolean } = {}): Promise<void> {
    this.#parts.life.assertOpen()
    return (await this.batchCalls()).changes(this.#parts.domains.domainOf(topic), topic, name, from, to, take, below, this.#parts.now())
  }

  /**
   * The domain's final state, for a batch program: where it lies (`changes`, `prove`), the root over all topics of batch programs, which `prove` leads to, the
   * cut, and the binding in force. It throws `SESSION_NOT_FINAL` with the reason while `queryFinal` would be `pending`.
   */
  async finalState(name = ROOT_TOPIC): Promise<BatchFinalState> {
    const domain = this.#parts.domains.domainOf(name)
    this.#parts.life.assertOpen()
    return (await this.batchCalls()).finalState(domain)
  }

  /**
   * A witness for what a final state has at `path`, or that it has nothing there: first the topic, then the way in the program's own tree. It leads to `root`,
   * the root over all topics of batch programs, and `check` of `@chronolog/state-tree` reads it. `at` is the final state now, or one that `finalState` gave:
   * it throws when the parts of that one are gone. `neighbours`: in a private domain, a witness that nothing is there shows the places of others.
   */
  async prove(name: string, path: Path, at: 'final' | StateRef, options?: { readonly neighbours?: boolean }): Promise<{ readonly root: Uint8Array; readonly cut?: FinalCut; readonly witness: Uint8Array; readonly path?: Path }> {
    const domain = this.#parts.domains.domainOf(name)
    this.#parts.life.assertOpen()
    return (await this.batchCalls()).prove(domain, path, at, options)
  }

  /** Branch hash and Merkle proof for `prefix` and everything below it. */
  async proveBranch(prefix: string, path: Path | null, at: 'final' | StateRef, options?: { readonly neighbours?: boolean }): Promise<{ readonly domainRoot: Uint8Array; readonly branchRoot: Uint8Array | null; readonly cut?: FinalCut; readonly path: Path; readonly witness: Uint8Array }> {
    const domain = this.#parts.domains.domainOf(prefix || ROOT_TOPIC)
    this.#parts.life.assertOpen()
    return (await this.batchCalls()).proveBranch(domain, prefix, path, at, options)
  }

  /** What program, config and notice hold at `topic` below a batch program at `atMs`, walking ancestors. */
  async held(topic: string, atMs = this.#parts.now(), at: 'live' | 'final' = 'live'): Promise<BatchHeld | null> {
    this.#parts.life.assertOpen()
    return (await this.batchCalls()).held(this.#parts.domains.domainOf(topic), topic, atMs, at)
  }

  /** What answers these calls, loaded with the first one. */
  batchCalls(): Promise<BatchCalls> {
    this.#batchCallsLoaded ??= import('./batch-calls.js').then(({ BatchCalls }) => new BatchCalls({
      states: this.#parts.states,
      programs: this.#parts.modulePrograms!,
      has: domain => this.#parts.domains.specs.has(domain),
      live: domain => this.#parts.domains.engines.get(domain)?.ahead,
      settled: domain => this.#parts.folding.settledEngines.get(domain)?.engine,
      flushed: async domain => { if (this.#parts.refolding.deferredFoldDomains.has(domain)) await this.#parts.refolding.flushDeferredFolds(domain) },
      atFinal: (domain, read) => this.#parts.final.atFinal(domain, read),
      logRows: (domain, count) => this.#parts.commands.logRows(domain, count),
      bindings: () => [...this.#parts.authority.view?.bindings(Number.MAX_SAFE_INTEGER).values() ?? []],
      interpreterRef: (name, topic) => this.#parts.programs.registryOf(this.#parts.domains.domainOf(topic))(name, Number.MAX_SAFE_INTEGER)?.ref ?? '',
      programFor: binding => this.#parts.programs.programFor(binding),
    }))
    this.#batchCallsLoaded.catch(() => { this.#batchCallsLoaded = null })
    return this.#batchCallsLoaded
  }
  #batchCallsLoaded: Promise<BatchCalls> | null = null
}

/** What `LogSession` hands on to `SessionBatchReads`. */
export type SessionBatchReadsCalls = Pick<SessionBatchReads, 'boundOf' | 'boundBelow' | 'batchTopics' | 'changes' | 'finalState' | 'prove' | 'proveBranch' | 'held'>
