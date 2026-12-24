/**
 * What a session does only where members vote who may lie, or while they are there: closings that they agree on, histories by topic, and who is there. Its
 * code is loaded once a policy asks for it. Until then the session goes by votes alone, which never say anything else.
 */
import type { DomainDecisions, FactDecision, HeldFact } from './log-anchors.js'
import type * as MemberCode from './log-session-member-code.js'
import type { SessionClosings, SessionClosingsHost } from './log-session-closings.js'
import type { SessionPlaces, SessionPlacesHost } from './log-session-places.js'
import type { SessionPresence, SessionPresenceHost } from './log-session-presence.js'
import type { SessionTags, SessionTagsHost } from './log-session-tags.js'

/** Once one session has needed it, all have it. */
let code: typeof MemberCode | null = null

export interface SessionMembersHost {
  readonly closings: SessionClosingsHost
  readonly places: SessionPlacesHost
  readonly presence: SessionPresenceHost
  readonly tags: SessionTagsHost
  /** The code is there: decide these again. */
  ready(domains: readonly string[]): Promise<void>
}
export interface MemberVoting { readonly closings: SessionClosings; readonly places: SessionPlaces; readonly presence: SessionPresence; readonly tags: SessionTags }

export class SessionMembers {
  readonly #host: SessionMembersHost
  readonly #waiting = new Set<string>()
  #loading: Promise<void> | null = null
  #closed = false
  #on: MemberVoting | null = null

  constructor(host: SessionMembersHost) { this.#host = host }

  /** What this session has of it so far; null as long as nothing asked for it. */
  get on(): MemberVoting | null { return this.#on }

  /** The same for `domain`, which needs it. Null while it is being loaded: then `domain` is decided again. */
  for(domain: string): MemberVoting | null {
    if (this.#on !== null || this.#closed) return this.#on
    if (code !== null) {
      const { closings, places, presence, tags } = this.#host
      return this.#on = { closings: new code.SessionClosings(closings), places: new code.SessionPlaces(places), presence: new code.SessionPresence(presence), tags: new code.SessionTags(tags) }
    }
    this.#waiting.add(domain)
    this.#loading ??= import(/*! @chronolog-lazy */ './log-session-member-code.js').then(module => {
      code = module
      if (this.#closed) return
      const waiting = [...this.#waiting]
      this.#waiting.clear()
      return this.#host.ready(waiting)
    }).catch(() => { this.#loading = null })
    return null
  }

  /** Resolves once what was asked for so far is decided, if the code it needs can be had. */
  loaded(): Promise<void> { return this.#loading ?? Promise.resolve() }

  close(): void {
    this.#closed = true
    this.#on?.closings.close()
    this.#on?.places.close()
  }
}

/** What settles the times before those that votes decide now. */
export interface Settled {
  readonly throughMs: number
  of(fact: HeldFact): 'accepted' | 'refused'
}

/** What `decided` says by votes, with what `settled` says of the facts before them (`over`). */
export function withSettled(decided: DomainDecisions, settled: Settled, over: readonly HeldFact[]): DomainDecisions {
  return {
    ...decided, decisions: new Map<string, FactDecision>([...decided.decisions, ...over.map(fact => [fact.id, settled.of(fact)] as const)]),
    finalThroughMs: Math.max(decided.finalThroughMs ?? Number.NEGATIVE_INFINITY, settled.throughMs),
  }
}
