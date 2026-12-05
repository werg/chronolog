/** The one first-selected request rule shared by execution and explicit input derivations. */
export interface RequestBinding {
  readonly opId: string
  readonly payload: string
}
export interface RequestAttemptFact {
  readonly id: string
  readonly requestKey: string
  readonly intent: string
}
export type RequestAttemptKind = 'first' | 'retry' | 'conflict'
export interface SelectedRequestAttempt {
  readonly kind: RequestAttemptKind
  readonly first: string
}

export function classifyRequestAttempt(binding: RequestBinding | undefined, intent: string): RequestAttemptKind {
  return binding === undefined ? 'first' : binding.payload === intent ? 'retry' : 'conflict'
}

/** Input order is the pinned program's selected order, never physical arrival order. */
export function selectRequestAttempts(facts: readonly RequestAttemptFact[]): ReadonlyMap<string, SelectedRequestAttempt> {
  const bindings = new Map<string, RequestBinding>()
  const attempts = new Map<string, SelectedRequestAttempt>()
  for (const fact of facts) {
    if (attempts.has(fact.id)) throw new Error('REQUEST_SELECTION_DUPLICATE_FACT')
    const binding = bindings.get(fact.requestKey)
    const kind = classifyRequestAttempt(binding, fact.intent)
    if (kind === 'first') bindings.set(fact.requestKey, { opId: fact.id, payload: fact.intent })
    attempts.set(fact.id, { kind, first: binding?.opId ?? fact.id })
  }
  return attempts
}
