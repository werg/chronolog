import type { DomainAuthorHead } from '@chronolog/kernel'

/** A caller-supplied snapshot for standalone reducers. Maps cross the worker boundary by value. */
interface ExecutionPartition {
  readonly topics?: ReadonlyMap<string, string>
  readonly authors?: ReadonlyMap<string, DomainAuthorHead>
  readonly outcomes?: ReadonlyMap<string, 'accepted' | 'rejected'>
}

export interface ExecutionStateView {
  readonly public?: ExecutionPartition
  readonly private?: ExecutionPartition
}

export function publicExecutionView(view: ExecutionStateView | null): ExecutionStateView | null {
  return view?.public === undefined ? null : { public: view.public }
}

export function executionTopicHead(view: ExecutionStateView | null, topic: string): string | null {
  return view?.private?.topics?.get(topic) ?? view?.public?.topics?.get(topic) ?? null
}

export function executionReceipt(view: ExecutionStateView | null, opId: string): 'accepted' | 'rejected' | null {
  return view?.private?.outcomes?.get(opId) ?? view?.public?.outcomes?.get(opId) ?? null
}

/** For one author, timestamp and operation id order the two visible heads. */
export function executionAuthorHead(view: ExecutionStateView | null, author: string): DomainAuthorHead | null {
  const shared = view?.public?.authors?.get(author)
  const local = view?.private?.authors?.get(author)
  if (shared === undefined) return local ?? null
  if (local === undefined) return shared
  if (shared.authorTimestampMs !== local.authorTimestampMs) return shared.authorTimestampMs > local.authorTimestampMs ? shared : local
  return shared.opId > local.opId ? shared : local
}
