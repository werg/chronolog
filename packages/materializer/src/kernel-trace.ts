import type { OperationVisibility } from '@chronolog/protocol'

export interface KernelTraceEvent {
  readonly action: 'apply-accepted' | 'apply-rejected' | 'seal-updated' | 'refutation-frozen'
  readonly opId: string
  readonly visibility: OperationVisibility
  readonly topics: readonly string[]
  readonly code?: string
  readonly paranoid: boolean
  readonly frozenTopics: readonly string[]
}
