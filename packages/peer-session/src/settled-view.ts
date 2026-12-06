import type { InputSettlementFrontier } from '@chronolog/authority/settlement'
import type { KernelReadView } from '@chronolog/materializer'
import type { ApplicationSession } from './session.js'

export interface SettledReadView {
  readonly kind: 'chronolog-settled-read-view/v1'
  readonly view: Awaited<ReturnType<ApplicationSession['readView']>>
  readonly settlement: InputSettlementFrontier
  readonly stability: 'prefix' | 'membership'
  covers(opId: string): boolean
  binding(topic: string): ReturnType<KernelReadView['binding']>
  release(): void
}
export type SettledReadViewResult = { readonly kind: 'settled'; readonly capture: SettledReadView }
  | { readonly kind: 'pending' | 'unsupported'; readonly reason: string }
const verified = new WeakSet<object>()
function freeze<T>(value: T): T {
  if (value !== null && typeof value === 'object') { for (const child of Object.values(value)) freeze(child); Object.freeze(value) }
  return value
}
/** Internal session mint; never exported from an SDK entrypoint. A copied tuple is not a capture. */
export function createSettledReadView(options: {
  readonly view: SettledReadView['view']
  readonly settlement: InputSettlementFrontier
  readonly stability: SettledReadView['stability']
  readonly includedOpIds: ReadonlySet<string>
  readonly binding: SettledReadView['binding']
}): SettledReadView {
  const included = new Set(options.includedOpIds)
  const result: SettledReadView = Object.freeze({ kind: 'chronolog-settled-read-view/v1', view: options.view,
    settlement: Object.isFrozen(options.settlement) ? options.settlement : freeze(structuredClone(options.settlement)), stability: options.stability,
    covers: (id: string) => included.has(id), binding: options.binding, release: () => options.view.release() })
  verified.add(result)
  return result
}
export function isSettledReadView(value: unknown): value is SettledReadView {
  return value !== null && typeof value === 'object' && verified.has(value)
}
