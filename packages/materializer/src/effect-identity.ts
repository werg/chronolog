import { applicationEffectId, type CommandRequestIdentity } from '@chronolog/protocol'

export interface InvocationEffectIdentity {
  readonly request: CommandRequestIdentity
  readonly prefix: string
}

/** Shared by emitted intentions, retained application rows and the sandbox context. */
export function invocationEffectId(identity: InvocationEffectIdentity, slot: unknown, generation: unknown = 0): string {
  if (typeof slot !== 'string' || slot.length === 0 || slot.length > 128 ||
      typeof generation !== 'number' || !Number.isSafeInteger(generation) || generation < 0) throw new Error('effect:identity_invalid')
  return applicationEffectId(identity.request, identity.prefix + slot, generation)
}
