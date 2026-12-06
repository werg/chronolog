import { normalizeEffectProgram, type EffectProgramConfig } from '../../protocol/src/effect-values.js'
import { EFFECTS_PROGRAM_REF } from '../../protocol/src/effects-artifact.generated.js'
import { EFFECTS_PROGRAM_SOURCE } from '../../materializer/src/effects-program.generated.js'
import type { LogTopicSeed } from './genesis.js'
import type { JsonValue } from '@chronolog/protocol'
export { EFFECTS_PROGRAM_SOURCE, EFFECTS_PROGRAM_REF }
export interface EffectReleaseProgramSeed {
  readonly topic: string
  readonly imports: Readonly<Record<string, string>>
  readonly topics: Readonly<Record<string, LogTopicSeed>>
  readonly seals: {
    readonly reducers: readonly string[]
    readonly paths: readonly { readonly topic: string; readonly path: string; readonly mode: 'frozen' }[]
  }
}
/** Explicit genesis composition; importing ordinary sessions never loads or installs this program. */
export function effectReleaseProgram(config: EffectProgramConfig, topic = 'effects'): EffectReleaseProgramSeed {
  if (!/^[A-Za-z][A-Za-z0-9_./-]{0,255}$/u.test(topic)) throw new Error('EFFECT_TOPIC_INVALID')
  const normalized = normalizeEffectProgram(config)
  if (normalized.source.topic === topic) throw new Error('EFFECT_SOURCE_RECURSION')
  const module = 'app/effects'
  const binding: LogTopicSeed = { module: EFFECTS_PROGRAM_REF, export: 'effects', closedImports: true,
    config: normalized as unknown as JsonValue, initialState: {} }
  return { topic, imports: { [module]: EFFECTS_PROGRAM_SOURCE }, topics: { [topic]: binding },
    seals: { reducers: [topic], paths: [{ topic: '$reducers', path: 'runtime', mode: 'frozen' as const }] } }
}
