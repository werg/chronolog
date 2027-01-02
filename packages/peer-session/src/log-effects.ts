import { normalizeEffectProgram, type EffectProgramConfig } from '../../protocol/src/effect-values.js'
import { EFFECTS_PROGRAM_REF } from '@chronolog/protocol'
import { seedStandardModules } from '@chronolog/materializer/std-modules'
import type { LogApplicationSession } from './log-application.js'
import { ruleStatement } from './log-session-rules.js'
export { seedStandardModules }
export * from '../../protocol/src/effect-values.js'
export * from './effect-release.js'
export * from './effect-delivery.js'
/** The ids `ctx.effectId` gives a program, for a reader that holds the entry and no session. */
export { effectId } from '@chronolog/kernel'

/**
 * Put the closed `chronolog/effects` program on a page log's `topic` (default `effects`) and seal
 * it: a rule without ways, so nobody binds anything else there (needs `bind`, and `seal` or `govern` at the topic). It binds in the source topic's domain with the source
 * binding's import map and builtins, so its `ctx.query` reaches the source program, and its
 * signed binding config is `config` (`ctx.config`). `createSessionEffects` releases only
 * from a topic bound this way.
 */
export async function bindLogEffects(app: LogApplicationSession, config: EffectProgramConfig, topic = 'effects'): Promise<void> {
  if (!/^[A-Za-z][A-Za-z0-9_./-]{0,255}$/u.test(topic)) throw new Error('EFFECT_TOPIC_INVALID')
  const normalized = normalizeEffectProgram(config)
  if (normalized.source.topic === topic) throw new Error('EFFECT_SOURCE_RECURSION')
  const source = app.session.authority?.latest().registers.bindingOf(normalized.source.topic)
  if (source === undefined) throw new Error('EFFECT_SOURCE_UNBOUND')
  if (app.session.domainOf(topic) !== source.domain) throw new Error(`EFFECT_PARTITION_MISMATCH: ${topic} is not in the domain ${source.domain} of ${normalized.source.topic}`)
  await seedStandardModules(app.cas, ['chronolog/effects'])
  const bound = await app.session.bindTopic({ topic, module: EFFECTS_PROGRAM_REF, exportName: 'effects',
    imports: source.imports, builtins: source.builtins, initialState: {}, config: normalized })
  if (!bound.ok) throw Object.assign(new Error(`EFFECT_BIND_REFUSED:${bound.code}`), { code: bound.code })
  const sealed = await app.session.submitAuthority([ruleStatement({ at: topic, may: ['rebind'], ways: [] })])
  if (!sealed.ok) throw Object.assign(new Error(`EFFECT_SEAL_REFUSED:${sealed.code}`), { code: sealed.code })
}
