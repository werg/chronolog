import { normalizeEffectProgram, type EffectProgramConfig } from '../../protocol/src/effect-values.js'
import { EFFECTS_PROGRAM_REF } from '@chronolog/protocol'
import { EFFECTS_PROGRAM_SOURCE } from '@chronolog/materializer'
import { utf8 } from '@chronolog/canonical'
import type { LogApplicationSession } from './log-application.js'
export { EFFECTS_PROGRAM_SOURCE }
export * from '../../protocol/src/effect-values.js'
export * from './effect-release.js'
export * from './effect-delivery.js'
/**
 * The ids `ctx.effectId` gives a program, for a reader that holds the signed request and no session.
 * The request's topic is `application`; its `commandId` is the one the fact signs, or the fact's
 * intent id (`computeIntentId`) when it signs none.
 */
export { applicationEffectId, commandRequestKey, type CommandRequestIdentity } from '@chronolog/protocol'

/**
 * Put the closed `chronolog/effects` program on a page log's `topic` (default `effects`) and seal
 * its `bind` (needs `bind` and `admin`). It binds in the source topic's domain with the source
 * binding's import map and builtins, so its `ctx.query` reaches the source program, and its
 * signed binding config is `config` (`ctx.config`). `LogApplicationSession.effects()` releases only
 * from a topic bound this way.
 */
export async function bindLogEffects(app: LogApplicationSession, config: EffectProgramConfig, topic = 'effects'): Promise<void> {
  if (!/^[A-Za-z][A-Za-z0-9_./-]{0,255}$/u.test(topic)) throw new Error('EFFECT_TOPIC_INVALID')
  const normalized = normalizeEffectProgram(config)
  if (normalized.source.topic === topic) throw new Error('EFFECT_SOURCE_RECURSION')
  const source = app.session.authority?.latest().registers.bindings.get(normalized.source.topic)
  if (source === undefined) throw new Error('EFFECT_SOURCE_UNBOUND')
  if ((await app.cas.put(utf8(EFFECTS_PROGRAM_SOURCE), [], 'public')) !== EFFECTS_PROGRAM_REF.slice('cas:sha256-'.length)) throw new Error('EFFECT_PROGRAM_REF_MISMATCH')
  const bound = await app.session.bindTopic({ domain: source.domain, topic, module: EFFECTS_PROGRAM_REF, exportName: 'effects',
    imports: source.imports, builtins: source.builtins, initialState: {}, config: normalized })
  if (!bound.ok) throw Object.assign(new Error(`EFFECT_BIND_REFUSED:${bound.code}`), { code: bound.code })
  const sealed = await app.session.submitAuthority([{ relation: 'seal', action: 'bind', resource: topic }])
  if (!sealed.ok) throw Object.assign(new Error(`EFFECT_SEAL_REFUSED:${sealed.code}`), { code: sealed.code })
}
