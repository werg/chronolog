import { normalizeBuildersState, normalizeSealsState, effectiveNormalizedRefutation, type JsonValue, type NormalizedSpecSeal } from '@chronolog/protocol'

export function isParanoid(admission: JsonValue | undefined): boolean {
  return admission !== null && admission !== undefined && typeof admission === 'object' && !Array.isArray(admission) &&
    (admission as Readonly<Record<string, JsonValue>>).mode === 'paranoid'
}

function countPinnedNormalizedVotes(
  votes: Readonly<Record<string, string>>,
  target: string | null,
  pinned: ReadonlySet<string>,
): number {
  if (target === null) return 0
  let agree = 0
  for (const [voter, out] of Object.entries(votes)) {
    if (pinned.has(voter) && out === target) agree++
  }
  return agree
}

function challengeRefutesSeal(
  ch: ReturnType<typeof normalizeBuildersState>['challenges'][string],
  seal: NormalizedSpecSeal,
  expectedFaultEngine?: string,
): boolean {
  if (seal.governance !== 'sealed') {
    return effectiveNormalizedRefutation(ch) !== null
  }
  const pinned = new Set(seal.verifierKeys ?? [])
  const threshold = seal.threshold ?? 1
  const faultEngine = expectedFaultEngine === undefined ? seal.engineRef : expectedFaultEngine
  let active = false
  for (const r of ch.rounds) {
    if (r.status === 'claim-refuted' || r.status === 'both-refuted') {
      if (countPinnedNormalizedVotes(r.votes, r.resolvedOutput, pinned) >= threshold) active = true
    } else if (r.status === 'claim-upheld') {
      if (countPinnedNormalizedVotes(r.votes, ch.claimedOutput, pinned) >= threshold) active = false
    }
  }
  const hasProof = ch.proof !== null
  if (ch.status === 'claim-refuted' || ch.status === 'both-refuted') {
    if (hasProof || countPinnedNormalizedVotes(ch.votes, ch.resolvedOutput, pinned) >= threshold) active = true
  } else if (ch.status === 'claim-upheld') {
    if (hasProof || countPinnedNormalizedVotes(ch.votes, ch.claimedOutput, pinned) >= threshold) active = false
  } else if (ch.status === 'faulted') {
    if (faultEngine.length > 0 && ch.fault === faultEngine) active = false
  }
  return active
}

/** Compute the sorted set of currently frozen topic names purely from topic state. */
//@ requires true
export function computeFrozenTopicsPure(topics: Readonly<Record<string, JsonValue>>): readonly string[] {
  const seals = normalizeSealsState(topics.$seals)
  const builders = normalizeBuildersState(topics.$builders)
  const paranoid = isParanoid(topics.$admission)
  const reducersRaw = topics.$reducers
  const reducersObj = (reducersRaw !== null && reducersRaw !== undefined && typeof reducersRaw === 'object' && !Array.isArray(reducersRaw))
    ? reducersRaw as Readonly<Record<string, JsonValue>>
    : undefined
  const topicBindings = reducersObj?.topics
  const importsMap = (reducersObj?.imports !== null && reducersObj?.imports !== undefined && typeof reducersObj?.imports === 'object' && !Array.isArray(reducersObj?.imports))
    ? reducersObj.imports as Readonly<Record<string, JsonValue>>
    : {}
  if (topicBindings === null || topicBindings === undefined || typeof topicBindings !== 'object' || Array.isArray(topicBindings)) {
    return []
  }
  const frozen = new Set<string>()
  for (const [topic, topicSpecs] of Object.entries(seals.specs)) {
    const binding = (topicBindings as Readonly<Record<string, JsonValue>>)[topic]
    if (binding === null || binding === undefined || typeof binding !== 'object' || Array.isArray(binding)) continue
    const bObj = binding as Readonly<Record<string, JsonValue>>
    const verifs = bObj.verifications
    const buildDrv = typeof bObj.derivation === 'string' ? bObj.derivation : null
    const rawMod = typeof bObj.module === 'string' ? bObj.module : null
    const aliasedVal = rawMod !== null ? importsMap[rawMod] : undefined
    const aliasedMod = typeof aliasedVal === 'string' ? aliasedVal : rawMod
    for (const [specId, seal] of Object.entries(topicSpecs)) {
      if (seal.onRefuted !== 'freeze' && !paranoid) continue
      if (verifs !== null && verifs !== undefined && typeof verifs === 'object' && !Array.isArray(verifs)) {
        const vref = (verifs as Readonly<Record<string, JsonValue>>)[specId]
        if (vref !== null && vref !== undefined && typeof vref === 'object' && !Array.isArray(vref)) {
          const drvRef = (vref as Readonly<Record<string, JsonValue>>).drvRef
          const outputRef = (vref as Readonly<Record<string, JsonValue>>).outputRef
          for (const ch of Object.values(builders.challenges)) {
            if (ch.drvRef === drvRef && ch.claimedOutput === outputRef && challengeRefutesSeal(ch, seal)) {
              frozen.add(topic)
            }
          }
        }
      }
      if (seal.kind === 'lean-cert' && buildDrv !== null && aliasedMod !== null) {
        const buildFaultEngine = seal.buildEngineRef ?? ''
        for (const ch of Object.values(builders.challenges)) {
          if (ch.drvRef === buildDrv && ch.claimedOutput === aliasedMod && challengeRefutesSeal(ch, seal, buildFaultEngine)) {
            frozen.add(topic)
          }
        }
      }
    }
  }
  return [...frozen].sort()
}
