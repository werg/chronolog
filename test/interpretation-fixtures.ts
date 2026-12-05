import {
  bytesToHex, decisionConfigurationId, importSigningPrivateKey, signDecisionStatement, topicRevisionId, verifyDecisionCertificate,
  type DecisionCertificate, type DecisionConfiguration, type DecisionStatement, type DecisionTrustContext,
  type RevisionClaim, type SigningPrivateKey, type TopicRevision, type VerifiedRevision,
} from '@chronolog/protocol'

export const ref = (number: number): string => number.toString(16).padStart(64, '0')
export const revision = (overrides: Partial<TopicRevision> = {}): TopicRevision => ({
  format: 'chronolog-topic-revision/v1', logId: ref(1), topic: 'application', definition: ref(2),
  input: ref(3), plan: ref(4), completeState: ref(5), outcomes: ref(6), effectIntentions: ref(7),
  visibility: 'public', ...overrides,
})
export async function testSigningKeys(count = 4): Promise<readonly SigningPrivateKey[]> {
  return Promise.all(Array.from({ length: count }, (_, i) => importSigningPrivateKey(new Uint8Array(32).fill(i + 1))))
}
export function configuration(keys: readonly SigningPrivateKey[], overrides: Partial<DecisionConfiguration> = {}): DecisionConfiguration {
  return {
    format: 'chronolog-decision-configuration/v1', logId: ref(1), topic: 'application',
    profile: 'tendermint-bft', protocol: ref(20), definition: ref(2), epoch: ref(21),
    members: keys.map(key => bytesToHex(key.publicKey())), faults: 1, closureQuorum: null,
    claims: ['agreement', 'execution', 'governance', 'interpretation', 'readiness'], ...overrides,
  }
}
export function statement(config: DecisionConfiguration, value: TopicRevision, overrides: Partial<DecisionStatement> = {}): DecisionStatement {
  return {
    format: 'chronolog-decision/v1', logId: config.logId, topic: config.topic, profile: config.profile,
    configuration: decisionConfigurationId(config), epoch: config.epoch, position: 0, round: 0,
    predecessor: null, revision: topicRevisionId(value), plan: value.plan, completeState: value.completeState,
    claims: ['agreement', 'execution', 'interpretation'], context: {}, ...overrides,
  }
}
export function trust(config: DecisionConfiguration, requiredClaims: readonly RevisionClaim[] = ['interpretation']): DecisionTrustContext {
  return { configuration: config, expectedConfiguration: decisionConfigurationId(config), trustAnchor: ref(100),
    requiredClaims, inheritedAssumptions: ['genesis-authority'] }
}
export async function certificate(keys: readonly SigningPrivateKey[], value: DecisionStatement): Promise<DecisionCertificate> {
  return { format: 'chronolog-decision-certificate/v1', statement: value,
    signatures: await Promise.all(keys.map(key => signDecisionStatement(value, key))) }
}
export async function certify(
  keys: readonly SigningPrivateKey[], config: DecisionConfiguration, value: TopicRevision,
  overrides: Partial<DecisionStatement> = {}, requiredClaims: readonly RevisionClaim[] = ['interpretation'],
): Promise<VerifiedRevision> {
  const result = verifyDecisionCertificate(await certificate(keys, statement(config, value, overrides)), value, trust(config, requiredClaims))
  if (result.kind !== 'verified') throw new Error(JSON.stringify(result))
  return result.accepted
}
