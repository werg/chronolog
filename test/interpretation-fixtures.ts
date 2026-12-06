import { importSigningPrivateKey, type SigningPrivateKey, type TopicRevision } from '@chronolog/protocol'

export const ref = (number: number): string => number.toString(16).padStart(64, '0')
export const revision = (overrides: Partial<TopicRevision> = {}): TopicRevision => ({
  format: 'chronolog-topic-revision/v1', logId: ref(1), topic: 'application', definition: ref(2),
  input: ref(3), plan: ref(4), completeState: ref(5), outcomes: ref(6), effectIntentions: ref(7),
  visibility: 'public', ...overrides,
})
export async function testSigningKeys(count = 4): Promise<readonly SigningPrivateKey[]> {
  return Promise.all(Array.from({ length: count }, (_, i) => importSigningPrivateKey(new Uint8Array(32).fill(i + 1))))
}
