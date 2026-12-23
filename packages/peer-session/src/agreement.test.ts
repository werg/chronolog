import { readFile } from 'node:fs/promises'
import { expect, it } from 'vitest'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { MemoryBytesStore } from '@chronolog/records'
import { Agreement, type AgreementMessage } from './agreement.js'
import { Clock } from './committee-network.fixture.js'

it('keeps a member\'s second word only once more than a third named its answer first', async () => {
  const engine = await createWasiProtocolEngine({ bytes: await readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
  const journal = await ProtocolStepJournal.open({ store: new MemoryBytesStore(), logId: 'a'.repeat(64), signer: 'b'.repeat(3904), owner: 'test', expectedFence: 0, create: true })
  const agreement = await Agreement.open<AgreementMessage>({
    engine, journal, key: 'agree/test', weights: [1, 1, 1, 1], self: 0, first: 1, clock: new Clock(), timing: { proposeMs: 3_000, voteMs: 1_000, roundMs: 500 }, enter: step => { void step() },
    hooks: { propose: () => Promise.resolve(null), judge: () => Promise.resolve('valid'), keep: () => Promise.resolve(), proof: () => ({}), read: m => m, holds: () => true, say: () => null },
  })
  const prevote = (member: number, n: number): AgreementMessage => ({ kind: 'prevote', round: 0, member, answer: n.toString(16).padStart(64, '0'), backed: null })
  const hear = async (...words: AgreementMessage[]) => { for (const m of words) agreement.offer(m); await agreement.run() }
  await agreement.begin()
  await hear(prevote(3, 1))
  await hear(...Array.from({ length: 50 }, (_, i) => prevote(3, 2 + i)))
  // Nothing of it is kept to be tried again
  expect([agreement.waiting, agreement.holds(prevote(3, 2))]).toEqual([false, false])
  await hear(prevote(1, 2))
  expect(agreement.named).toBe(0)
  await hear(prevote(2, 2))
  expect(agreement.named).toBe(1)
  await hear(prevote(3, 2), prevote(3, 3))
  expect(agreement.prevotes(0, prevote(3, 2).answer!).map(m => m.member).sort()).toEqual([1, 2, 3])
  expect([agreement.waiting, agreement.holds(prevote(3, 3))]).toEqual([false, false])
  agreement.close()
})
