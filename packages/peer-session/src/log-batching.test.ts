import { MemoryBytesStore } from '@chronolog/records'
import { verifyNotaryReceipt } from './log-notary.js'
import { signFact } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { LogService, createLog, createLogIdentity } from './log-session.js'

async function openLog(now: () => number) {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
  const owner = createLogIdentity()
  const genesis = await createLog(service, {
    creator: owner,
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['t'], order: 'arrival' }],
  })
  let n = 0
  const fact = () => signFact({ v: 1, author: owner.publicKey, authorTime: now() + n++, target: { kind: 'log', logId: genesis.logId }, label: 'public',
    parts: [{ kind: 'command', topic: 't', command: 'c', input: { n } }] }, owner.signingSeed)
  const submit = () => service.submitEntry(genesis.logId, { domain: 'app', publicFact: fact() })
  return { submit, genesis }
}

describe('notary batching', () => {
  it('authenticates each concurrent submission even when their receipt times tie', async () => {
    let ms = 100_000
    const { submit, genesis } = await openLog(() => ms)
    const receipts = (await Promise.all([submit(), submit(), submit()])).map(result => {
      if (!result.ok) throw new Error(result.code)
      const { receipt, factId } = result.entry
      expect(receipt).toMatchObject({ logId: genesis.logId, domain: 'app', factId, receivedAtMs: ms })
      expect(verifyNotaryReceipt(receipt, genesis.notaryPublicKeyHex)).toBe(true)
      return receipt
    })
    expect(new Set(receipts.map(r => r.factId)).size).toBe(3)
    ms++
    expect(await submit()).toMatchObject({ ok: true, entry: { receipt: { receivedAtMs: ms } } })
  })
})
