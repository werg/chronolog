import { MemoryBytesStore, ContentAddressedStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex?: string } }) => notaryPolicy(service.info().anchorKeyHex!, { slackMs: SLACK_MS, intervalMs: 0 })

// Remembers the account of the last write (null: none)
const LAST_ACCOUNT = `export default {
  reduce(state, tx) { return { ok: true, state: { last: tx.account === undefined ? null : tx.account } } },
  query(state) { return state }
}`

describe('tx.account: the account a write was signed in as', () => {
  it('every device of one account writes as it; a device without one, and anyone\'s write, as none; a signed-in guest as its own', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { settlement: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['who'] }],
      admissionPreset: 'attestedAdmission',
      trustedIssuers: [host.identity.publicKeyHex],
      defaultSelfAdmitRole: 'writer',
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(LAST_ACCOUNT), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'who', module, initialState: { last: null } })).ok).toBe(true)

    const open = async (identity: ReturnType<typeof createLogIdentity>) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await app.sync()
      return app
    }
    const attested = (id: ReturnType<typeof createLogIdentity>, accountId: string) =>
      ({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: id.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    const owned = await open(owner)
    const last = async () => { await owned.sync(); return (await owned.query<{ last: string | null }>('who', null)).last }

    // The owner's device joined without an account
    await (await owned.write('who', 'hi', 1)).finalized()
    expect(await last()).toBe(null)

    // Two devices of one person: one account
    const [laptopId, phoneId] = [createLogIdentity(), createLogIdentity()]
    const laptop = await open(laptopId)
    await laptop.join(attested(laptopId, 'acct:ada'))
    const phone = await open(phoneId)
    await phone.join(attested(phoneId, 'acct:ada'))
    await (await laptop.write('who', 'hi', 2)).finalized()
    expect(await last()).toBe('acct:ada')
    await (await owned.write('who', 'hi', 3)).finalized()
    expect(await last()).toBe(null)
    await phone.sync()
    await (await phone.write('who', 'hi', 4)).finalized()
    expect(await last()).toBe('acct:ada')

    // A signed-in guest writes as its credential's account; anyone's write as none
    await owned.setGuestWrites({ who: 'anyone', topics: ['who'] })
    const visitorId = createLogIdentity()
    const visitor = await open(visitorId)
    visitor.writeAsGuest({ accountId: 'acct:grace', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: visitorId.publicKeyHex, accountId: 'acct:grace', issuedAtMs: Date.now() }) })
    await (await visitor.write('who', 'hi', 5)).finalized()
    expect(await last()).toBe('acct:grace')
    const strangerId = createLogIdentity()
    const stranger = await open(strangerId)
    await (await stranger.write('who', 'hi', 6)).finalized()
    expect(await last()).toBe(null)
    await Promise.all([owned, laptop, phone, visitor, stranger].map(a => a.close()))
  }, 120_000)
})
