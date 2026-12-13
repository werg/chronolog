import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import { AUTHORITY_DOMAIN, signJoinAttestation } from './datalog-authority.js'
import { bytesToHex } from '@chronolog/canonical'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

/** Keys go out on the final authority: learn what the others published, wait until it is final, then deliver. */
async function keysOut(app: LogApplicationSession): Promise<void> {
  await app.sync()
  await app.whenFinal(AUTHORITY_DOMAIN)
  await app.sync()
}

const NOTES_MOD = `
export default {
  reduce(state, tx) {
    const items = Array.isArray(state?.items) ? state.items : [];
    return { ok: true, state: { items: [...items, tx.payload?.text ?? ''] } };
  },
  query(state) {
    return state ?? { items: [] };
  },
};
`

describe('Milestone 3: narrow key-courier role', () => {
  it('lets an always-on agent deliver encrypted group keys without granting admin, bind, or admit powers', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const issuer = createLogIdentity({ accountId: 'issuer' })
    const owner = createLogIdentity({ accountId: 'owner' })
    const agent = createLogIdentity({ accountId: 'agent:helper' })
    const newcomer = createLogIdentity({ accountId: 'bob' })

    const genesis = await createLog(host, { settlement: quickFinality(host),
      creator: owner,
      trustedIssuers: [issuer.publicKeyHex],
      domains: [{ domain: 'notes', label: 'default', isDefaultDomain: true, topics: ['notes'] }],
    })

    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()
    const modRef = `cas:sha256-${await setupCas.put(utf8(NOTES_MOD), [], 'public')}`
    const setup = new LogSession({
      logId: genesis.logId,
      identity: owner,
      host,
      domains: genesis.domains,
      modules: { cas: setupCas, sandbox },
    })
    await setup.bootFromHost()
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module: modRef, imports: { 'app/notes': modRef } })).ok).toBe(true)

    const ownerApp = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    await ownerApp.sync()

    // Owner assigns `agent:helper` the narrow `key-courier` role (NOT `admin`!)
    const roleRes = await ownerApp.session.submitAuthority([
      { relation: 'account_role', accountId: 'agent:helper', role: 'key-courier' },
    ])
    expect(roleRes.ok).toBe(true)

    // Agent joins via issuer attestation
    const agentApp = await LogApplicationSession.open({
      genesis,
      identity: agent,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    const now = Date.now()
    const agentAttest = {
      issuerHex: issuer.publicKeyHex,
      issuedAtMs: now - 1000,
      expiresAtMs: now + 60_000,
      signatureHex: signJoinAttestation(issuer.signingSeed, {
        logId: genesis.logId,
        deviceHex: agent.publicKeyHex,
        accountId: 'agent:helper',
        issuedAtMs: now - 1000,
        expiresAtMs: now + 60_000,
      }),
    }
    await agentApp.join({ accountId: 'agent:helper', attestation: agentAttest })
    await keysOut(ownerApp) // Owner delivers current epoch key to the agent once its join is final
    await agentApp.sync()

    // Verify capability boundary: agent CAN deliver_keys/write/read, CANNOT admin/bind/admit!
    expect(agentApp.can('deliver_keys')).toBe(true)
    expect(agentApp.can('write')).toBe(true)
    expect(agentApp.can('read')).toBe(true)
    expect(agentApp.can('admin')).toBe(false)
    expect(agentApp.can('bind')).toBe(false)
    expect(agentApp.can('admit')).toBe(false)

    // Governance escalation is rejected by Datalog authority
    const escalate = await agentApp.session.submitAuthority([
      { relation: 'account_role', accountId: 'bob', role: 'admin' },
    ])
    expect(escalate.ok).toBe(false)

    // Owner goes offline! Now Bob joins and ONLY the key-courier agent is online to seal Bob's lockbox
    await ownerApp.close()
    await (await agentApp.write('notes', 'add', { text: 'hello from courier' })).materialized()

    const bobApp = await LogApplicationSession.open({
      genesis,
      identity: newcomer,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    const bobAttest = {
      issuerHex: issuer.publicKeyHex,
      issuedAtMs: now - 1000,
      expiresAtMs: now + 60_000,
      signatureHex: signJoinAttestation(issuer.signingSeed, {
        logId: genesis.logId,
        deviceHex: newcomer.publicKeyHex,
        accountId: 'bob',
        issuedAtMs: now - 1000,
        expiresAtMs: now + 60_000,
      }),
    }
    await bobApp.join({ accountId: 'bob', attestation: bobAttest })
    await keysOut(agentApp) // Courier sees Bob's wrap key and seals Bob's lockbox once final!
    await bobApp.sync()   // Bob unseals lockbox and decrypts the encrypted topic!

    const view = await bobApp.readView()
    expect(view.topic('notes')).toEqual({ items: ['hello from courier'] })
    view.release()

    await agentApp.close()
    await bobApp.close()
  })
  it('admits a keyring that is not online with its wrap key: members seal it keys once its admission is final, and it later opens them and seals them to a new device with nobody else online', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const issuer = createLogIdentity({ accountId: 'issuer' })
    const owner = createLogIdentity({ accountId: 'owner' })
    const keyring = createLogIdentity({ accountId: 'keyring:home' })
    const newcomer = createLogIdentity({ accountId: 'owner' })
    const genesis = await createLog(host, { settlement: quickFinality(host),
      creator: owner,
      trustedIssuers: [issuer.publicKeyHex],
      domains: [{ domain: 'notes', label: 'default', isDefaultDomain: true, topics: ['notes'] }],
    })
    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()
    const modRef = `cas:sha256-${await setupCas.put(utf8(NOTES_MOD), [], 'public')}`
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas: setupCas, sandbox } })
    await setup.bootFromHost()
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module: modRef, imports: { 'app/notes': modRef } })).ok).toBe(true)
    const ownerApp = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await ownerApp.sync()
    await (await ownerApp.write('notes', 'add', { text: 'before the keyring' })).finalized()
    // The keyring is not online: its admitter states its wrap key, and seals it the keys once that is final
    const wrapKeyHex = bytesToHex(keyring.wrapPublicKey)
    await ownerApp.admitMember({ principalHex: keyring.publicKeyHex, role: 'key-courier', accountId: 'keyring:home', wrapKeyHex })
    expect(await host.fetchLockbox(genesis.logId, 'default', 1, keyring.publicKeyHex)).toBeNull()
    await keysOut(ownerApp)
    expect(await host.fetchLockbox(genesis.logId, 'default', 1, keyring.publicKeyHex)).not.toBeNull()
    // A wrap key the member published itself is never replaced
    const stated = await ownerApp.session.submitAuthority([{ relation: 'member_wrap_key', principalHex: owner.publicKeyHex, wrapKeyHex }])
    expect(stated.ok).toBe(true)
    expect((await host.authorityRegisters(genesis.logId)).wrapKeys.get(owner.publicKeyHex)).toBe(bytesToHex(owner.wrapPublicKey))
    await ownerApp.close()

    // Nobody else online: a new device of the account joins and waits for keys
    const now = Date.now()
    const attestation = (identity: ReturnType<typeof createLogIdentity>, accountId: string) => ({
      issuerHex: issuer.publicKeyHex, issuedAtMs: now - 1000, expiresAtMs: now + 60_000,
      signatureHex: signJoinAttestation(issuer.signingSeed, { logId: genesis.logId, deviceHex: identity.publicKeyHex, accountId, issuedAtMs: now - 1000, expiresAtMs: now + 60_000 }),
    })
    const deviceApp = await LogApplicationSession.open({ genesis, identity: newcomer, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await deviceApp.join({ accountId: 'owner', attestation: attestation(newcomer, 'owner') })
    await deviceApp.sync()
    expect(deviceApp.status.awaitingKeys).toBeTruthy()
    // The keyring opens the log (its secret kept elsewhere, e.g. in Home), reads the keys and seals them to the device
    const keyringApp = await LogApplicationSession.open({ genesis, identity: keyring, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await keysOut(keyringApp) // once the device's join is final
    await deviceApp.sync()
    const view = await deviceApp.readView()
    expect(view.topic('notes')).toEqual({ items: ['before the keyring'] })
    view.release()
    await keyringApp.close()
    await deviceApp.close()
  })
})
