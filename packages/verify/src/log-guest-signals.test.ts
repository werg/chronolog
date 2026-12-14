import { expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createAuthorityFact, signLogSignalFrame } from '@chronolog/peer-session'
import {
  connectLogService, createLog, createLogIdentity, createLogServiceHandler, openLogServiceHost, signHostRequest,
} from '@chronolog/peer-session/log-service'

it('public guest signal writes, but not watches, follow policy changes made over HTTP, on the relay and on a cold one, without granting membership', async () => {
  const options = { identity: createLogIdentity(), store: new MemoryBytesStore() }
  const host = openLogServiceHost(options)
  const handler = createLogServiceHandler(host)
  const client = connectLogService('https://signals.test/log', {
    signals: false, fetch: async (url, init) => (await handler(new Request(url, init)))!,
  })
  const owner = createLogIdentity()
  const guest = createLogIdentity()
  const { logId } = await createLog(client, { creator: owner, grants: [] })
  let seq = 0
  // Who writes without joining is a grant of `write` to `@anyone` or `@signed-in`; one replaces the last
  let held: string | null = null
  for (const [who, allowed] of [['@anyone', true], ['@signed-in', false], ['@anyone', true], [null, false]] as const) {
    const result = await client.submitAuthorityFact(logId, createAuthorityFact({
      logId, author: owner, authorTimeMs: Date.now(),
      assertions: [
        ...(held !== null ? [{ relation: 'revoke_grant' as const, subject: held, role: 'writer', target: 'page' }] : []),
        ...(who !== null ? [{ relation: 'grant' as const, subject: who, role: 'writer', target: 'page' }] : []),
      ],
    }))
    held = who
    expect(result.ok).toBe(true)
    const poll = () => signHostRequest({ action: 'signal_poll', logId, signer: guest, issuedAtMs: Date.now(), body: {} })
    const cold = openLogServiceHost(options).service
    expect(await host.service.canReadLog(logId, guest.publicKeyHex)).toBe(true)
    expect(await cold.canReadLog(logId, owner.publicKeyHex)).toBe(true)
    await expect(host.service.authorizeSignalWatch(poll())).resolves.toMatchObject({ signals: [] })
    await expect(cold.authorizeSignalWatch(poll())).resolves.toMatchObject({ signerHex: guest.publicKeyHex })
    const issuedAtMs = Date.now()
    // Frames go on the signal stream, which the host serves (a connection by request has none)
    expect(client.relaySignalFrame).toBeUndefined()
    const send = host.relaySignalFrame(logId, signLogSignalFrame(guest.signingSeed, {
      logId, author: guest.publicKeyHex, session: 'ab'.repeat(16), seq: ++seq, issuedAtMs, expiresAtMs: issuedAtMs + 30_000,
      topic: 'ping', to: null, body: { kind: 'clear', text: '0' },
    }).bytes, null)
    if (allowed) await expect(send).resolves.toHaveProperty('seq')
    else await expect(send).rejects.toThrow('SIGNAL_UNAUTHORIZED')
  }
})
