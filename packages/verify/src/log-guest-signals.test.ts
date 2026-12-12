import { expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createAuthorityFact } from '@chronolog/peer-session'
import {
  connectLogService, createLog, createLogIdentity, createLogServiceHandler, openLogServiceHost, signHostRequest,
} from '@chronolog/peer-session/log-service'

it('public guest signal access follows policy changes over HTTP and on a cold relay without granting membership', async () => {
  const options = { identity: createLogIdentity(), store: new MemoryBytesStore() }
  const host = openLogServiceHost(options)
  const handler = createLogServiceHandler(host)
  const client = connectLogService('https://signals.test/log', {
    webSocket: false, fetch: async (url, init) => (await handler(new Request(url, init)))!,
  })
  const owner = createLogIdentity()
  const guest = createLogIdentity()
  const { logId } = await createLog(client, { creator: owner })
  for (const [who, allowed] of [['anyone', true], ['signed-in', false], ['anyone', true], [null, false]] as const) {
    const result = await client.submitAuthorityFact(logId, createAuthorityFact({
      logId, author: owner, authorTimeMs: Date.now(),
      assertions: [{ relation: 'guest_writes', guestWrites: who === null ? null : { who, topics: null } }],
    }))
    expect(result.ok).toBe(true)
    const poll = () => signHostRequest({ action: 'signal_poll', logId, signer: guest, issuedAtMs: Date.now(), body: {} })
    const cold = openLogServiceHost(options).service
    expect(await host.service.canReadLog(logId, guest.publicKeyHex)).toBe(allowed)
    expect(await cold.canReadLog(logId, owner.publicKeyHex)).toBe(true)
    if (allowed) {
      await expect(client.pollSignals(poll())).resolves.toMatchObject({ signals: [] })
      await expect(cold.authorizeSignalWatch(poll())).resolves.toMatchObject({ signerHex: guest.publicKeyHex })
    } else {
      await expect(client.pollSignals(poll())).rejects.toThrow('SIGNAL_UNAUTHORIZED')
      await expect(cold.authorizeSignalWatch(poll())).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    }
  }
})
