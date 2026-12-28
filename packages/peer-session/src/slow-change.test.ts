/** A change of the log's rules on a slow line: a service that takes long to answer is asked once, whoever wants to send it. */
import { MemoryBytesStore } from '@chronolog/records'
import { expect, it, type TestContext } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, type LogServiceApi } from './log-session.js'
import { LogService } from './log-service-runtime.js'

/** An owner whose first change is held up at the service until `open` is called, or lost there. */
async function slowLine(context: TestContext) {
  const owner = createLogIdentity(), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: owner })
  const sent: string[] = [], line = { slow: false, open: () => {}, lose: false }
  const slow = new Proxy(host, {
    get(target, name, receiver) {
      const value = Reflect.get(target, name, receiver) as unknown
      if (typeof value !== 'function') return value
      if (name !== 'submitEntries') return (value as (...a: unknown[]) => unknown).bind(target)
      return async (...args: Parameters<LogServiceApi['submitEntries']>) => {
        sent.push(...args[1].items.map(item => Buffer.from(item.entry).toString('base64')))
        if (line.slow) {
          line.slow = false
          await new Promise<void>(resolve => { line.open = resolve })
          if (line.lose) throw new Error('fetch failed')
        }
        return target.submitEntries(...args)
      }
    },
  })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host: slow, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false }), { session } = app
  context.onTestFinished(() => app.close())
  await app.sync()
  sent.length = 0
  line.slow = true
  const friend = createLogIdentity()
  const change = session.submitAuthority([{ relation: 'admit', principalHex: friend.publicKeyHex }])
  await expect.poll(() => sent.length).toBe(1)
  /** How often the service was given the change. Its creator gives the log its interpreter meanwhile, which is another one. */
  const times = (): number => sent.filter(entry => entry === sent[0]).length
  // Past the second after which the links hear of it, too
  await new Promise(resolve => setTimeout(resolve, 1_100))
  const synced = app.sync()
  await new Promise(resolve => setTimeout(resolve, 100))
  return { session, times, line, change, synced }
}

it('a sync waits for the change that is on its way, and does not send it again', async context => {
  const { session, times, line, change, synced } = await slowLine(context)
  expect(times()).toBe(1)
  line.open()
  expect(await change).toMatchObject({ ok: true, sent: true })
  await synced
  expect(times()).toBe(1)
  expect(session.ownChanges().filter(own => own.state !== 'sent')).toEqual([])
})

it('a change whose first way was lost is sent by the sync that waited for it', async context => {
  const { times, line, change, synced } = await slowLine(context)
  line.lose = true
  line.open()
  expect(await change).toMatchObject({ ok: true })
  await synced
  expect(times()).toBe(2)
})
