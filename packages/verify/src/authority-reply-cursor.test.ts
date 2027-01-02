import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN, createAuthorityEntry, createLog, createLogIdentity, LogService, LogSession, type LogServiceApi } from '@chronolog/peer-session'
import { handIn } from '../../peer-session/src/entries.fixture.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

describe('authority pages on write replies', () => {
  it('discards the delayed page when both the writer and its reopened copy must keep the newer cursor', async () => {
    let time = Date.now()
    const now = () => time
    const owner = createLogIdentity()
    const member = createLogIdentity().publicKeyHex
    const reader = createLogIdentity().publicKeyHex
    const service = new LogService({ identity: createLogIdentity(), autoVote: false, now })
    const page = await createLog(service, { creator: owner })
    let replyReady!: () => void
    let deliver!: () => void
    const pending = new Promise<void>(resolve => { replyReady = resolve })
    const delivery = new Promise<void>(resolve => { deliver = resolve })
    const cursors: string[] = []
    const host = new Proxy(service, { get(target, property) {
      if (property === 'submitEntries') return async (...args: Parameters<LogServiceApi['submitEntries']>) => {
        const results = await target.submitEntries(...args), result = results.at(-1)!
        if (args[1].domain !== AUTHORITY_DOMAIN) return results
        expect(result.ok && result.page).toBeTruthy()
        replyReady()
        await delivery
        return results
      }
      if (property === 'pullAfter') return (...args: Parameters<LogServiceApi['pullAfter']>) => {
        if (args[1] === AUTHORITY_DOMAIN) cursors.push(args[2])
        return target.pullAfter(...args)
      }
      const value = Reflect.get(target, property, target)
      return typeof value === 'function' ? value.bind(target) : value
    } })
    const store = new MemoryBytesStore()
    const open = (storage: MemoryBytesStore, connection: LogServiceApi) => LogSession.open({
      logId: page.logId, identity: owner, host: connection, genesis: page, store: storage, now,
    })
    const session = await open(store, host)
    await session.bootFromHost()
    time += 1
    const submitted = session.submitAuthority(admitAs(member, 'writer'))
    try {
      await Promise.race([pending, submitted])
      time += 1
      const newer = createAuthorityEntry({ logId: page.logId, author: owner, authorTimeMs: time,
        assertions: admitAs(reader, 'reader') })
      expect(await handIn(service, page.logId, { domain: 'authority', ...newer })).toMatchObject({ ok: true })
      await session.syncWithHost()
      const tip = (await service.pullAfter(page.logId, AUTHORITY_DOMAIN, '')).next
      cursors.length = 0
      deliver()
      expect(await submitted).toMatchObject({ ok: true })
      expect(cursors).toEqual([tip])
      const registers = session.authority!.latest().registers.toRecord()
      await session.close()
      const reopened = await open(store, host)
      await reopened.bootFromHost()
      expect(cursors.at(-1)).toBe(tip)
      expect(reopened.authority!.latest().registers.toRecord()).toEqual(registers)
      await reopened.close()
      const cold = await open(new MemoryBytesStore(), service)
      await cold.bootFromHost()
      expect(cold.authority!.latest().registers.toRecord()).toEqual(registers)
      await cold.close()
    } finally {
      deliver()
      await session.close()
    }
  })
})
