import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, expect, it } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { LogService } from './log-service-runtime.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch } from './log-session.js'

const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })

it('content that names a topic is sealed for the readers of that topic, in a log with several private domains', async () => {
  const owner = createLogIdentity(), service = createLogIdentity(), team = '55'.repeat(32), finance = '66'.repeat(32)
  const host = new LogService({ identity: service, store: new MemoryBytesStore() }), teamKey = generateEpochKey(), financeKey = generateEpochKey()
  const genesis = await createLog(host, {
    creator: owner, finality: notaryPolicy(host.info().voterId, { quietMs: 150, intervalMs: 0 }), trustedIssuers: [service.publicKeyHex],
    settings: { team: { readers: { group: team } }, finance: { readers: { group: finance } } },
    initialGroups: [groupEpoch(team, teamKey), groupEpoch(finance, financeKey)],
  })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  open.push(app)
  app.session.setGroupKey(team, teamKey)
  app.session.setGroupKey(finance, financeKey)
  await app.sync()

  const groups = new Set<string | undefined>()
  for (const topic of ['team/notes', 'finance/notes']) {
    const bytes = utf8(`for ${topic}`), label = topic.startsWith('team') ? team : finance
    for (const input of [bytes, [bytes]]) for (const deduplicate of input instanceof Uint8Array ? [false, true] : [false]) {
      const ref = await app.content.put(input, { topic, deduplicate })
      if (ref.profile !== 'authored-content-v1') throw new Error('private content was expected')
      expect(ref.epoch).toBe(app.session.authority!.latest().registers.groups.get(label)!.currentEpoch)
      groups.add(ref.group)
      expect(await app.content.get(ref)).toEqual(bytes)
    }
  }
  // The log's first private group is the one that a reference doesn't name
  expect(groups.size).toBe(2)
})
