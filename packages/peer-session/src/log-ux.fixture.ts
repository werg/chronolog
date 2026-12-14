import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

const messages = `export default {
  reduce(state, tx) {
    return { ok: true, state: [...state, { payload: tx.payload.arguments ?? tx.payload }] }
  },
  query(state) { return { events: state } },
}`

export async function openMessages(encrypted = false) {
  const identity = createLogIdentity()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const label = encrypted ? 'ab'.repeat(32) : 'public'
  const key = generateEpochKey()
  const genesis = await createLog(host, {
    creator: identity,
    // The service anchors alone with a short window, so writes become final within a test
    finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: 2_500, intervalMs: 0 }),
    domains: [{ domain: 'app', privacy: { content: encrypted ? { group: label } : 'public' }, isDefaultDomain: true, topics: ['messages'] }],
    ...(encrypted ? { initialGroups: [groupEpoch(label, key)] } : {}),
  })
  const open = async () => {
    const app = await LogApplicationSession.open({ identity, host, genesis, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    if (encrypted) app.session.setGroupKey(label, 1, key)
    await app.sync()
    return app
  }
  const session = await open()
  const module = 'cas:sha256-' + await session.cas.put(utf8(messages), [], 'public')
  const bound = await session.session.bindTopic({ domain: 'app', topic: 'messages', module, initialState: [] })
  if (!bound.ok) throw new Error(bound.code)
  await session.sync()
  return { session, open }
}
