/** A page whose program follows a release line (docs/SHOWN.md §3). */
import assert from 'node:assert/strict'
import console from 'node:console'
import { createLogIdentity, notaryPolicy } from '@chronolog/peer-session'
import { createReleaseChannelLog, RELEASE_STREAMS, ReleaseChannelClient } from '@chronolog/pack'
import { bind, closeAll, newLog, openLog, publish, service, soon } from './logs.mjs'

const maker = createLogIdentity(), owner = createLogIdentity(), ann = createLogIdentity(), stream = RELEASE_STREAMS.dev
const notes = mark => `export default {
  reduce(state, tx) { return { ok: true, state: { ...state, [tx.payload.id]: tx.payload.text + '${mark}' } } },
  query(state) { return state },
}`
try {
  // Where the program is released
  const releases = await openLog(await createReleaseChannelLog(service, { creator: maker, finality: notaryPolicy(service.info().voterId, { slackMs: 200, intervalMs: 0 }) }), maker)
  const channel = await ReleaseChannelClient.bind(releases)
  const release = async (version, code) => {
    await channel.stage(stream, [{ key: 'pkg/notes', version, commitSha: '1'.repeat(40), pkgRef: await publish(releases, code), stateSchemaVersion: '1' }])
    await soon(() => channel.sign(), 'the release is final and signed')
  }
  await release('1.0.0', notes(''))

  // A page that follows it, from the release that is out now
  const page = await openLog(await newLog(owner, ['notes']), owner), [[, first]] = await channel.streamEntries(stream)
  await page.setSource('desk', { logId: releases.logId, domain: 'release', topics: ['releases'] })
  await bind(page, 'notes', notes(''), {
    follows: { source: 'desk', path: ['topic', 'releases', 'streams', stream, 'pkg/notes'], seq: first.seq, stateSchemaVersion: first.stateSchemaVersion },
  })
  await page.admitMember({ principalHex: ann.id, role: 'writer' })

  // Ann writes here and administers nothing. Her app opens the release log beside the page
  const annsPage = await openLog(page.genesis, ann)
  annsPage.hearFrom(await openLog(releases.genesis, ann))
  await release('1.1.0', notes('!'))
  await soon(() => annsPage.followedReleases()[0].line.seq > first.seq, 'the new release runs')
  await annsPage.write('notes', 'add', { id: 'a', text: 'hello' })
  assert.deepEqual(await annsPage.query('notes', null), { a: 'hello!' })
  console.log('1.1.0 runs, and nobody had to do anything')
  // What people should hear of, each once: a release that could not take over the state, was taken back, or waits for an administrator
  assert.deepEqual(await annsPage.releaseNotices(), [])
} finally {
  await closeAll()
}
