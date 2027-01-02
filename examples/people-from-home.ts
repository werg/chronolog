/** People in a page because of what they are in another log (docs/SHOWN.md §1). */
import assert from 'node:assert/strict'
import console from 'node:console'
import { createLogIdentity } from '@chronolog/peer-session'
import { LogEntrance } from '@chronolog/peer-session/entrance'
import { closeAll, newLog, openLog, service, soon } from './logs.ts'

const olga = createLogIdentity(), ann = createLogIdentity()
try {
  // A team's log, its Home, where Ann may write
  const home = await openLog(await newLog(olga), olga)
  await home.admit({ key: ann.id, gives: [{ may: ['role:writer'] }] })

  // A page. Whoever may write in the Home may write here
  const pageGenesis = await newLog(olga), page = await openLog(pageGenesis, olga)
  await page.setSource('home', { logId: home.logId })
  await page.fillGroup('grp:team', { log: 'home', audience: 'writer' })
  await page.give({ who: 'grp:team', may: ['role:writer'], at: '/' })

  // Ann comes in by herself: her Home is open on her device, and the page is told nothing about her
  const annsHome = await openLog(home.genesis, ann), entrance = new LogEntrance({ host: service, logId: page.logId, identity: ann })
  await soon(() => annsHome.session.seatFor('home', ['writer']), 'the Home signs who is in it')
  await entrance.join({ seatOf: annsHome.session, source: 'home', audiences: ['writer'] }, annsHome.session.seatSecrets)
  const annsPage = await openLog(pageGenesis, ann)
  assert.equal(annsPage.can('write'), true)
  console.log('Ann came in by her Home')

  // The Home lets her go. Nobody does anything in the page
  await home.removeDevice(ann.id)
  await soon(() => !page.isMember(ann.id), 'Ann is out of the page')
  console.log('and is out with it')
} finally {
  await closeAll()
}
