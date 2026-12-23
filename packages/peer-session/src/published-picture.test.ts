import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { contentRootOf } from './content-bytes.js'
import { signHostRequest } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity, generateEpochKey, groupEpoch, publishCheckpointClaim, type LogPrincipalIdentity, type LogServiceApi } from './log-session.js'
import { openPictures, type PictureQuestion, type PictureSet } from './picture.js'
import { checkedPicture, encodePicture } from './published-picture.js'

/** A page's first answers come with the log's first answer, from whoever publishes its checkpoints. */

const SLACK = 1_000, GROUP = '7'.repeat(64)
// The list is far larger than what goes along with a checkpoint
const LIST = `export default {
  reduce(state, tx) { return { ok: true, state: [...(state ?? []), { title: tx.payload.title, text: tx.payload.title.repeat(4000) }] } },
  query(state, input) { return input.all ? state : (state ?? []).map(note => note.title) },
}`
const ASKED: readonly PictureQuestion[] = [{ topic: 'notes', input: { all: false } }]
const opened: LogApplicationSession[] = []
afterEach(async () => { await Promise.all(opened.splice(0).map(app => app.close())) })

async function page({ sealed = false, asked = ASKED }: { readonly sealed?: boolean; readonly asked?: readonly PictureQuestion[] } = {}) {
  const clock = { t: Date.now() }, now = () => clock.t, key = generateEpochKey()
  const [owner, admin, reader] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const kept = new MemoryBytesStore(), host = new LogService({ identity: createLogIdentity(), store: kept, now, autoAnchor: false })
  const genesis = await createLog(host, {
    creator: owner, createdAtMs: clock.t, finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'], ...(sealed ? { privacy: { content: { group: GROUP } } } : {}) }],
    ...(sealed ? { initialGroups: [groupEpoch(GROUP, key)] } : {}),
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  expect((await setup.bindTopic({ domain: 'app', topic: 'notes', module: `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`, initialState: null })).ok).toBe(true)
  await setup.close()
  clock.t += 100
  const open = async (identity: LogPrincipalIdentity, { at = host, onPictures }: { readonly at?: LogServiceApi; readonly onPictures?: (set: PictureSet) => void } = {}) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: at, store: new MemoryBytesStore(), now, syncIntervalMs: 0, firstQueries: asked, ...(onPictures ? { onPictures } : {}) })
    opened.push(app)
    return app
  }
  const a = await open(owner)
  if (sealed) a.session.setGroupKey(GROUP, 1, key)
  for (const [who, role] of [[admin, 'admin'], [reader, 'reader']] as const) await a.admitMember({ principalHex: who.publicKeyHex, role, wrapKeyHex: bytesToHex(who.wrapPublicKey) })
  const settle = async (...apps: LogApplicationSession[]) => {
    for (let i = 0; i < 2; i++) {
      for (const app of [a, ...apps]) await app.sync()
      clock.t += SLACK + 1
      await host.anchor()
    }
    for (const app of [a, ...apps]) await app.sync()
  }
  const add = async (title: string) => { const op = await a.write('notes', 'add', { title }); await settle(); return op.id }
  const latest = async () => (await host.getLatestCheckpoint(genesis.logId, 'app', { reader: signHostRequest({ action: 'read', to: host.address, logId: genesis.logId, body: null, issuedAtMs: clock.t, signer: owner }) }))!
  return { clock, now, owner, admin, reader, kept, host, genesis, key, a, open, settle, add, latest }
}

/** `host`, and which calls it answered. After its first answer it gives none until `goOn`. */
function slow(host: LogServiceApi) {
  const calls: string[] = []
  let goOn = (): void => undefined
  const held = new Promise<void>(done => { goOn = done })
  const at = new Proxy(host, { get(target, name) {
    const value = Reflect.get(target, name, target) as unknown
    if (typeof value !== 'function') return value
    return async (...args: unknown[]) => {
      if (name !== 'boot') await held
      const answer = await (value as (...a: unknown[]) => unknown).apply(target, args)
      calls.push(String(name))
      return answer
    }
  } })
  return { at, calls, goOn }
}

describe('the picture beside a checkpoint', () => {
  it.each([{ sealed: false }, { sealed: true }])('comes with the first answer and costs no request: sealed $sealed', async ({ sealed }) => {
    const p = await page({ sealed })
    // The first time a member opens the page it stores its person's secret, whatever it asks for
    await (await p.open(p.reader)).caughtUp()
    for (const title of ['one', 'two', 'three']) await p.add(title)
    await p.a.publishCheckpoint()
    expect(p.a.pictureGaps.size).toBe(0)

    const { at, calls, goOn } = slow(p.host), sets: PictureSet[] = []
    let shown: (set: PictureSet) => void = () => undefined
    const first = new Promise<PictureSet>(done => { shown = done })
    const opening = p.open(p.reader, { at, onPictures: set => { sets.push(set); shown(set) } })
    const set = await first
    // It waited for nothing else
    expect(calls).toEqual(['boot'])
    expect(set).toMatchObject({ by: 'page', pictures: [{ domain: 'app', answers: [{ topic: 'notes', input: { all: false }, value: ['one', 'two', 'three'] }] }] })
    const [best] = await openPictures({ profileId: 'p', logId: p.genesis.logId, account: 'x', published: set, store: { get: () => Promise.resolve(null), put: () => Promise.resolve() } }).sets
    expect(best).toEqual(set)
    goOn()
    const app = await opening
    await app.caughtUp()
    expect(await app.query('notes', { all: false })).toEqual(['one', 'two', 'three'])
    expect(sets).toHaveLength(1)

    // A device that draws from none makes the same requests, and gets none
    const plain = slow(p.host)
    plain.goOn()
    const without = await p.open(p.reader, { at: plain.at })
    await without.caughtUp()
    await without.query('notes', { all: false })
    expect(calls).toEqual(plain.calls)
  })

  it('is sealed like its domain, and whoever does not read the domain gets none', async () => {
    const p = await page({ sealed: true })
    await p.add('the plan')
    await p.a.publishCheckpoint('app')
    const root = contentRootOf((await p.latest()).picture!)
    expect((await p.host.holdsContent(p.genesis.logId, [root])).held).toEqual([root])
    const all = await Promise.all((await p.kept.keys('')).map(async key => Buffer.from((await p.kept.get(key))!).toString('latin1')))
    expect(all.filter(text => text.includes('the plan'))).toEqual([])
    await expect(p.host.boot({ logId: p.genesis.logId, pictures: true })).rejects.toThrow(/^LOG_PRIVATE/u)
    expect(await p.host.publishedPictures(p.genesis.logId)).toBeNull()
  })

  it('has the same bytes from every publisher, whatever their role', async () => {
    const p = await page()
    await p.add('one')
    const b = await p.open(p.admin)
    await p.settle(b)
    const [mine, theirs] = await Promise.all([p.a, b].map(async app => (await app.session.exportCheckpoint('app', { firstQueries: ASKED }))!.picture!))
    expect(bytesToHex(encodePicture(theirs!))).toBe(bytesToHex(encodePicture(mine!)))
  })

  it('goes with an entry that is withdrawn, and the service keeps nothing of it', async () => {
    const p = await page()
    const secret = await p.add('a secret')
    await p.a.publishCheckpoint('app')
    const before = await p.latest(), root = contentRootOf(before.picture!)
    expect((await p.host.holdsContent(p.genesis.logId, [root])).held).toEqual([root])
    await p.a.withdraw([secret])
    await p.settle()
    // The next checkpoint has one without it
    const after = await p.latest()
    expect(after.picture === undefined ? null : contentRootOf(after.picture)).not.toBe(root)
    expect((await p.host.holdsContent(p.genesis.logId, [root])).held).toEqual([])
    const seen: PictureSet[] = [], app = await p.open(p.reader, { onPictures: set => seen.push(set) })
    await app.caughtUp()
    expect(JSON.stringify(seen)).not.toContain('a secret')
  })

  it('that is too large is left out whole, and the publisher is told', async () => {
    const p = await page({ asked: [{ topic: 'notes', input: { all: true } }] })
    for (const title of ['one', 'two', 'three', 'four']) await p.add(title)
    await p.a.publishCheckpoint('app')
    expect(p.a.pictureGaps.get('app')).toEqual([{ topic: 'notes', code: 'PICTURE_TOO_LARGE', bytes: expect.any(Number) as number }])
    expect([(await p.latest()).picture, (await p.latest()).claim.picture]).toEqual([undefined, null])
  })

  it('is taken only for the claim that names it', async () => {
    const p = await page()
    await p.add('one')
    await p.a.publishCheckpoint('app')
    const { claim, picture, throughMs, stateRoot } = await p.latest(), bytes = await p.a.content.get(picture!) as Uint8Array, { logId } = p.genesis
    expect(checkedPicture(claim, logId, bytes)).toMatchObject({ domain: 'app', answers: [{ value: ['one'] }] })
    // What the host puts into the page is the same
    expect(await p.host.publishedPictures(logId)).toEqual({ by: 'page', pictures: [checkedPicture(claim, logId, bytes)] })
    expect(checkedPicture({ ...claim, stateRoot: 'a'.repeat(64) }, logId, bytes)).toBeNull()
    expect(checkedPicture(claim, 'b'.repeat(64), bytes)).toBeNull()
    expect(checkedPicture(claim, logId, utf8(new TextDecoder().decode(bytes).replace('"app"', '"abc"')))).toBeNull()

    // The service checks that the claim, the picture and its content belong together, and who signs
    const publish = (signer: LogPrincipalIdentity, ref?: unknown) => publishCheckpointClaim(p.host, logId, { domain: 'app', throughMs, stateRoot, state: null, signer, ...(ref === undefined ? {} : { picture: ref as never }) })
    await expect(publish(p.owner, { ...(picture as { hash: string }), hash: 'c'.repeat(64) })).rejects.toThrow('CHECKPOINT_PICTURE_UNKNOWN')
    await expect(publish(p.reader, picture)).rejects.toThrow('CHECKPOINT_CLAIM_UNAUTHORIZED')
    await expect(p.host.publishCheckpoint(logId, { domain: 'app', throughMs, stateRoot, state: null, claim })).rejects.toThrow('CHECKPOINT_PICTURE_INVALID')
  })
})
