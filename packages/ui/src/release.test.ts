import { gunzipSync, gzipSync } from 'node:zlib'
import { committeePolicy, createLogIdentity, generateEpochKey, groupEpoch } from '@chronolog/peer-session'
import { MemoryBytesStore, parseCasRef } from '@chronolog/peer-session/kernel'
import { createLog, LogApplicationSession, LogService } from '@chronolog/peer-session/log-service'
import { afterEach, beforeAll, describe, expect, it } from 'vitest'
import { makeApp, type AppModule } from './app.js'
import { checkers } from './lean.js'
import { appLaw, bindReleases, release, released, type Asks, type Checkers } from './release.js'
import { lawId } from '@chronolog/peer-session/log-service'
import { made, madeText } from './made.fixture.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

// `packages/ui/scripts/ui.ts` makes them: `spec Board`, then `release Board` and `take Board`
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- rows that are changed to what they may not be
type Row = Record<string, any>
let good: Uint8Array, spec: Uint8Array, program: string, both: Checkers
beforeAll(async () => { [good, spec, both] = [await made('Board.release'), await made('Board.spec.json'), await checkers()]; program = await madeText('Board.program') })
const closing: (() => unknown)[] = []
afterEach(async () => { for (const close of closing.splice(0).reverse()) await close() })

/** The release with something else in it, by somebody who can write whatever they like. */
function forged(change: (rows: Row[], id: (name: string) => number, of: (kind: string, name: string) => Row) => void): Uint8Array {
  const rows = gunzipSync(good).toString().split('\n').filter(Boolean).map(l => JSON.parse(l) as Row), names = [''], ids = new Map<string, number>()
  for (const r of rows) if (r['in'] !== undefined) { const n = r['str'] ?? r['num']; ids.set(names[r['in']] = (n.pre === 0 ? '' : `${names[n.pre]}.`) + (n.str ?? n.i), r['in']) }
  const id = (name: string) => ids.get(name) ?? (() => { throw new Error(`${name} isn't in the release`) })()
  change(rows, id, (kind, name) => rows.find(r => r[kind]?.name === id(name))!)
  return new Uint8Array(gzipSync(`${rows.map(r => JSON.stringify(r)).join('\n')}\n`))
}
/** Puts a row at the end, where everything that it may name has been said, with something else in it. */
const last = (rows: Row[], row: Row, kind: string, to: Row) => { rows.splice(rows.indexOf(row), 1); rows.push({ [kind]: { ...row[kind], ...to } }) }

async function log() {
  const people = [createLogIdentity(), createLogIdentity()] as const, host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: people[0], finality: committeePolicy([people[0].publicKeyHex], 1, { quietMs: 0, intervalMs: 0 }), initialAuthority: admitAs(people[1].id, 'writer') })
  const [ann, ben] = await Promise.all(people.map(async identity => {
    const app = await LogApplicationSession.open({ genesis, host, identity, store: new MemoryBytesStore(), checkpoints: { trust: 'none', publishEvery: 0 } })
    closing.push(() => app.close())
    return app
  })) as [LogApplicationSession, LogApplicationSession]
  await ann.sync(); await bindReleases(ann, 'app', both, spec); await ann.sync(); await ben.sync()
  return { ann, ben }
}
/** A log that only its members can read. A device opened by `open` goes by the states that an administrator signed. */
async function sealed() {
  const ann = createLogIdentity(), group = '7'.repeat(64), key = generateEpochKey(), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: ann, finality: committeePolicy([ann.publicKeyHex], 1, { quietMs: 0, intervalMs: 0 }), initialGroups: [groupEpoch(group, key)],
    settings: { '/': { readers: { group } } } })
  const open = async () => {
    const app = await LogApplicationSession.open({ genesis, host, identity: ann, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { publishEvery: 0, checkEntries: 0 } })
    closing.push(() => app.close()); app.session.setGroupKey(group, key); await app.sync(); await app.caughtUp()
    return app
  }
  return open
}
let n = 0
const id = () => (++n).toString(16).padStart(32, '0')

describe('a log that asks for a proof', () => {
  it('has the program that the kernel read, on every device', async () => {
    const { ann, ben } = await log(), done = await release(ann, 'app', id(), good)
    expect(new TextDecoder().decode((await ann.content.get(parseCasRef(done.program)))!)).toBe(program)
    await ann.sync(); await ben.sync()
    expect(await ben.query('app', null)).toEqual(done)
    expect(new TextDecoder().decode((await ben.content.get(parseCasRef(done.program)))!)).toBe(program)
    // App release was let in via Chronolog's unified `showLaw` and verified on every syncing device
    const asks = ann.session.bindings().find(b => b.topics.includes('app'))!.config as Asks
    expect(ben.session.isLawShown(parseCasRef(done.release), lawId(appLaw(asks)), 'app')).toBe(true)
    expect(ben.session.shownLaw(parseCasRef(done.release), lawId(appLaw(asks)), 'app')?.output).toBe(parseCasRef(done.program))
    // Submitting a raw `{ release }` command for an unshown hash is REFUSED by RELEASE_REDUCER (`ctx.lawShown`)
    const fakeRef = `cas:sha256-${'1'.repeat(64)}`
    const direct = await (await ann.submit({ updates: [{ topic: 'app', command: 'release', input: { release: fakeRef } }], operationId: id() })).materialized()
    expect(direct).toMatchObject({ outcome: 'rejected', rejectionCode: expect.stringContaining('app:not_proved') })
    // Whoever may write in the app may not say what the app is
    await expect(release(ben, 'app', id(), good)).rejects.toMatchObject({ code: 'AUTHORITY_ASK:bind@topic:app', lacks: { word: 'bind', at: 'topic:app' } })
  }, 60_000)

  it('has it in a private log too, on a device that never ran the check', async () => {
    const open = await sealed(), first = await open()
    await bindReleases(first, 'app', both, spec); await release(first, 'app', id(), good); await first.sync(); await first.publishCheckpoint()
    const later = await open(), app = await released('app', 'Board', async code => ({ code }) as unknown as AppModule).get(later)
    expect(app?.code).toBe(makeApp(program, 'Board').device)
  }, 60_000)

  const cases: [string, string, () => Uint8Array][] = [
    ['an axiom in place of the proof', 'app:not_proved: disallowed_axiom:Board.keeps', () => forged((rows, _, of) => { const r = of('thm', 'Board.keeps'), { name, type, levelParams } = r['thm']; rows[rows.indexOf(r)] = { axiom: { name, type, levelParams, isUnsafe: false } } })],
    ['another promise', 'app:not_proved: not_as_pinned:Board.promise', () => forged((rows, _, of) => last(rows, of('def', 'Board.promise'), 'def', { value: of('def', 'Board.app')['def'].value }))],
    ['another function where a browser has its own', 'app:not_proved: not_as_pinned:List.map', () => forged((rows, _, of) => last(rows, of('def', 'List.map'), 'def', { value: of('def', 'List.map')['def'].type }))],
    ['a definition of its own among the library\'s', 'app:not_proved: not_known_to_the_spec:Ui.mine', () => forged((rows, id, of) => {
      const name = Math.max(...rows.map(r => r['in'] ?? 0)) + 1; rows.push({ in: name, str: { pre: id('Ui'), str: 'mine' } }, { def: { ...of('def', 'Ui.View.comes')['def'], name, all: [name] } })
    })],
    ['no proof', 'app:not_proved: missing:Board.keeps', () => forged((rows, _, of) => { rows.splice(rows.indexOf(of('thm', 'Board.keeps')), 1) })],
    // The first kernel goes by its pins for these. The second takes what it computes by itself only with the proofs
    ['less than the second kernel asks', 'app:not_proved: not_known:', () => { const { pins } = JSON.parse(new TextDecoder().decode(spec)) as { pins: Record<string, string | null> }; return forged((rows, id) => {
      const pinned = new Set(Object.keys(pins).flatMap(name => { try { return [id(name)] } catch { return [] } })); for (const { thm } of rows) if (thm && pinned.has(thm.name)) thm.value = thm.type
    }) }],
    ['something that is no export', 'app:not_proved: ', () => new Uint8Array(gzipSync('hello\n'))], ['something that isn\'t even compressed', 'app:not_proved: ', () => new TextEncoder().encode('hello')],
  ]
  it('has no app before there is a release, bound or not', async () => {
    const { ann } = await log()
    expect(await released('app', 'Board').get(ann)).toBeNull()
    expect(await released('nothing', 'Board').get(ann)).toBeNull()
  }, 60_000)
  it('takes nothing else', async () => {
    const { ann } = await log(), before = await release(ann, 'app', id(), good)
    for (const [what, why, bytes] of cases) await expect(release(ann, 'app', id(), bytes()), what).rejects.toThrow(why)
    expect(await ann.query('app', null)).toEqual(before)
  }, 60_000)
})
