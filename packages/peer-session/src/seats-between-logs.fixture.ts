/** Two logs on a service, or on two: somebody's Home, and a page that goes by it (docs/SHOWN.md §1), for the tests of what the one hears of the other. */
import { MemoryBytesStore } from '@chronolog/records'
import { sourceValue } from '@chronolog/state-tree/shown'
import { expect } from 'vitest'
import type { GenesisSigners } from './authority-signers.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { LogEntrance } from './log-entrance.js'
import { createLog, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

export const SLACK = 200
const open: LogApplicationSession[] = [], services: LogService[] = []
export const closeAll = async (): Promise<void> => { for (const app of open.splice(0)) await app.close(); services.length = 0 }

export const service = (now?: () => number) => { const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), ...(now === undefined ? {} : { now, autoVote: false }) }); services.push(host); return host }
const within = (host: LogService, reach: () => boolean): LogService => new Proxy(host, { get(target, name) {
  const value = Reflect.get(target, name, target) as unknown
  return typeof value !== 'function' ? value : (...args: unknown[]) => { if (!reach()) throw new Error('OFFLINE'); return (value as (...a: unknown[]) => unknown).apply(target, args) }
} })
/** What a log's genesis says beside its creator. */
interface Begins { readonly signers?: Partial<GenesisSigners>; readonly creatorAccountId?: string; readonly finality?: ReturnType<typeof notaryPolicy> }
export async function log(host: LogService, owner: LogPrincipalIdentity, now?: () => number, begins: Begins = {}) {
  const genesis = await createLog(host, {
    creator: owner, finality: notaryPolicy(host.info().voterId, { quietMs: SLACK, intervalMs: 0 }), ...begins, ...(now === undefined ? {} : { createdAtMs: now() }), powers: [{ who: `pid:${host.identity.id}`, may: ['vouch'], at: '/' }],
  })
  /** `reach`: whether the service is within reach. */
  const device = async (identity: LogPrincipalIdentity, reach = () => true) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: within(host, reach), store: new MemoryBytesStore(), syncIntervalMs: 0, ...(now === undefined ? {} : { now }) })
    open.push(app)
    await app.sync()
    return app
  }
  return { genesis, host, device, owner: await device(owner) }
}
export const says = async (app: LogApplicationSession, ...assertions: AuthorityAssertion[]) => { expect(await app.session.submitAuthority(assertions)).toMatchObject({ ok: true }); await app.sync() }
export const goesBy = (home: string): AuthorityAssertion => {
  const { name, ...rule } = sourceValue('home', { of: [home, 'authority'], at: [['seats'], ['audience'], ['registers']], need: null, who: null, sample: null, old: null, age: null, stronger: 'follow', from: null })
  return { relation: 'source', at: '/', name: name as string, rule }
}
export const grant = (subject: string, role: string): AuthorityAssertion => ({ relation: 'power', who: subject, may: [`role:${role}`], at: '/' })
/** Take back all that somebody was given on the log. */
export const takes = (app: LogApplicationSession, subject: string): Promise<void> =>
  says(app, ...(app.session.authority!.latest().registers.powerOf.get(subject) ?? []).map((id): AuthorityAssertion => ({ relation: 'end', id })))
export const until = (what: () => unknown, is: unknown, timeout = 20_000) => expect.poll(what, { timeout, interval: 50 }).toEqual(is)

/** The group of the page that whoever is a writer in the Home fills. */
export const AT_HOME = 'grp:at-home'
/** Somebody's Home with Ann and Ben as members, and a page that lets in whoever is a writer there. */
export async function both(there = service(), here = there, { owner = createLogIdentity(), pageOwner = owner, begins }: { readonly owner?: LogPrincipalIdentity; readonly pageOwner?: LogPrincipalIdentity; readonly begins?: Begins } = {}) {
  const [ann, ben] = [createLogIdentity(), createLogIdentity()]
  const home = await log(there, owner, undefined, begins), page = await log(here, pageOwner)
  for (const who of [ann, ben]) await says(home.owner, { relation: 'admit', key: who.id, at: '/' }, grant(`pid:${who.id}`, 'writer'))
  await says(page.owner, goesBy(home.genesis.logId), { relation: 'group', at: '/', group: AT_HOME, filled: { log: 'home', audience: 'writer' } }, grant(AT_HOME, 'writer'))
  /** `signer`: who signs for the Home meanwhile. */
  const joins = async (who: LogPrincipalIdentity, signer = home.owner) => {
    const own = await home.device(who)
    await until(async () => { await signer.sync(); await own.sync(); return (await own.session.seatFor('home', ['writer'])) !== null }, true)
    const way = new LogEntrance({ host: here, logId: page.genesis.logId, identity: who })
    return { own, came: await way.join({ seatOf: own.session, source: 'home', audiences: ['writer'] }, own.session.seatSecrets) }
  }
  const writes = async (app: LogApplicationSession) => { await app.sync(); return app.can('write') }
  return { home, page, ann, ben, joins, writes }
}
