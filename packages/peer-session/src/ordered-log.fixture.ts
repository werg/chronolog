import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, admitAs } from './datalog-authority.js'
import { anchorBinding, finalityBinding } from './domain-records.js'
import { notaryPolicy, type SettlementPolicy } from './log-anchors.js'
import { give } from './entries.fixture.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLogIdentity, LogSession } from './log-session.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { nameOrderers, withPasskey } from './ordering-step.fixture.js'
import type { LogSessionOptions } from './log-session-types.js'
import { sequencerPolicy } from './settled-sequence.js'

export const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state as unknown[] : []), input] } },
}
export const TIMES = { quietMs: 200, intervalMs: 0 } as const
const BATCHES = { windowMs: 10_000, intervalMs: 0 } as const

interface Keys { readonly orderer: string; readonly owner: string; readonly second: string }
/** An owner, a writer, an orderer (a device that also holds the key that orders) and a second machine that only closes; `authority` names who makes the authority final. */
export async function orderedLog(authority: (keys: Keys) => SettlementPolicy) {
  const clock = { t: 1_000_000 }
  const [owner, writer, orderer, next, second] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const { genesis, entries: facts } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', signers: withPasskey(owner), createdAtMs: clock.t, finality: authority({ orderer: orderer.publicKeyHex, owner: owner.publicKeyHex, second: second.publicKeyHex }),
    domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'], finality: sequencerPolicy(orderingKeyOf(orderer).publicKeyHex, BATCHES) }],
    initialAuthority: [writer, orderer, next, second].flatMap(i => admitAs(i.publicKeyHex, 'writer')),
  })
  const settings = (identity: ReturnType<typeof createLogIdentity>, options: Partial<LogSessionOptions> = {}): LogSessionOptions => ({
    logId: genesis.logId, genesis, identity, orderingKey: orderingKeyOf(identity), domains: genesis.domains, programs: [LIST],
    initialBindings: [{ domain: 'notes', topic: 'list', programHash: LIST.hash, initialState: [] }], now: () => clock.t, gatherMs: 0, ...options,
  })
  const open = (...of: Parameters<typeof settings>) => new LogSession(settings(...of))
  /** A device that comes back to its own store. */
  const reopen = (...of: Parameters<typeof settings>) => LogSession.open(settings(...of))
  const [a, w, q, n, s2] = [open(owner), open(writer), open(orderer), open(next), open(second)]
  await give(a, AUTHORITY_DOMAIN, facts)
  const write = async (s: LogSession, text: string) => (await s.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: text })).factId
  clock.t += 10
  const gossip = async (...on: LogSession[]) => { for (const [i, x] of on.entries()) for (const y of on.slice(i + 1)) await reconcilePeerSessions(x, y) }
  const settle = async (...on: LogSession[]) => {
    for (let round = 0; round < 4; round++) {
      clock.t += TIMES.quietMs + 10
      for (const s of on) await s.publishVotes()
      await gossip(...on)
      for (const s of on) await s.publishBatches()
      await gossip(...on)
    }
  }
  await gossip(a, w, q, n, s2)
  /** The owner's device and passkey name `next` for the batches, and with `closes` for the authority. */
  const replace = async (closes: boolean) => {
    clock.t += 10
    await nameOrderers(a, { notes: finalityBinding(sequencerPolicy(orderingKeyOf(next).publicKeyHex, BATCHES)) }, clock.t,
      closes ? [{ relation: 'domain_finality', domain: AUTHORITY_DOMAIN, verifier: anchorBinding(notaryPolicy(next.publicKeyHex, TIMES)) }] : [])
  }
  return { clock, facts, open, reopen, ids: { owner, writer, orderer, next, second }, a, w, q, n, s2, write, gossip, settle, replace }
}


/** The texts that are final at `s`, in their order. */
export const finalTexts = (s: LogSession): unknown[] => s.finalCommands('notes', { limit: 100 }).map(c => (c.parts[0] as { input: unknown }).input)
