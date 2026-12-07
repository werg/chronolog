import { MemoryBytesStore } from '@chronolog/records'
import type { DomainProgram } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { signHostRequest } from './datalog-authority.js'
import { connectLogService, createLogServiceHandler, openLogServiceHost } from './log-service.js'
import {
  LogService,
  LogSession,
  activateForeignImport,
  admitPrincipal,
  createLog,
  createLogIdentity,
  createTakeover,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  signTakeover,
  verifyAuthorityBinding,
  verifyGroupEpochProof,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
} from './log-session.js'

const notes: DomainProgram = {
  hash: 'n'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

const clock = { ms: Date.now() }
const now = () => clock.ms
const service = () => new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
/** A signed request to export a log, as someone who may take it over (or an admin) makes it. */
const exportRequest = (logId: string, signer: LogPrincipalIdentity) => signHostRequest({ action: 'export_log', logId, body: {}, issuedAtMs: now(), signer })

/** A source log on `a` with an exported view, and a log on `c` that imports it. */
async function setup(takeover?: { readonly governedSigners: readonly string[]; readonly governedThreshold: number; readonly timedStandbys?: readonly string[]; readonly timedDelayMs?: number }) {
  const a = service()
  const c = service()
  const owner = createLogIdentity({ accountId: 'acct:owner' })
  const admins = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const member = createLogIdentity()
  const group = 'f'.repeat(64)
  const key = generateEpochKey()
  const source = await createLog(a, {
    creator: owner,
    domains: [
      { domain: 'scores', label: 'public', isDefaultDomain: true, topics: ['scores'], order: 'arrival' },
      { domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' },
    ],
    initialGroups: [groupEpoch(group, key)],
    takeover: takeover ?? { governedSigners: admins.map(x => x.publicKeyHex), governedThreshold: 2 },
  })
  await admitPrincipal(a, source.logId, {
    admitter: owner,
    principalHex: member.publicKeyHex,
    role: 'writer',
    lockboxes: [await sealGroupLockbox({ logId: source.logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: member.publicKeyHex, recipientWrapPublicKey: member.wrapPublicKey })],
  })
  const publish = (host: LogService, score: number) =>
    host.publishExportedView(
      source.logId,
      signHostRequest({
        action: 'publish_export',
        logId: source.logId,
        body: { domain: 'scores', viewName: 'scores', entries: [['alice', new Uint8Array([score])]] },
        issuedAtMs: now(),
        signer: owner,
      }),
    )
  const target = await createLog(c, { creator: owner })
  const importCut = (statement: Parameters<typeof activateForeignImport>[2]['statement'], takeovers: Parameters<typeof activateForeignImport>[2]['takeovers'] = [], alias = 'scores') =>
    activateForeignImport(c, target.logId, {
      activator: owner,
      alias,
      sourceLogId: source.logId,
      viewName: 'scores',
      sourceGenesis: source,
      statement,
      takeovers,
    })
  return { a, c, owner, admins, member, group, key, source, target, publish, importCut }
}

function memberSession(host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity) {
  return new LogSession({
    logId: genesis.logId,
    identity: who,
    host,
    domains: genesis.domains,
    programs: [notes],
    initialBindings: [
      { domain: 'scores', topic: 'scores', programHash: notes.hash, initialState: [] },
      { domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] },
    ],
  })
}

describe('sequencer takeover', () => {
  it('hands a log to a new sequencer, which goes on with its members, keys and views; imports follow it', async () => {
    const { a, c, admins, member, group, source, target, publish, importCut } = await setup()
    const firstCut = await publish(a, 1)
    await importCut(firstCut.statement)

    // Two of the three governed signers hand the log to service B, as of A's latest statements
    const b = service()
    const transfer = await a.exportLog(exportRequest(source.logId, admins[0]!))
    clock.ms += 1_000
    const takeover = signTakeover(
      await createTakeover({ transfer, successorHex: b.identity.publicKeyHex, signers: [admins[0]!], timeMs: now() }),
      admins[2]!,
    )
    await b.adoptLog({ transfer, takeovers: [takeover] })
    expect(await b.takeoversOf(source.logId)).toHaveLength(1)

    // Members boot from B as thin clients: the authority root is bound through the takeover
    const session = memberSession(b, source, member)
    const booted = await session.bootFromHost()
    expect(booted.unwrappedLockboxCount).toBe(1)
    const boot = await b.boot({ logId: source.logId })
    expect(verifyAuthorityBinding(source, boot.authorityStatement, boot.authorityRoot)).toBe(false)
    expect(verifyAuthorityBinding(source, boot.authorityStatement, boot.authorityRoot, boot.takeovers)).toBe(true)
    expect(verifyGroupEpochProof(source, group, 1, await b.proveGroupEpoch(source.logId, group, 1)).keyCommitment).toMatch(/^[0-9a-f]+$/u)

    // B sequences the next epoch: writes go on at the next positions
    session.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after takeover' }, authorTimeMs: now() })
    expect((await session.syncWithHost()).pushedCount).toBe(1)
    const pulled = await b.pullAfter(source.logId, 'scores', 0)
    expect(pulled.authorityStatement.epoch).toBe(2)

    // B publishes a new cut; the importing log follows it through the takeover
    const secondCut = await publish(b, 2)
    expect(secondCut.statement.epoch).toBe(2)
    await expect(importCut(secondCut.statement)).rejects.toThrow(/not signed by the source sequencer of its epoch/u)
    await importCut(secondCut.statement, [takeover])
    const imported = await c.boot({ logId: target.logId })
    expect(imported.authorityStatement.links.foreignImports?.['scores']?.height).toBe(secondCut.height)

    // A, unaware, keeps signing in the old epoch: its later cuts are void, before and after the relay
    const staleCut = await publish(a, 9)
    expect(staleCut.statement.epoch).toBe(1)
    await expect(importCut(staleCut.statement, [takeover])).rejects.toThrow(/not signed by the source sequencer/u)
    await expect(importCut(staleCut.statement, [takeover], 'fresh')).rejects.toThrow(/not signed by the source sequencer/u)
    // The cut A signed before the takeover still holds for a new import
    await importCut(firstCut.statement, [takeover], 'older')

    // B restarted on its store knows the log is its own, and keeps sequencing it
    const restarted = new LogService({ identity: b.identity, store: b.store, now })
    expect(await restarted.takeoversOf(source.logId)).toHaveLength(1)
    const again = memberSession(restarted, source, member)
    expect((await again.bootFromHost()).unwrappedLockboxCount).toBe(1)
    again.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after restart' }, authorTimeMs: now() })
    expect((await again.syncWithHost()).pushedCount).toBe(1)
  })

  it('refuses a takeover the clause does not authorise, and a transfer that is not the anchor', async () => {
    const { a, owner, admins, source } = await setup()
    const b = service()
    const transfer = await a.exportLog(exportRequest(source.logId, admins[0]!))
    const outsider = createLogIdentity()
    // One governed signer is below the threshold of two; an outsider never counts
    for (const signers of [[admins[0]!], [admins[0]!, outsider]]) {
      const t = await createTakeover({ transfer, successorHex: b.identity.publicKeyHex, signers, timeMs: now() })
      await expect(b.adoptLog({ transfer, takeovers: [t] })).rejects.toThrow(/too few governed signers/u)
    }
    // Handed to someone else: B is not the successor
    const elsewhere = await createTakeover({ transfer, successorHex: outsider.publicKeyHex, signers: admins.slice(0, 2), timeMs: now() })
    await expect(b.adoptLog({ transfer, takeovers: [elsewhere] })).rejects.toThrow(/ADOPT_NOT_SUCCESSOR/u)
    // A transfer from after the anchor is not the log the takeover goes on from
    const takeover = await createTakeover({ transfer, successorHex: b.identity.publicKeyHex, signers: admins.slice(0, 2), timeMs: now() })
    await admitPrincipal(a, source.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' })
    const later = await a.exportLog(exportRequest(source.logId, admins[0]!))
    expect(later.anchor.height).toBe(transfer.anchor.height + 1)
    await expect(b.adoptLog({ transfer: later, takeovers: [takeover] })).rejects.toThrow(/ADOPT_ANCHOR_MISMATCH/u)
    // A forged record is caught by the root it must rebuild
    const forged = {
      ...transfer,
      records: transfer.records.map(r => (r.key === 'auth' ? { key: r.key, value: new TextEncoder().encode(new TextDecoder().decode(r.value).replace(/"writer"/u, '"admin"')) } : r)),
    }
    await expect(b.adoptLog({ transfer: forged, takeovers: [takeover] })).rejects.toThrow(/ADOPT_AUTHORITY_MISMATCH/u)
    // B is untouched by the failed attempts, and adopts the true transfer
    await b.adoptLog({ transfer, takeovers: [takeover] })
  })

  it('lets a standby take over alone only after the timed delay', async () => {
    const standby = service()
    const governor = createLogIdentity()
    const { a, source } = await setup({
      governedSigners: [governor.publicKeyHex],
      governedThreshold: 1,
      timedStandbys: [standby.identity.publicKeyHex],
      timedDelayMs: 60_000,
    })
    const transfer = await a.exportLog(exportRequest(source.logId, standby.identity))
    const early = await createTakeover({ transfer, successorHex: standby.identity.publicKeyHex, kind: 'timed', signers: [standby.identity], timeMs: transfer.anchor.time + 1_000 })
    await expect(standby.adoptLog({ transfer, takeovers: [early] })).rejects.toThrow(/timed delay/u)
    const late = await createTakeover({ transfer, successorHex: standby.identity.publicKeyHex, kind: 'timed', signers: [standby.identity], timeMs: transfer.anchor.time + 60_000 })
    await standby.adoptLog({ transfer, takeovers: [late] })
    expect((await standby.boot({ logId: source.logId })).authorityStatement.epoch).toBe(2)
  })

  it('cannot be handed over when the genesis names no takeover clause', async () => {
    const a = service()
    const owner = createLogIdentity()
    const genesis = await createLog(a, { creator: owner })
    const b = service()
    const transfer = await a.exportLog(exportRequest(genesis.logId, owner))
    const t = await createTakeover({ transfer, successorHex: b.identity.publicKeyHex, signers: [owner], timeMs: now() })
    await expect(b.adoptLog({ transfer, takeovers: [t] })).rejects.toThrow(/names no takeover clause/u)
  })

  it('exports only to someone who may take the log over, and moves subscriptions and undelivered notices', async () => {
    const { a, owner, admins, member, group, source } = await setup()
    const outsider = createLogIdentity()
    await expect(a.exportLog(exportRequest(source.logId, outsider))).rejects.toThrow(/REQUEST_UNAUTHORIZED:export/u)
    // The owner (an admin) may export too
    expect((await a.exportLog(exportRequest(source.logId, owner))).genesis.logId).toBe(source.logId)

    // The owner subscribes to the team group; a member's write queues a wakeup for it on A
    const sub = await a.registerSubscription(
      signHostRequest({ action: 'subscribe', logId: source.logId, body: { group, opaqueTags: [] }, issuedAtMs: now(), signer: owner }),
    )
    const writer = memberSession(a, source, member)
    await writer.bootFromHost()
    writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'before' }, authorTimeMs: now() })
    expect((await writer.syncWithHost()).pushedCount).toBe(1)

    const b = service()
    const transfer = await a.exportLog(exportRequest(source.logId, admins[0]!))
    expect(transfer.notices).toHaveLength(1)
    const takeover = await createTakeover({ transfer, successorHex: b.identity.publicKeyHex, signers: admins.slice(0, 2), timeMs: now() })
    await b.adoptLog({ transfer, takeovers: [takeover] })

    const deliver = (host: LogService) =>
      host.deliverNotices(signHostRequest({ action: 'deliver_notices', logId: source.logId, body: { consume: true }, issuedAtMs: now(), signer: owner }))
    expect((await deliver(b)).map(n => n.position)).toHaveLength(1)
    // The subscription carries on under the same id: B's next write wakes it too
    const onB = memberSession(b, source, member)
    await onB.bootFromHost()
    onB.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after' }, authorTimeMs: now() })
    expect((await onB.syncWithHost()).pushedCount).toBe(1)
    expect(await deliver(b)).toHaveLength(1)
    await expect(
      b.updateSubscriptionTags(
        signHostRequest({ action: 'update_subscription', logId: source.logId, body: { subscriptionId: sub.subscriptionId, opaqueTags: ['t'] }, issuedAtMs: now(), signer: owner }),
      ),
    ).resolves.toBeUndefined()
  })

  it('tells the old sequencer it was taken over: it stops sequencing and points its readers on', async () => {
    const { a, admins, member, source } = await setup()
    const b = service()
    const transfer = await a.exportLog(exportRequest(source.logId, admins[0]!))
    const takeover = await createTakeover({ transfer, successorHex: b.identity.publicKeyHex, signers: admins.slice(0, 2), timeMs: now() })
    await b.adoptLog({ transfer, takeovers: [takeover] })

    // A takeover not signed under the clause is not taken
    const forged = await createTakeover({ transfer, successorHex: createLogIdentity().publicKeyHex, signers: [createLogIdentity(), createLogIdentity()], timeMs: now() })
    await expect(a.noteTakeovers(source.logId, [forged])).rejects.toThrow(/too few governed signers/u)

    expect(await a.noteTakeovers(source.logId, [takeover])).toEqual({ epoch: 2, sequencerHex: b.identity.publicKeyHex })
    // Learning it again changes nothing; a chain that drops it is refused
    expect((await a.noteTakeovers(source.logId, [takeover])).epoch).toBe(2)
    await expect(a.noteTakeovers(source.logId, [])).rejects.toThrow(/TAKEOVERS_DIVERGE/u)

    const stale = memberSession(a, source, member)
    await stale.bootFromHost().catch(() => undefined)
    stale.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'too late' }, authorTimeMs: now() })
    await expect(stale.syncWithHost()).rejects.toThrow(/LOG_HANDED_OVER/u)
    // A reader of A learns where the log went from what A serves
    const boot = await a.boot({ logId: source.logId })
    expect(boot.takeovers).toHaveLength(1)
    const restarted = new LogService({ identity: a.identity, store: a.store, now })
    expect(await restarted.takeoversOf(source.logId)).toHaveLength(1)
  })

  it('hands a log over between hosted services over HTTP', async () => {
    const { a, admins, member, source } = await setup()
    const remote = (service: LogService) => {
      const host = openLogServiceHost({ identity: service.identity, store: service.store, now })
      const handler = createLogServiceHandler(host, { prefix: '/log' })
      return connectLogService('http://service.test/log', { fetch: async (input, init) => (await handler(new Request(input, init)))! })
    }
    const fromA = remote(a)
    const b = service()
    const toB = remote(b)
    const transfer = await fromA.exportLog(exportRequest(source.logId, admins[0]!))
    const takeover = await createTakeover({ transfer, successorHex: b.identity.publicKeyHex, signers: admins.slice(0, 2), timeMs: now() })
    expect((await toB.adoptLog({ transfer, takeovers: [takeover] })).logId).toBe(source.logId)
    expect((await fromA.noteTakeovers(source.logId, [takeover])).sequencerHex).toBe(b.identity.publicKeyHex)
    const session = memberSession(b, source, member)
    expect((await session.bootFromHost()).unwrappedLockboxCount).toBe(1)
  })
})
