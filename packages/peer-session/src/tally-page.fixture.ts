// A page of a vote whose owner alone signs its states: tests of what a device makes of a signed state.
import { ContentAddressedStore, decodeCasNode, MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { expect, onTestFinished } from 'vitest'
import { lyingAbout } from './checkpoint-state-fixture.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession, type OpenLogApplicationOptions } from './log-application.js'
import { encodeCheckpointBundle } from './log-session-checkpoint-format.js'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogSession, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { createInProcessSandbox } from '@chronolog/materializer'

export const TALLY = 'export default { reduce(state, tx) { const s = { ...state }; s[tx.payload] = (s[tx.payload] ?? 0) + 1; return { ok: true, state: s } }, query(state) { return state } }'
export const SLACK = 1_000, GROUP = 'c4'.repeat(32)

/** A page of a vote: its owner alone signs its states, and counts it. `config`: that of its one topic. */
export async function tallyPage(sealed = false, config?: unknown) {
  const clock = { t: 1_000_000 }, now = () => clock.t, owner = createLogIdentity(), voter = createLogIdentity(), key = generateEpochKey()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, {
    creator: owner, createdAtMs: clock.t, finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }),
    settings: { '/': { ...(sealed ? { readers: { group: GROUP } } : {}) } },
    ...(sealed ? { initialGroups: [groupEpoch(GROUP, key)] } : {}),
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: voter.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
  if (sealed) setup.setGroupKey(GROUP, key)
  await setup.bootFromHost()
  expect((await setup.bindTopic({ topic: 'tally', module: `cas:sha256-${await cas.put(new TextEncoder().encode(TALLY), [], 'public')}`, initialState: {}, ...(config === undefined ? {} : { config }) })).ok).toBe(true)
  await setup.close()
  const open = async (identity: LogPrincipalIdentity, checkAfterMs = 0, store: BytesStore = new MemoryBytesStore(), options: Partial<OpenLogApplicationOptions> = {}) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store, now, syncIntervalMs: 0, ...options, checkpoints: { publishEvery: 0, checkAfterMs, ...options.checkpoints } })
    if (sealed) app.session.setGroupKey(GROUP, key)
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const settle = async (...apps: LogApplicationSession[]) => {
    for (const app of apps) await app.sync()
    clock.t += SLACK + 1
    await host.vote()
    for (const app of apps) await app.sync()
    clock.t += SLACK + 1
    await host.vote()
    for (const app of apps) await app.sync()
  }
  /** Sign a root for `domain` as it is final now, true or not. */
  const sign = (app: LogApplicationSession, domain: string, root: Uint8Array) => {
    const through = app.session.finality(domain).finalThroughMs!
    return app.session.voteRoot(domain, { through, authority: through, root })
  }
  /** The owner's device signs a state in which the votes are `tally`, and publishes it as a checkpoint. */
  const publishLie = async (owner: LogApplicationSession, tally: Readonly<Record<string, number>>) => {
    const lie = await lyingAbout((await owner.session.exportCheckpoint('/'))!, 'tally', tally), bytes = encodeCheckpointBundle(lie)
    const ref = await owner.content.put(bytes, { visibility: 'public' }) as { hash: string }
    await owner.session.publishContent([ref.hash])
    for (const part of lie.first) { const { bytes: of, links } = decodeCasNode(part); await owner.cas.put(of, links, 'public') }
    await owner.session.publishState('/', lie.base.state!.hash)
    expect(await owner.session.publishCheckpoint(lie, { roots: [ref.hash], refs: [ref] })).not.toBeNull()
    return lie.base.stateRoot
  }
  return { clock, host, genesis, owner, voter, open, settle, sign, publishLie }
}
