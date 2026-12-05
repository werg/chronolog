/** Layer 3: candidate replay must not transiently roll back independently verified live state. */
import { afterEach, expect, it, vi } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice, type ApplicationSession, type ApplicationReadView } from '@chronolog/peer-session'
import { SessionSnapshots } from '../../peer-session/src/snapshot.js'

const sessions: ApplicationSession[] = []
afterEach(async () => {
  vi.restoreAllMocks()
  for (const session of sessions.splice(0).reverse()) await session.close()
})

async function fixture(privateLog: boolean) {
  const owner = await openApplicationDevice({store:new MemoryBytesStore(),create:true})
  const created = await createLogGenesis({creator:{publicKey:owner.identity.publicKey,wrapKey:owner.wrapKey.publicKey,reader:true,writer:true,administrator:true},privateLog,
    imports:{kv:`export default {reduce(state,tx){return {ok:true,state:{...state,[tx.payload.arguments.key]:tx.payload.arguments.value}}},query(state,input){return state?.[input.key]??null}}`},
    topics:{notes:{module:'kv',initialState:{}}}})
  const open = async () => {
    const device = await openApplicationDevice({store:new MemoryBytesStore(),create:true,managedSigner:owner.identity,managedWrapKey:owner.wrapKey})
    const session = await createApplicationSession({device,genesis:created.genesisBytes,casNodes:created.casNodes,
      ...(created.epoch0Key ? {epochKeys:new Map([[0,created.epoch0Key]])} : {})})
    sessions.push(session)
    return session
  }
  const source = await open()
  await (await source.command('set',{key:'note',value:7},{authorTimestampMs:2000n})).materialized()
  return {source,open}
}

  it.each([false, true])('older candidate verification never exposes its prefix over current live state (private=%s)', async privateLog => {
    const f = await fixture(privateLog)
    const bundle = (await f.source.exportMaterializedSnapshot())!
    await (await f.source.command('set', {key:'note', value:18}, {authorTimestampMs:3000n})).materialized()
    const recipient = await f.open()
    await recipient.mergeFacts(await f.source.exportFacts())
    const currentRevision = recipient.revision()
    const captured: Promise<ApplicationReadView>[] = []
    // Keep the original method; the spy invokes it with the intercepted instance below.
    // eslint-disable-next-line @typescript-eslint/unbound-method
    const commit = SessionSnapshots.prototype.commitSettlement
    vi.spyOn(SessionSnapshots.prototype, 'commitSettlement').mockImplementation(function (this: SessionSnapshots, job, verifier) {
      const committed = commit.call(this, job, verifier)
      // A port read can arrive after candidate verification but before the next asynchronous
      // materialization pass. Capture exactly that boundary, without relying on CPU timing.
      if (committed) captured.push(recipient.readView({settled:false}))
      return committed
    })
    expect(await recipient.importMaterializedSnapshot(bundle)).toBe(true)
    await expect.poll(() => captured.length).toBe(1)
    const view = await captured[0]!
    try {
      expect(await view.query('notes', {key:'note'})).toBe(18)
      expect(view.revision).toEqual(currentRevision)
    } finally { view.release() }
    expect((await recipient.query('notes', {key:'note'})).value).toBe(18)
  })
