/** A log in a Worker, as an app has it, with a service beside it. The page talks to the session over the Worker's port and never holds its key. */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/peer-session/canonical'
import { putTreeDag } from '@chronolog/peer-session/kernel'
import { ContentAddressedStore, createLog, createLogIdentity, LogApplicationSession, LogService, MemoryBytesStore, notaryPolicy, serveLogApplication } from '@chronolog/peer-session/log-service'

const service = createLogIdentity(), owner = createLogIdentity(), laptop = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore() })
const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), programs = ['1', '2'].map(n => `export default { reduce: (state, tx) => ({ ok: true, state: ${n} }), query: s => s }`)
let genesis: Awaited<ReturnType<typeof createLog>>
const open = async (identity: typeof owner, content?: ContentAddressedStore) => {
  const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, ...(content === undefined ? {} : { cas: content }) })
  await app.sync()
  return app
}
const release = async (content: Record<string, string>) => {
  const { ref } = await putTreeDag(cas, content)
  return { treeRoot: ref, entry: 'index.html', files: Object.fromEntries(Object.entries(content).map(([path, body]) => [path, { hash: bytesToHex(sha256Sync(utf8(body))), size: utf8(body).length, type: 'text/html' }])) }
}
const calls = {
  creator: async () => owner.id,
  /** Begins the log with these passkeys, one release and one program; from then on both, and who gets them, take an approval. */
  begin: async ({ proofs, origin }: { proofs: readonly string[]; origin: string }) => {
    genesis = await createLog(host, { creator: owner, signers: { proofs: Object.fromEntries(proofs.map(id => [id, 'passkey' as const])) }, finality: notaryPolicy(service.publicKeyHex, { quietMs: 500, intervalMs: 0 }) })
    const app = await open(owner, cas), modules = await Promise.all(programs.map(async source => `cas:sha256-${await cas.put(utf8(source), [], 'public')}`))
    await app.bindTopic({ topic: 'notes', module: modules[0]!, exportName: 'default' })
    await app.session.publishContent(modules.map(m => m.slice('cas:sha256-'.length)))
    const files = [{ 'index.html': 'one', 'a.js': 'a' }, { 'index.html': 'two', 'b.js': 'b' }]
    await app.publishRelease(await release(files[0]!))
    await app.admit({ key: laptop.id, gives: [{ may: ['role:owner'] }] })
    await app.askFirst(['branch main', 'notes'], { origin })
    serveLogApplication(app, self as unknown as Parameters<typeof serveLogApplication>[1])
    return { release: await release(files[1]!), program: { topic: 'notes', module: modules[1]!, exportName: 'default' }, laptop: laptop.id, files: Object.fromEntries(files.flatMap(f => Object.values(f)).map(body => [bytesToHex(sha256Sync(utf8(body))), body])) }
  },
  /** What a device reads that comes only now, from the service. */
  later: async () => {
    const app = await open(createLogIdentity())
    // One rule asks for the passkey, and where it takes two keys another beside it for the second
    try { return { release: app.releases()['main']?.treeRoot, route: app.routes()['default'], need: app.rules('branch main').filter(({ at }) => at === 'branch main').length, signs: laptop.id in app.whoSigns().devices } } finally { await app.close() }
  },
}
self.addEventListener('message', ({ data }: MessageEvent<{ readonly test?: keyof typeof calls; readonly of?: never }>) => {
  if (data.test === undefined) return
  calls[data.test](data.of!).then(gives => { self.postMessage({ test: data.test, gives }) }, (error: unknown) => { self.postMessage({ test: data.test, fails: String((error as Error).stack ?? error) }) })
})
