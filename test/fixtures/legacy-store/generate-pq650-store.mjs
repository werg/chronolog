// Regenerate only with the clean, published 650ceada peer-session package extracted locally.
// Usage: node test/fixtures/legacy-store/generate-pq650-store.mjs /absolute/path/to/package
// All identities, keys and content below are synthetic test data.
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { log } from 'node:console';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import process from 'node:process';
import { pathToFileURL, URL } from 'node:url';
import { TextDecoder, TextEncoder } from 'node:util';
import { gzipSync } from 'node:zlib';

const root = pathToFileURL(resolve(process.argv[2]) + '/');
const provenance = JSON.parse(await readFile(new URL('provenance.json', root), 'utf8'));
assert.equal(provenance.source, '650ceada0a63fa8d6626f7423e6c1a057294e152');
assert.equal(provenance.dirty, false);
const api = await import(new URL('index.mjs', root));
const { MemoryBytesStore, ContentAddressedStore, hashCasNode } = await import(new URL('kernel.mjs', root));
const utf8 = text => new TextEncoder().encode(text);
const decode = bytes => new TextDecoder().decode(bytes);
const source = label => `export default {
  reduce(state, tx) { return { ok: true, state: { text: tx.payload.text, previous: state?.text ?? null } }; },
  query(state) { return state; }
}; // ${label}`;
const store = new MemoryBytesStore();
const host = new ContentAddressedStore({ store });
const unknownHash = await host.put(utf8('unattributed legacy private resource'));
const logs = [];

for (const label of ['alpha', 'beta']) {
  const device = await api.openApplicationDevice({ store, create: true });
  const genesis = await api.createLogGenesis({
    privateLog: true,
    creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
    privateImports: { 'app/legacy': source(label), 'app/shared': source('shared') },
    topics: { legacy: { module: 'app/legacy' }, shared: { module: 'app/shared' } },
  });
  const session = await api.createApplicationSession({
    device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes, epochKeys: new Map([[0, genesis.epoch0Key]]),
    fold: { high: 2, keep: 1, checkpoint: 1, pack: 2 }, autoGc: false,
  });
  const accepted = async operation => assert.equal((await (await operation).materialized({ timeoutMs: 5000 })).outcome, 'accepted');
  await accepted(session.submit({ updates: [{ topic: 'legacy', input: { text: `${label} old private state` } }] }));
  await accepted(session.updatePrivateReducers({ imports: { 'app/modern': source(`${label} modern`) }, topics: { modern: { module: 'app/modern' } } }));
  await accepted(session.submit({ updates: [{ topic: 'modern', input: { text: `${label} encrypted registry state` } }] }));
  await accepted(session.submit({ updates: [{ topic: 'shared', input: { text: `${label} shared module state` } }] }));
  await accepted(session.submit({ updates: [{ topic: 'legacy', input: { text: `${label} final private state` } }] }));
  // The old kernel keeps a snapshot every 16 operations; crossing that boundary exercises
  // private outcome pages and fold checkpoints, not just inline JSON cache hydration.
  for (let index = 0; index < 14; index++) {
    await accepted(session.submit({ updates: [{ topic: 'shared', input: { text: `${label} folded shared ${index}` } }] }));
  }
  const contentText = `${label} saved encrypted attachment`;
  const content = await session.content.put(utf8(contentText), { visibility: 'private' });
  const imports = genesis.genesis.initialTopics.$reducers.imports;
  const modern = session.topic(api.privateReducersTopic('default'));
  const expected = Object.fromEntries(await Promise.all(['legacy', 'modern', 'shared'].map(async topic => [topic, (await session.query(topic)).value])));
  logs.push({ label, logId: session.logId, moduleHash: imports['app/legacy'].slice(11), sharedModuleHash: imports['app/shared'].slice(11),
    modernModuleHash: modern.imports['app/modern'].slice(11), expected, content, contentText });
  await session.close();
}

// A public link and knowledge of a hash must not grant an unrelated future log either body.
const publicPointer = await host.put(utf8('public pointer is not a private grant'), [unknownHash, logs[0].moduleHash], 'public');
const frozen = await store.entries();
assert.equal(frozen.some(entry => entry.key.startsWith('cas-retention/')), false);
for (const entry of frozen.filter(entry => entry.key.startsWith('cas/'))) {
  assert.equal(hashCasNode(entry.value), entry.key.split('/').at(-1));
  if (entry.key.startsWith('cas/priv/')) assert.equal(entry.value[0], 0x82);
}

// Positive control: the historical package itself must reopen exactly this saved data.
const controlStore = new MemoryBytesStore();
await controlStore.putMany(frozen);
for (const log of logs) {
  const device = await api.openApplicationDevice({ store: controlStore });
  const session = await api.createApplicationSession({ device, logId: log.logId, autoGc: false });
  for (const [topic, expected] of Object.entries(log.expected)) assert.deepEqual((await session.query(topic)).value, expected);
  assert.equal(decode(await session.content.get(log.content)), log.contentText);
  assert.deepEqual(session.missingCasDependencies(), []);
  await session.close();
}

const entries = frozen.map(({ key, value }) => ({ key, value: Buffer.from(value).toString('base64') }));
const fixture = { format: 'chronolog-legacy-store-test/v1', source: provenance.source, sourceTree: provenance.sourceTree,
  archiveSha256: '368f19ed7e106c2fb756e820a3d6c1b22def93334ff9f8a40124f046d7a96343',
  entriesSha256: createHash('sha256').update(JSON.stringify(entries)).digest('hex'), logs, unknownHash, publicPointer, entries };
await writeFile(new URL('./pq650-shared-store.json.gz', import.meta.url), gzipSync(JSON.stringify(fixture), { level: 9 }));
log(JSON.stringify({ source: fixture.source, entries: entries.length, bytes: JSON.stringify(fixture).length,
  logs: logs.map(log => ({ label: log.label, logId: log.logId })), oldReopenControl: 'passed' }));
