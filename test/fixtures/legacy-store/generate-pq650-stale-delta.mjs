// Generate only with the clean published 650ceada package; all saved identities are synthetic.
// Usage: node test/fixtures/legacy-store/generate-pq650-stale-delta.mjs /absolute/path/to/package
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { log } from 'node:console';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import process from 'node:process';
import { pathToFileURL, URL } from 'node:url';
import { TextEncoder } from 'node:util';
import { gunzipSync, gzipSync } from 'node:zlib';

const root = pathToFileURL(resolve(process.argv[2]) + '/');
const provenance = JSON.parse(await readFile(new URL('provenance.json', root), 'utf8'));
assert.equal(provenance.source, '650ceada0a63fa8d6626f7423e6c1a057294e152');
assert.equal(provenance.dirty, false);
const api = await import(new URL('index.mjs', root));
const { MemoryBytesStore } = await import(new URL('kernel.mjs', root));
const base = JSON.parse(gunzipSync(await readFile(new URL('./pq650-shared-store.json.gz', import.meta.url))).toString());
assert.equal(createHash('sha256').update(JSON.stringify(base.entries)).digest('hex'), base.entriesSha256);
const origin = base.logs[0], store = new MemoryBytesStore();
await store.putMany(base.entries.map(({ key, value }) => ({ key, value: new Uint8Array(Buffer.from(value, 'base64')) })));
const cacheKey = `v2/${origin.logId}/materialized-cache`, previousCache = await store.get(cacheKey);
const session = await api.createApplicationSession({ device: await api.openApplicationDevice({ store }), logId: origin.logId, autoGc: false });
const source = 'export default { reduce(state, tx) { return { ok: true, state: { text: tx.payload.text } }; }, query(state) { return state; } }; // newer than own cache';
const moduleHash = await session.cas.put(new TextEncoder().encode(source), [], 'private');
const accepted = async operation => assert.equal((await (await operation).materialized({ timeoutMs: 5000 })).outcome, 'accepted');
// A pinned import deliberately has no inline source that could regrant bytes during replay.
await accepted(session.updatePrivateReducers({ imports: { 'app/late': `cas:sha256-${moduleHash}` }, topics: { late: { module: 'app/late' } } }));
const expected = { text: 'durable after cached state' };
await accepted(session.submit({ updates: [{ topic: 'late', input: expected }] }));
await accepted(session.updateReducers({ imports: { 'app/public-late': source + ' // public' } }));
assert.deepEqual((await session.query('late')).value, expected);
await session.close();
const currentCache = await store.get(cacheKey);
// Preserve durable facts/CAS but restore the earlier authenticated cache: a crash window
// before best-effort cache replacement, without forging any operation or cache signature.
await store.put(cacheKey, previousCache);
const entries = (await store.entries()).map(({ key, value }) => ({ key, value: Buffer.from(value).toString('base64') }));
const prior = new Map(base.entries.map(entry => [entry.key, entry.value]));
const current = new Map(entries.map(entry => [entry.key, entry.value]));
const changes = entries.filter(entry => prior.get(entry.key) !== entry.value);
const deleted = base.entries.filter(entry => !current.has(entry.key)).map(entry => entry.key);

// The historical runtime must recover the newer private state from these exact saved bytes.
const control = new MemoryBytesStore();
await control.putMany(entries.map(({ key, value }) => ({ key, value: new Uint8Array(Buffer.from(value, 'base64')) })));
const reopened = await api.createApplicationSession({ device: await api.openApplicationDevice({ store: control }), logId: origin.logId, autoGc: false });
assert.deepEqual((await reopened.query('late')).value, expected);
assert.deepEqual(reopened.missingCasDependencies(), []);
await reopened.close();
const delta = { format: 'chronolog-legacy-stale-delta/v1', source: provenance.source, baseEntriesSha256: base.entriesSha256,
  logId: origin.logId, moduleHash, expected, changes, deleted, currentCache: Buffer.from(currentCache).toString('base64'),
  changesSha256: createHash('sha256').update(JSON.stringify([changes, deleted])).digest('hex') };
await writeFile(new URL('./pq650-stale-cache-delta.json.gz', import.meta.url), gzipSync(JSON.stringify(delta), { level: 9 }));
log(JSON.stringify({ oldReopenControl: 'passed', changedRecords: changes.length, deletedRecords: deleted.length, bytes: JSON.stringify(delta).length }));
