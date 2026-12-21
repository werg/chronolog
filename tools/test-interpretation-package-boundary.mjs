// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { parseArgs } from 'node:util';
import process from 'node:process';
import console from 'node:console';
import { execNpmSync } from './lib/npm-cli.mjs';

const { values } = parseArgs({ options: { authority: { type: 'string' }, peer: { type: 'string' }, output: { type: 'string' } } });
assert(values.authority && values.peer && values.output, 'Supply --authority, --peer and a new --output directory');
const consumer = resolve(values.output);
await mkdir(consumer, { recursive: true });
await writeFile(join(consumer, 'package.json'), JSON.stringify({ name: 'chronolog-interpretation-boundary-check', private: true, type: 'module',
  dependencies: { '@chronolog/authority': `file:${resolve(values.authority)}`, '@chronolog/peer-session': `file:${resolve(values.peer)}` } }));
execNpmSync(['install', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: consumer, timeout: 120_000, stdio: ['ignore', 'pipe', 'pipe'] });
const probe = `
import assert from 'node:assert/strict';
import { decodeSignedFact, encodeSignedFact, signFact } from '@chronolog/peer-session';
import { createLog, createLogIdentity, LogApplicationSession, LogService, MemoryBytesStore } from '@chronolog/peer-session';
const host = new LogService();
const identity = createLogIdentity();
const genesis = await createLog(host, { creator: identity });
const app = await LogApplicationSession.open({ host, identity, genesis, store: new MemoryBytesStore(), syncIntervalMs: 0 });
try {
  await app.sync();
  const source = 'export default { reduce(state, tx) { return { ok: true, state: state + tx.payload } } }';
  const module = 'cas:sha256-' + await app.cas.put(new TextEncoder().encode(source), [], 'public');
  await app.bindTopic({ topic: 'app', module, initialState: 0 });
  app.setOnline(false);
  const signed = signFact({
    v: 1, author: identity.publicKey, authorTime: app.session.nextAuthorTime('public'),
    target: { kind: 'log', logId: genesis.logId }, label: 'public',
    parts: [{ kind: 'command', topic: 'app', command: 'add', input: 7 }],
  }, identity.signingSeed);
  const fact = decodeSignedFact(encodeSignedFact(signed));
  const corrupt = structuredClone(fact);
  corrupt.signature[0] ^= 1;
  assert.equal((await app.session.ingestPeerFacts('public', [corrupt])).rejected, 1);
  assert.equal((await app.session.ingestPeerFacts('public', [fact])).added.length, 1);
  assert.equal((await app.session.ingestPeerFacts('public', [fact])).added.length, 0);
  assert.equal(app.topic('app'), 7);
  console.log(JSON.stringify({ passed: true, foreignSignedFactVerified: true, tamperingRejected: true, duplicateIgnored: true }));
} finally { await app.close(); }
`;
await writeFile(join(consumer, 'probe.mjs'), probe);
const output = execFileSync(process.execPath, ['probe.mjs'], { cwd: consumer, timeout: 30_000, encoding: 'utf8' });
const report = JSON.parse(output.trim());
assert.equal(report.passed, true);
await writeFile(join(consumer, 'report.json'), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report));
