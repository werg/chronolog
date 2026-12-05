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
import { importSigningPrivateKey } from '@chronolog/authority';
import * as authority from '@chronolog/authority/interpretation';
import { MemoryBytesStore } from '@chronolog/peer-session';
import * as native from '@chronolog/peer-session/native';
const ref = value => value.toString(16).padStart(64, '0');
const key = await importSigningPrivateKey(new Uint8Array(32).fill(91));
const signer = Buffer.from(key.publicKey()).toString('hex');
const revision = { format: 'chronolog-topic-revision/v1', logId: ref(1), topic: 'application', definition: ref(2),
  input: ref(3), plan: ref(4), completeState: ref(5), outcomes: ref(6), effectIntentions: ref(7), visibility: 'public' };
const configuration = { format: 'chronolog-decision-configuration/v1', logId: ref(1), topic: 'application',
  profile: 'raft-cft', protocol: ref(20), definition: ref(2), epoch: ref(21), members: [signer], faults: 0, closureQuorum: null,
  claims: ['agreement', 'execution', 'interpretation'] };
const statement = { format: 'chronolog-decision/v1', logId: ref(1), topic: 'application', profile: configuration.profile,
  configuration: authority.decisionConfigurationId(configuration), epoch: configuration.epoch, position: 1, round: 1,
  predecessor: null, revision: authority.topicRevisionId(revision), plan: revision.plan, completeState: revision.completeState,
  claims: configuration.claims, context: {} };
const certificate = { format: 'chronolog-decision-certificate/v1', statement,
  signatures: [await authority.signDecisionStatement(statement, key)] };
const trust = { configuration, expectedConfiguration: statement.configuration, trustAnchor: ref(100),
  requiredClaims: configuration.claims, inheritedAssumptions: [] };
const foreign = authority.verifyDecisionCertificate(certificate, revision, trust);
assert.equal(foreign.kind, 'verified');
assert.equal(authority.isVerifiedRevision(foreign.accepted), true);
assert.equal(native.isVerifiedRevision(foreign.accepted), false);
const frontier = new native.RevisionFrontierStore(new MemoryBytesStore(), { logId: ref(1), topic: 'application' });
const stateReady = async () => ({ kind: 'ready' });
await assert.rejects(frontier.adopt({ expectedFrontier: null, accepted: foreign.accepted, stateReady }), /REVISION_NOT_VERIFIED/);
const portable = JSON.parse(JSON.stringify(certificate));
const local = native.verifyDecisionCertificate(portable, revision, trust);
assert.equal(local.kind, 'verified');
assert.equal(native.isVerifiedRevision(local.accepted), true);
assert.equal(authority.isVerifiedRevision(local.accepted), false);
assert.equal((await frontier.adopt({ expectedFrontier: null, accepted: local.accepted, stateReady })).kind, 'advanced');
await assert.rejects(frontier.adopt({ expectedFrontier: null, accepted: structuredClone(local.accepted), stateReady }), /REVISION_NOT_VERIFIED/);
for (const name of ['PreparedInterpretation', 'ProtocolInterpretationHost', 'ContentAddressedStore', 'NativeRaftReplica', 'NativeBftReplica', 'prepareInterpretationProposal', 'preparePublishedInterpretationProposal']) assert.equal(typeof native[name], 'function', name);
console.log(JSON.stringify({ passed: true, portableCertificate: true, sameOwnerAdoption: true, foreignAndSerializedTokensRejected: true, nativePipelineExports: true }));
`;
await writeFile(join(consumer, 'probe.mjs'), probe);
const output = execFileSync(process.execPath, ['probe.mjs'], { cwd: consumer, timeout: 30_000, encoding: 'utf8' });
const report = JSON.parse(output.trim());
assert.equal(report.passed, true);
await writeFile(join(consumer, 'report.json'), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report));
