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
import { signSettlementStatement } from '@chronolog/authority/settlement';
import { MemoryBytesStore, openApplicationDevice, createLogGenesis, createApplicationSession, decodeSignedOperation } from '@chronolog/peer-session';
import * as native from '@chronolog/peer-session/native';
import * as consensus from '@chronolog/peer-session/consensus';
const key = await importSigningPrivateKey(new Uint8Array(32).fill(91));
const signer = Buffer.from(key.publicKey()).toString('hex');
const store = new MemoryBytesStore();
const device = await openApplicationDevice({ store, create: true });
const genesis = await createLogGenesis({ privateLog: false, executionEnvironment: 'on-log', creator: { publicKey: device.identity.publicKey },
  consensus: { partition: 'log', members: [signer], threshold: 1 },
  imports: { app: 'import {defineReducer} from "chronolog/reducer"; export default defineReducer({initialState:[],commands:{add:{input:{type:"integer"},run(s,v){return [...s,v];}}},queries:{values:{input:{type:"null"},run(s){return s;}}}});' },
  topics: { values: { module: 'app' } } });
const session = await createApplicationSession({ device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes });
try {
  const operation = await session.command('values:add', 7, { operationId: 'boundary-command', authorTimestampMs: 1n });
  await operation.materialized();
  const prepared = await session.admission.prepareSettlement({ throughMs: 1 });
  assert.equal(prepared.kind, 'prepared');
  const signature = await signSettlementStatement(prepared.statement, key);
  assert.equal(session.admission.consensus().frontier, null);
  const corrupt = { ...signature, signature: signature.signature.slice(2) };
  try { await session.admission.submitEvidence([{ kind:'settlement', payload:prepared.statement, data:{commit:{signatures:[corrupt]},readiness:null} }]); } catch {}
  assert.equal(session.admission.consensus().frontier, null);
  await session.admission.submitEvidence([{ kind:'settlement', payload:prepared.statement, data:{commit:{signatures:[signature]},readiness:null} }]);
  const settled = await session.settledReadView();
  assert.equal(settled.kind, 'settled');
  try { assert.equal(settled.capture.stability, 'prefix'); assert.deepEqual(await settled.capture.view.query('values',{query:'values',arguments:null}),[7]); }
  finally { settled.capture.release(); }
  const facts = await session.exportFacts({ includePrivateCas: true });
  const cas = new native.ContentAddressedStore({ store, scope: genesis.logId });
  const computation = await native.PreparedInterpretation.prepare({ kernel: { genesis: genesis.genesisBytes, cas }, facts: facts.publicOps.map(decodeSignedOperation) });
  assert.equal(computation.kind, 'prepared');
  try {
    const verified = await computation.candidate.verify();
    assert.equal(verified.kind, 'verified');
    assert.equal(native.isVerifiedRevision(verified.accepted), true);
    assert.equal(native.isVerifiedRevision(structuredClone(verified.accepted)), false);
    assert.equal(authority.isVerifiedRevision(verified.accepted), false);
    const published = await computation.candidate.publishProposal();
    assert.equal(published.kind,'published');
    const replay = await native.preparePublishedInterpretationProposal({kernel:{genesis:genesis.genesisBytes,cas},root:published.root});
    assert.equal(replay.kind,'prepared');
    try { assert.deepEqual(replay.candidate.revision,computation.candidate.revision); } finally { replay.candidate.dispose(); }
  } finally { computation.candidate.dispose(); }
  for (const name of ['attachConsensusDriver','SessionConsensusDriver','createWasiProtocolEngine']) assert.equal(typeof consensus[name],'function',name);
  for (const name of ['RaftReplica','BftReplica','ProtocolInterpretationHost','RevisionFrontierStore','verifyDecisionCertificate']) assert.equal(native[name],undefined,name);
  console.log(JSON.stringify({ passed:true, actualSessionSettlement:true, foreignPortableSignatureVerifiedOnLog:true, malformedProofRejected:true,
    sameOwnerComputation:true, foreignAndSerializedTokensRejected:true, sessionConsensusExports:true, obsoleteAuthorityAPIsAbsent:true }));
} finally { await session.close(); await device.close(); }
`;
await writeFile(join(consumer, 'probe.mjs'), probe);
const output = execFileSync(process.execPath, ['probe.mjs'], { cwd: consumer, timeout: 30_000, encoding: 'utf8' });
const report = JSON.parse(output.trim());
assert.equal(report.passed, true);
await writeFile(join(consumer, 'report.json'), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report));
