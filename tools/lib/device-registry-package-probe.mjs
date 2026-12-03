import assert from 'node:assert/strict';
import console from 'node:console';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import process from 'node:process';
import { URL } from 'node:url';
import { TextDecoder } from 'node:util';
import {
  createDeviceRegistryProofVerifier,
  DEVICE_REGISTRY_VERIFIER_SHA256,
  DEVICE_REGISTRY_METERED_VERIFIER_SHA256,
} from '@chronolog/peer-session/kernel';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const raw = new Uint8Array(await readFile(new URL(import.meta.resolve('@chronolog/peer-session/device-registry-verifier.wasm'))));
const metered = new Uint8Array(await readFile(new URL(import.meta.resolve('@chronolog/peer-session/device-registry-verifier-metered.wasm'))));
assert.equal(hash(raw), DEVICE_REGISTRY_VERIFIER_SHA256);
assert.equal(hash(metered), DEVICE_REGISTRY_METERED_VERIFIER_SHA256);
const dynamic = await createDeviceRegistryProofVerifier(raw);
const module = await globalThis.WebAssembly.compile(metered);
const precompiled = await createDeviceRegistryProofVerifier(undefined, {
  precompiledModules: { [DEVICE_REGISTRY_METERED_VERIFIER_SHA256]: module },
});

const results = [];
for (const name of ['projection', 'admission']) {
  const receipt = new Uint8Array(await readFile(join(process.cwd(), 'proof-fixtures', name + '.bin')));
  const journal = new Uint8Array(await readFile(join(process.cwd(), 'proof-fixtures', name + '.json')));
  const statement = JSON.parse(new TextDecoder().decode(journal));
  const expected = JSON.parse(await readFile(join(process.cwd(), 'proof-fixtures', name + '.expected.json'), 'utf8'));
  assert.deepEqual(statement, expected, name + ': journal differs from the independently replayed fixture');
  assert.equal(statement.format, 'chronolog-device-registry-projection/v2');
  assert.equal(statement.valid, true);
  const proof = { receipt, journal };
  for (const verifier of [dynamic, precompiled]) {
    assert.deepEqual(verifier.verify(proof, statement), statement);
    for (const field of ['source', 'target', 'publicKey', 'wrapKey']) {
      const changed = statement[field].slice(0, -1) + (statement[field].endsWith('0') ? '1' : '0');
      assert.throws(() => verifier.verify(proof, { ...statement, [field]: changed }), /DEVICE_PROOF_QUERY_MISMATCH/u);
    }
    assert.throws(() => verifier.verify(proof, statement, { maxMemoryBytes: 8 * 1024 * 1024 }), /DEVICE_PROOF_MEMORY_LIMIT/u);
  }
  results.push({ fixture: name, receiptSha256: hash(receipt), journalSha256: hash(journal) });
}
assert.notEqual(results[0].receiptSha256, results[1].receiptSha256);
assert.notEqual(results[0].journalSha256, results[1].journalSha256);
console.log(JSON.stringify({ passed: true, profile: 'risc0-device-registry/v2',
  verifierSha256: DEVICE_REGISTRY_VERIFIER_SHA256, meteredVerifierSha256: DEVICE_REGISTRY_METERED_VERIFIER_SHA256,
  dynamicAndStatic: true, results }));
