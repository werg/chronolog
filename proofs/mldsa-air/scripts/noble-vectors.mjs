// Regenerate fixtures/noble-0.7.1.json: hedged ML-DSA-65 signatures by @noble/post-quantum 0.7.1
// under Chronolog's context and fact domain. Usage: node scripts/noble-vectors.mjs <node_modules dir>
/* global process, Buffer, TextEncoder, URL */
import { createRequire } from 'node:module';

const require = createRequire(process.argv[2] + '/');
/** Loaded from the directory given on the command line, so resolved only at run time. */
const specifier = /** @type {string} */ ('@noble/post-quantum/ml-dsa.js');
const { ml_dsa65 } = require(specifier);
import { readFileSync, writeFileSync } from 'node:fs';
const pkg = JSON.parse(readFileSync(process.argv[2] + '/@noble/post-quantum/package.json', 'utf8'));
const hex = (b) => Buffer.from(b).toString('hex');
const enc = new TextEncoder();
const context = enc.encode('chronolog/ML-DSA-65/v1');
const vectors = [];
for (let i = 0; i < 6; i++) {
  const seed = new Uint8Array(32).fill(0x40 + i);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  const msg = new Uint8Array([...enc.encode('chronolog/fact/v1'), ...enc.encode(`noble ballot ${i}`)]);
  const sig = ml_dsa65.sign(msg, secretKey, { context });
  if (!ml_dsa65.verify(sig, msg, publicKey, { context })) throw new Error('noble refused its own signature');
  vectors.push({ pk: hex(publicKey), msg: hex(msg), context: hex(context), signature: hex(sig) });
}
writeFileSync(new URL('../fixtures/noble-0.7.1.json', import.meta.url), JSON.stringify({ generator: `@noble/post-quantum ${pkg.version}`, vectors }, null, 1) + '\n');
