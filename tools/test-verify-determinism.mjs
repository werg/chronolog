#!/usr/bin/env node
/**
 * Cross-run determinism check for Chronolog's on-log verification engines
 * (`chronolog-prop-qjs` over `quickjs-inline` and bounded `tla-ts`).
 *
 * Spawns two independent Node subprocesses and asserts byte-identical
 * `drvRef` and `outputRef` CAS hashes.
 */
import { execFileSync } from 'node:child_process'
import console from 'node:console'
import { dirname, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = resolve(here, '..')

const probe = `
import { utf8 } from '@chronolog/canonical';
import { ContentAddressedStore, MemoryBytesStore, putDerivationNode, putPackageDag, putTreeDag } from '@chronolog/records';
import { evaluateDerivation, QuickJsSandbox } from '@chronolog/materializer';
import { verifyReducerPackage, createTlaTsDerivationRunner, loadPinnedTlaTsDescriptor } from '@chronolog/verify';

async function main() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() });
  const pkg = await putPackageDag(cas, {
    name: 'det-probe',
    files: { 'index.js': utf8('export default { reduce(s, tx) { const n = typeof s === "number" ? s : 0; return { ok: true, state: n + 1 }; } };') },
    exports: { '.': 'index.js' },
    builtins: [],
  });
  const qjs = await verifyReducerPackage({ cas, targetRef: pkg.ref, seeds: [1, 2], runsPerSeed: 4, maxSteps: 4 });
  const desc = await loadPinnedTlaTsDescriptor();
  const tree = await putTreeDag(cas, {
    'M.tla': '---- MODULE M ----\\nEXTENDS Naturals\\nVARIABLE x\\nInit == x = 0\\nNext == x < 4 /\\\\ x\\' = x + 1\\nSafe == x <= 4\\n====\\n',
    'M.cfg': 'INIT Init\\nNEXT Next\\nINVARIANT Safe\\nCHECK_DEADLOCK FALSE\\n',
  });
  const drv = await putDerivationNode(cas, {
    format: 'chronolog-drv/v2',
    profile: 'wasi-cas-v1',
    fn: desc.ref,
    inputs: [{ name: 'spec', ref: tree.ref }],
    params: { mode: 'check', mainModule: 'M.tla', configFile: 'M.cfg', maxStates: 64, maxDepth: 16, obligations: ['Safe'] },
    limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1000000 },
    verifiable: true,
  });
  const sandbox = new QuickJsSandbox();
  const tla = await evaluateDerivation({ drvRefOrHash: drv.ref, cas, sandbox, wasiRunners: { [desc.ref]: createTlaTsDerivationRunner() } });
  await sandbox.dispose();
  console.log(JSON.stringify({ qjsDrv: qjs.drvRef, qjsOut: qjs.outputRef, tlaDrv: tla.drvRef, tlaOut: tla.outputRef }));
}
main().catch(err => { console.error(err); process.exit(1); });
`

function runOnce() {
  const out = execFileSync('pnpm', ['exec', 'tsx', '-e', probe], { cwd: root, encoding: 'utf8' })
  return JSON.parse(out.trim().split('\n').pop())
}

const a = runOnce()
const b = runOnce()
if (JSON.stringify(a) !== JSON.stringify(b)) {
  console.error('Determinism mismatch:', { a, b })
  process.exit(1)
}
console.log('Cross-process verification determinism OK:', a)
