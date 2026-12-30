#!/usr/bin/env node
/**
 * Cross-host determinism gate for Chronolog's on-log verification engines:
 *   1. Passing and refuted `chronolog-prop-qjs` runs over `quickjs-inline`
 *   2. Bounded TLA+ success, counterexample, budget exhaustion and ownership fences
 *   3. Production application replay, stale assumptions and stable command effect identities
 *   4. WASI process derivation with logical time, intent-seeded randomness and page commits
 *   5. Experimental automatic Wasm continuations, with fresh instances and renewable quanta
 *   6. Source-pinned native admission with constructor accounting and live vector restoration
 *   7. Shared machine work accounting with persistent task scheduling slices
 *   8. Verified finite computation prefixes and cold adoption through the derivation table
 *   9. Nested interrupt reservations and callback debt after cold reconstruction
 *  10. Exact-descriptor Wasm continuation execution and independent replay from a public seed
 *  11. Lean kernel acceptance and missing theorem rejection with a pinned WASI checker
 *
 * Runs the EXACT same verification workload across:
 *   - Two independent Node subprocesses
 *   - Real Chromium via Playwright (when installed in node_modules/.pnpm)
 *
 * Fails unless EVERY host produces identical verification hashes, application observations,
 * and experimental continuation checkpoint/memory/global-image hashes.
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { execFileSync } from 'node:child_process'
import console from 'node:console'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import type { Browser, BrowserType } from '@playwright/test'
import { build } from 'esbuild'

interface PlaywrightLike {
  readonly chromium?: BrowserType
  readonly default?: PlaywrightLike
}

interface VerifyBrowserGlobal {
  __verifyResult?: Promise<string>
}

const here = dirname(fileURLToPath(import.meta.url))
const root = resolve(here, '..')
const { values } = parseArgs({ options: { 'chromium-executable': { type: 'string' }, 'require-browser': { type: 'boolean', default: false } } })

// Compile offline once. Every host then executes identical transformed bytes; Binaryen is
// never bundled into the browser/runtime. Compiler repeatability has a separate unit test.
const CONTINUATION_WAT = `(module
  (type $step (func (param i32) (result i32)))
  (memory (export "memory") 1 2)
  (global $wide (mut i64) (i64.const 9007199254740993))
  (table 1 1 funcref) (elem (i32.const 0) $step)
  (func $step (type $step) (param $x i32) (result i32)
    (global.set $wide (i64.add (global.get $wide) (i64.const 1)))
    (i32.add (local.get $x) (i32.const 7)))
  (func (export "run") (param $n i32) (result i64)
    (local $i i32) (local $sum i32)
    (loop $again
      (local.set $sum (i32.add (local.get $sum)
        (call_indirect (type $step) (local.get $i) (i32.const 0))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $again (i32.lt_u (local.get $i) (local.get $n))))
    (i32.store (i32.const 0) (local.get $sum))
    (i64.store (i32.const 8) (global.get $wide))
    (i64.add (global.get $wide) (i64.extend_i32_u (local.get $sum)))))`
const preparedPrograms = JSON.parse(execFileSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
  import binaryen from 'binaryen';
  import { compileWasmContinuation } from './packages/materializer/src/wasm-continuation-compiler.ts';
  const module = binaryen.parseText(${JSON.stringify(CONTINUATION_WAT)});
  let bytes; try { bytes = module.emitBinary(); } finally { module.dispose(); }
  const program = await compileWasmContinuation(bytes, { maxMemoryBytes: 131072, stackMemoryBytes: 65536 });
  console.log(JSON.stringify({ continuation: { ...program, bytes: [...program.bytes], prepared: [...program.prepared] } }));
`], { cwd: root, encoding: 'utf8' }).trim()) as { readonly continuation: unknown }

const PROBE_FN = `
import { bytesToHex, hexToBytes, KEY_SCHEME, sha256Sync, utf8 } from '@chronolog/canonical';
import { casRef, ContentAddressedStore, MemoryBytesStore, decodeVerifyResultNode, putBlobDag, putDerivationNode, putPackageDag, putTreeDag } from '@chronolog/records';
import { evaluateDerivation, putWasiProcV3Derivation, putWasiProcV3Descriptor, QuickJsSandbox, verifyReducerPackage, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer';
import { encodeEntry, readEntry, signDrafts } from '@chronolog/kernel';
import { buildLogGenesis, genesisLogId, createLogIdentity, LogSession } from './packages/peer-session/src/log-session.ts';
import { bindingProgramHash } from './packages/peer-session/src/named-bytes.ts';
import { DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF } from './packages/peer-session/src/program-registry.ts';
import { createModuleProgram } from './packages/peer-session/src/log-programs.ts';
import { createTlaTsDerivationRunner } from './packages/verify/src/tla.ts';
import { compileInstrumentedWasiModule } from '@chronolog/materializer';
import { DEFAULT_NANODA_MAX_MEMORY_BYTES, runNanodaKernelWasi } from './packages/verify/src/lean.ts';
import { buildInvocationWasiProcWasm } from './packages/materializer/src/wasi-process-test-fixture.ts';
import { runWasmContinuationQuantum } from './packages/materializer/src/wasm-continuation-prototype.ts';

const PINNED_TLA_REF = 'cas:sha256-' + '42'.repeat(32);
const FENCES_SPEC = ${JSON.stringify(readFileSync(join(root, 'specs/tla/OwnershipFences.tla'), 'utf8'))};
const FENCES_CONFIG = ${JSON.stringify(readFileSync(join(root, 'specs/tla/OwnershipFences.cfg'), 'utf8'))};
const CONTINUATION_PROGRAM = ${JSON.stringify(preparedPrograms.continuation)};

async function continuationProbe() {
  const program = { ...CONTINUATION_PROGRAM, bytes: Uint8Array.from(CONTINUATION_PROGRAM.bytes), prepared: Uint8Array.from(CONTINUATION_PROGRAM.prepared) };
  const hashes = [];
  const schedule = [3, 11, 5];
  let checkpoint;
  for (let step = 0; step < 256; step++) {
    const outcome = await runWasmContinuationQuantum(program, {
      entry: 'run', args: [12], fuelPolicy: 'per-transition', maxFuel: 64,
      quantumFuel: schedule[step % schedule.length],
    }, checkpoint);
    if (outcome.status === 'suspended') { checkpoint = outcome.checkpoint; hashes.push(outcome.checkpointHash); continue; }
    if (hashes.length === 0 || outcome.cumulativeFuelUsed <= 64n || outcome.value !== 9007199254741155n) {
      throw new Error('continuation_observation_invalid');
    }
    return { program: program.moduleHash, transitions: step + 1, value: String(outcome.value),
      cumulativeFuel: String(outcome.cumulativeFuelUsed),
      checkpoints: bytesToHex(sha256Sync(utf8(JSON.stringify(hashes)))),
      memory: bytesToHex(sha256Sync(outcome.memory)), globals: bytesToHex(sha256Sync(outcome.globals)) };
  }
  throw new Error('continuation_progress_failed');
}

async function leanProbe(leanExportBytes, wasmBytes) {
  // Node loads the bundled module. Chromium supplies instrumented code plus
  // the original bytes so both paths verify its digest and use the same CAS ref.
  const kernel = wasmBytes ? {
    wasmBytes, precompiledKernel: await compileInstrumentedWasiModule(wasmBytes, { maxMemoryBytes: DEFAULT_NANODA_MAX_MEMORY_BYTES }),
  } : {};
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() });
  const check = requiredTheorems => runNanodaKernelWasi({ environment: 'trusted', cas, leanExportBytes, requiredTheorems, ...kernel });
  const theorem = 'Chronolog.Verified.ledger.noOverdraft';
  const absent = 'Chronolog.Verified.ledger.zzMissing';
  const valid = await check([theorem]);
  const missing = await check([theorem, absent]);
  if (!valid.verdict.ok || valid.verdict.checkedTheorems.join(',') !== theorem ||
      missing.verdict.ok || missing.verdict.reason !== 'missing_required_theorem:' + absent ||
      missing.verdict.checkedTheorems.join(',') !== theorem) throw new Error('lean_verification_failed');
  return { valid: valid.outputRef, validDrv: valid.drvRef, missing: missing.outputRef, missingDrv: missing.drvRef };
}

export async function runVerifyProbe(wasmModule, leanExportBytes, nanodaBytes) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() });
  const pkg = await putPackageDag(cas, {
    name: 'det-probe',
    files: { 'index.js': utf8('export default { reduce(s) { return { ok: true, state: { count: (s?.count ?? 0) + 1 } } } }') },
    exports: { '.': 'index.js' },
    builtins: [],
  });
  const sandbox = new QuickJsSandbox(wasmModule ? { wasmModule } : undefined);
  try {
    const qjs = await verifyReducerPackage({ cas, sandbox, targetRef: pkg.ref, seeds: [1, 2], runsPerSeed: 4, maxSteps: 4 });
    const unstable = await putPackageDag(cas, {
      name: 'unstable', exports: { '.': 'index.js' }, builtins: [],
      files: { 'index.js': utf8('const r = { ok: true, state: 0 }; export default { reduce() { ++r.state; return r; } };') },
    });
    const refutation = await verifyReducerPackage({ cas, sandbox, targetRef: unstable.ref, seeds: [1], runsPerSeed: 1, maxSteps: 1 });
    if (refutation.result.verdict !== 'refuted' || !refutation.result.counterexampleRef ||
        refutation.result.reason !== 'nondeterministic_reduce') throw new Error('property_refutation_missing');
    const model = async (bound, maxStates, expected) => {
      const tree = await putTreeDag(cas, {
        'M.tla': '---- MODULE M ----\\nEXTENDS Naturals\\nVARIABLE x\\nInit == x = 0\\nNext == x < 4 /\\\\ x\\' = x + 1\\nSafe == x <= ' + bound + '\\n====\\n',
        'M.cfg': 'INIT Init\\nNEXT Next\\nINVARIANT Safe\\nCHECK_DEADLOCK FALSE\\n',
      });
      const drv = await putDerivationNode(cas, {
        format: 'chronolog-drv/v2',
        profile: 'wasi-cas-v1',
        fn: PINNED_TLA_REF,
        inputs: [{ name: 'spec', ref: tree.ref }],
        params: { mode: 'check', mainModule: 'M.tla', configFile: 'M.cfg', maxStates, maxDepth: 16, obligations: ['Safe'] },
        limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1000000 },
        verifiable: true,
      });
      const tla = await evaluateDerivation({
        drvRefOrHash: drv.ref,
        cas,
        sandbox,
        runners: { 'wasi-cas-v1': { [PINNED_TLA_REF]: createTlaTsDerivationRunner({ engineRef: PINNED_TLA_REF }) } },
      });
      const result = decodeVerifyResultNode((await cas.get(tla.outputHash, 'public')).bytes);
      if (result.verdict !== expected || (result.counterexampleRef !== null) !== (expected === 'refuted')) {
        throw new Error('incorrect_model_verdict:' + expected);
      }
      return { drv: tla.drvRef, output: tla.outputRef, counterexample: result.counterexampleRef };
    };
    const modelResults = [
      await model(4, 64, 'proved'),
      await model(3, 64, 'refuted'),
      await model(4, 2, 'inconclusive'),
    ];
    const fencesTree = await putTreeDag(cas, {
      'OwnershipFences.tla': FENCES_SPEC, 'OwnershipFences.cfg': FENCES_CONFIG,
    });
    const fencesDrv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2', profile: 'wasi-cas-v1', fn: PINNED_TLA_REF,
      inputs: [{ name: 'spec', ref: fencesTree.ref }],
      params: { mode: 'check', mainModule: 'OwnershipFences.tla', configFile: 'OwnershipFences.cfg', maxStates: 250000, maxDepth: 48, obligations: ['TypeOK', 'NoStaleOwnershipRead', 'CacheMaintenanceCannotDeny'] },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1000000 }, verifiable: true,
    });
    const fences = await evaluateDerivation({
      drvRefOrHash: fencesDrv.ref, cas, sandbox,
      runners: { 'wasi-cas-v1': { [PINNED_TLA_REF]: createTlaTsDerivationRunner({ engineRef: PINNED_TLA_REF }) } },
    });
    if (qjs.result.verdict !== 'passed-bounded') throw new Error('property_verification_failed');
    const fenceNode = await cas.get(fences.outputHash, 'public');
    if (!fenceNode || decodeVerifyResultNode(fenceNode.bytes).verdict !== 'proved') throw new Error('model_verification_failed');
    const processCode = await putBlobDag(cas, buildInvocationWasiProcWasm());
    const processFn = await putWasiProcV3Descriptor(cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(processCode.hash), maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 1000000,
    });
    const processStdin = await putBlobDag(cas, utf8('process input'));
    const processDrv = await putWasiProcV3Derivation(cas, {
      fn: processFn, inputs: { args: ['deterministic-process'], env: { LANG: 'C' }, stdinRef: casRef(processStdin.hash), intentId: 'process-determinism-probe', timeMs: 1700000000000 },
    });
    const processResult = await evaluateDerivation({ drvRefOrHash: processDrv.ref, cas });
    const processNode = await cas.get(processResult.outputHash, 'public');
    if (!processNode || JSON.parse(new TextDecoder().decode(processNode.bytes)).exitCode !== 0) throw new Error('process_derivation_failed');
    // Pin the fixture's clock, keys and seed so every host signs the exact same bytes.
    const identity = createLogIdentity({ signingSeed: new Uint8Array(32).fill(4), wrapSeed: new Uint8Array(64).fill(5) });
    const { genesis: template } = buildLogGenesis({ creator: identity, finality: 'none', createdAtMs: 0 });
    const body = { ...template, seed: '07'.repeat(32) };
    const logId = genesisLogId(body);
    const genesis = { ...body, logId };
    const reducer = "export default { reduce(s, tx, ctx) { return { ok: true, state: { count: (s?.count ?? 0) + 1, effect: ctx.effectId('receipt') } } } }";
    const module = casRef(await cas.put(utf8(reducer), [], 'public'));
    // A binding names the interpreter it runs under (4c): without it the program is unrunnable here
    // and every command is refused (vm:module_rejected), so no outcome would be accepted
    const binding = { topic: 'app', module, exportName: 'default', imports: {}, builtins: {}, initialState: null,
      interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF };
    const program = createModuleProgram({ ...binding, programHash: bindingProgramHash(binding) }, { logId, cas, sandbox });
    const replica = () => new LogSession({ genesis, logId, identity, now: () => 10,
      programs: [program], initialBindings: [{ topic: 'app', programHash: program.hash, initialState: null }] });
    // An entry's id covers a random number that hides its parts: pin it while these three are written, so every host folds the same entries
    const random = globalThis.crypto.getRandomValues;
    globalThis.crypto.getRandomValues = bytes => bytes.fill(9);
    let written;
    try {
      written = signDrafts(identity, [1, 2, 3].map(at => ({
        log: hexToBytes(logId), domain: '/', at, request: { id: 'request-' + at },
        ...(at === 2 ? { expects: [{ topic: 'app', entry: null }] } : {}),
        commands: [{ topic: 'app', command: 'inc', input: at }],
      })));
    } finally {
      globalThis.crypto.getRandomValues = random;
    }
    const facts = written.map(encodeEntry), keys = [[KEY_SCHEME, identity.publicKey]];
    const session = replica();
    await session.ingestPeerEntries('/', [facts[1]], { keys });
    await session.ingestPeerEntries('/', [facts[0], facts[2]], { keys });
    const ordered = replica();
    await ordered.ingestPeerEntries('/', facts, { keys });
    if (ordered.computeStateRoot() !== session.computeStateRoot()) throw new Error('application_replay_diverged');
    const engine = session.getEngine();
    const outcomes = written.map(entry => engine.getOutcome(readEntry(entry).id, 0)?.status);
    const state = engine.getTopicState('app');
    if (outcomes.join(',') !== 'accepted,rejected,accepted' || state.count !== 2 || !/^[0-9a-f]{64}$/.test(state.effect))
      throw new Error('application_outcomes_invalid');
    const application = { revision: session.computeStateRoot(), state, outcomes };
    const continuation = await continuationProbe();
    return { qjsDrv: qjs.drvRef, qjsOut: qjs.outputRef, modelResults,
      refutedOutput: refutation.outputRef, counterexample: refutation.result.counterexampleRef,
      fencesDrv: fences.drvRef, fencesOut: fences.outputRef,
      processDrv: processResult.drvRef, processOut: processResult.outputRef, application, continuation,
      lean: await leanProbe(leanExportBytes, nanodaBytes) };

  } finally {
    sandbox.dispose();
  }
}
`

const NODE_ENTRY = `${PROBE_FN}
import { readFileSync } from 'node:fs';
runVerifyProbe(undefined, readFileSync('specs/lean/ledger-v1.export')).then(r => console.log(JSON.stringify(r))).catch(err => { console.error(err); process.exit(1); });
`

function runNodeOnce(): unknown {
  const out = execFileSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', NODE_ENTRY], { cwd: root, encoding: 'utf8' })
  return JSON.parse(out.trim().split('\n').pop() ?? '')
}

async function runChromium(): Promise<unknown> {
  const req = createRequire(join(root, 'packages/materializer/package.json'))
  let playwright: PlaywrightLike | null = null
  try {
    playwright = (await import('@playwright/test')) as PlaywrightLike
  } catch {
    try {
      const loaded = (await import(req.resolve('playwright', { paths: [root] }))) as PlaywrightLike
      playwright = loaded.chromium ? loaded : (loaded.default ?? null)
    } catch {
      const store = join(root, 'node_modules/.pnpm')
      const dirName = existsSync(store) ? readdirSync(store).filter(d => /^playwright@\d/u.test(d)).sort().at(-1) : undefined
      if (dirName !== undefined) {
        const loaded = (await import(join(store, dirName, 'node_modules/playwright/index.mjs'))) as PlaywrightLike
        playwright = loaded.chromium ? loaded : (loaded.default ?? null)
      }
    }
  }
  const chromiumEngine = playwright?.chromium ?? playwright?.default?.chromium ?? null
  if (chromiumEngine === null) return { skipped: 'playwright not installed' }

  const wasm = readFileSync(join(root, 'packages/materializer/wasm/quickjs.wasm'))

  const bundled = await build({
    stdin: {
      contents: `${PROBE_FN}
const res = await fetch('/quickjs.wasm');
const mod = await WebAssembly.compile(await res.arrayBuffer());
const loadBytes = async path => new Uint8Array(await (await fetch(path)).arrayBuffer());
globalThis.__verifyResult = Promise.all([loadBytes('/ledger-v1.export'), loadBytes('/nanoda.wasm')])
  .then(([proof, kernel]) => runVerifyProbe(mod, proof, kernel))
  .then(r => JSON.stringify(r), e => 'ERR ' + String(e));
`,
      resolveDir: root,
      loader: 'ts',
    },
    bundle: true,
    format: 'esm',
    platform: 'browser',
    // As the session artifact (tools/package-peer-session.ts): binaryen imports `module` only
    // under its Node check, so the import stays external and a browser never reaches it
    external: ['module'],
    plugins: [{
      name: 'node-unused-shim',
      setup(b) {
        b.onResolve({ filter: /^(?:node:|bun:)/ }, args => ({ path: args.path, namespace: 'shim' }))
        b.onLoad({ filter: /.*/, namespace: 'shim' }, () => ({
          contents: 'export default {}; export const gzipSync = () => { throw new Error("unused"); }; export const gunzipSync = () => { throw new Error("unused"); }; export const Worker = class {}; export const parentPort = null; export const workerData = null; export const isMainThread = true; export const cpus = () => [{}]; export const readFile = () => { throw new Error("unused"); }; export const readFileSync = () => { throw new Error("unused"); }; export const existsSync = () => false; export const createRequire = () => () => ({}); export const dirname = s => s; export const join = (...p) => p.join("/"); export const resolve = (...p) => p.join("/"); export const fileURLToPath = u => String(u); export const randomBytes = n => crypto.getRandomValues(new Uint8Array(n));',
          loader: 'js',
        }))
      },
    }],
    write: false,
    logLevel: 'error',
    mainFields: ['browser', 'module', 'main'],
    define: { 'process.env.NODE_ENV': '"production"' },
  })
  const browserCode = bundled.outputFiles[0]!.text

  let browser: Browser
  try {
    browser = await chromiumEngine.launch(values['chromium-executable'] ? { executablePath: resolve(values['chromium-executable']) } : {})
  } catch (e) {
    return { skipped: String(e).split('\n')[0] }
  }
  try {
    const page = await browser.newPage()
    await page.route('https://chronolog-verify.test/**', route => {
      const url = route.request().url()
      if (url.endsWith('/probe.js')) return route.fulfill({ body: browserCode, contentType: 'text/javascript' })
      if (url.endsWith('/quickjs.wasm')) return route.fulfill({ body: wasm, contentType: 'application/wasm' })
      if (url.endsWith('/ledger-v1.export')) return route.fulfill({ path: join(root, 'specs/lean/ledger-v1.export') })
      if (url.endsWith('/nanoda.wasm')) return route.fulfill({ path: join(root, 'packages/verify/wasm/nanoda-lean4.wasm') })
      return route.fulfill({ body: '<!doctype html><script type="module" src="/probe.js"></script>', contentType: 'text/html' })
    })
    await page.goto('https://chronolog-verify.test/')
    await page.waitForFunction(() => (globalThis as unknown as VerifyBrowserGlobal).__verifyResult !== undefined, null, { timeout: 60_000 })
    const raw = await page.evaluate(() => (globalThis as unknown as VerifyBrowserGlobal).__verifyResult!)
    if (typeof raw === 'string' && raw.startsWith('ERR ')) {
      throw new Error(`Chromium probe failed: ${raw}`)
    }
    return JSON.parse(raw)
  } finally {
    await browser.close()
  }
}

const nodeA = runNodeOnce()
const nodeB = runNodeOnce()
if (JSON.stringify(nodeA) !== JSON.stringify(nodeB)) {
  console.error('Node cross-process determinism mismatch:', { nodeA, nodeB })
  process.exit(1)
}

const chromiumResult = await runChromium()
if (chromiumResult && typeof chromiumResult === 'object' && 'skipped' in chromiumResult) {
  const skipped = chromiumResult.skipped
  if (values['require-browser']) throw new Error(`Chromium verification is required: ${String(skipped)}`)
  console.log('Cross-process Node verification determinism OK (Chromium skipped:', skipped, '):', nodeA)
} else if (JSON.stringify(nodeA) !== JSON.stringify(chromiumResult)) {
  console.error('Node vs Chromium determinism mismatch:', { node: nodeA, chromium: chromiumResult })
  process.exit(1)
} else {
  console.log('Cross-host (Node x2 + Chromium) verification determinism OK:', nodeA)
}
