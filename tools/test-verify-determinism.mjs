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
import './lib/contain-tmp.mjs'
import { execFileSync } from 'node:child_process'
import console from 'node:console'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { build } from 'esbuild'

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
const NATIVE_WAT = `(module
  (import "env" "memory" (memory 1 1))
  (global $counter (mut i32) (i32.const 0))
  (func $construct (memory.fill (i32.const 16) (i32.const 91) (i32.const 64)))
  (start $construct)
  (func $inner (param $x i32) (result v128)
    (global.set $counter (i32.add (global.get $counter) (i32.const 1)))
    (i32x4.splat (i32.add (local.get $x) (i32.const 3))))
  (func (export "run") (param $n i32) (result i32) (local $i i32) (local $sum i32) (local $bias v128)
    (local.set $bias (v128.const i32x4 2 4 6 8))
    (loop $again
      (local.set $sum (i32.add (local.get $sum)
        (i32x4.extract_lane 0 (i32x4.add (local.get $bias) (call $inner (local.get $i))))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $again (i32.lt_u (local.get $i) (local.get $n))))
    (i32.store (i32.const 0) (global.get $counter))
    (local.get $sum)))`
const preparedPrograms = JSON.parse(execFileSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
  import binaryen from 'binaryen';
  import { bytesToHex, sha256Sync } from './packages/canonical/src/index.ts';
  import { compileWasmContinuation } from './packages/materializer/src/wasm-continuation-compiler.ts';
  import { compilePinnedNativeWasmContinuation } from './tools/prototypes/compile-native-wasm-continuation.ts';
  const module = binaryen.parseText(${JSON.stringify(CONTINUATION_WAT)});
  let bytes; try { bytes = module.emitBinary(); } finally { module.dispose(); }
  const program = await compileWasmContinuation(bytes, { maxMemoryBytes: 131072, stackMemoryBytes: 65536 });
  const nativeModule = binaryen.parseText(${JSON.stringify(NATIVE_WAT)});
  let nativeBytes; try { nativeModule.setFeatures(binaryen.Features.All); nativeBytes = nativeModule.emitBinary(); } finally { nativeModule.dispose(); }
  const native = compilePinnedNativeWasmContinuation(nativeBytes, {
    expectedSourceHash: bytesToHex(sha256Sync(nativeBytes)), maxMemoryBytes: 65536,
    stackMemoryBytes: 65536, constructorFuelLimit: 100000,
  });
  console.log(JSON.stringify({ continuation: { ...program, bytes: [...program.bytes] }, native: { ...native, bytes: [...native.bytes] } }));
`], { cwd: root, encoding: 'utf8' }).trim())

const PROBE_FN = `
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical';
import { casRef, ContentAddressedStore, MemoryBytesStore, decodeVerifyResultNode, putBlobDag, putDerivationNode, putPackageDag, putTreeDag } from '@chronolog/records';
import { createWasiProcessRunner, decodeWasiProcessResultNode, evaluateDerivation, QuickJsSandbox, verifyReducerPackage,
  ContinuationChain, DerivationTable, MACHINE_BUILTIN_ID, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE,
  CONTINUATION_DEFINITION_FORMAT, CONTINUATION_SEED_FORMAT, putMachineDescriptor, putContinuationDefinition, putContinuationSeed } from '@chronolog/materializer';
import { canonicalJson } from '@chronolog/protocol';
import { computeFactId, signFact } from '@chronolog/kernel';
import { buildLogGenesis, computeGenesisLogId, createLogIdentity, LogSession } from './packages/peer-session/src/log-session.ts';
import { bindingProgramHash } from './packages/peer-session/src/datalog-authority.ts';
import { DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF } from './packages/peer-session/src/program-registry.ts';
import { createModuleProgram } from './packages/peer-session/src/log-programs.ts';
import { createTlaTsDerivationRunner } from './packages/verify/src/tla.ts';
import { compileInstrumentedWasiModule } from '@chronolog/materializer';
import { DEFAULT_NANODA_MAX_MEMORY_BYTES, runNanodaKernelWasi } from './packages/verify/src/lean.ts';
import { buildTestWasiProcWasm } from './packages/materializer/src/wasi-process-test-fixture.ts';
import { pinnedFixture } from './packages/materializer/src/pinned-continuation-fixture.ts';
import { runWasmContinuationQuantum } from './packages/materializer/src/wasm-continuation-prototype.ts';
import { createContinuationWorkMeter, createInterruptWorkMeter } from './tools/prototypes/continuation-work.mjs';

const PINNED_TLA_REF = 'cas:sha256-' + '42'.repeat(32);
const FENCES_SPEC = ${JSON.stringify(readFileSync(join(root, 'specs/tla/OwnershipFences.tla'), 'utf8'))};
const FENCES_CONFIG = ${JSON.stringify(readFileSync(join(root, 'specs/tla/OwnershipFences.cfg'), 'utf8'))};
const CONTINUATION_PROGRAM = ${JSON.stringify(preparedPrograms.continuation)};
const NATIVE_PROGRAM = ${JSON.stringify(preparedPrograms.native)};
const PREFIX_SOURCE = ${JSON.stringify(readFileSync(join(root, 'packages/materializer/src/fixtures/continuation-counter.mjs'), 'utf8'))};

async function finitePrefixProbe(wasmModule) {
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store });
  const put = async value => casRef(await cas.put(utf8(canonicalJson(value)), [], 'public'));
  // This descriptor's ordinary QuickJS host needs only CAS. The valid empty emulator
  // is an inert pinned dependency; no emulator or native Linux result is claimed.
  const emulator = casRef(await cas.put(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0), [], 'public'));
  const host = casRef(await cas.put(utf8(PREFIX_SOURCE), [], 'public'));
  const fn = await putMachineDescriptor(cas, { format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE,
    emulator, builtin: MACHINE_BUILTIN_ID, host: { module: host, imports: {} }, maxRamBytes: 1048576, maxFuel: 1000000 });
  const authorityRef = await put({ authorized: true });
  const definition = { format: CONTINUATION_DEFINITION_FORMAT, logId: 'a'.repeat(64), topic: 'vm/probe',
    incarnation: 'b'.repeat(64), revision: await put({ revision: 1 }), fn, inputs: [], quantumWork: 100,
    clock: { epochNanoseconds: '1000', nanosecondsPerWorkUnit: '3' } };
  const definitionRef = await putContinuationDefinition(cas, definition);
  const seedRef = await putContinuationSeed(cas, { format: CONTINUATION_SEED_FORMAT, definition: definitionRef,
    sequence: 900000, stateRef: await put({ count: 0, time: '0', stopAt: 100, finish: 'terminated', failAt: null }),
    status: 'runnable', authorityRef });
  const acceptSeed = async seed => seed.authorityRef === authorityRef && seed.sequence === 900000 && seed.definition === definitionRef;
  const sandbox = new QuickJsSandbox(wasmModule ? { wasmModule } : undefined);
  const coldSandbox = new QuickJsSandbox(wasmModule ? { wasmModule } : undefined);
  try {
    const table = new DerivationTable({ cas, allowed: new Set([fn]), sandbox, policy: { mode: 'execute' } });
    const chain = await ContinuationChain.open({ cas, table, definition, seedRef, acceptSeed });
    const partial = await chain.advance({ target: 900003, maxTransitions: 1 });
    if (!partial.pending || partial.sequence !== 900001) throw new Error('prefix_bound_failed');
    const view = await chain.advance({ target: 900003, maxTransitions: 2 });
    const coldCas = new ContentAddressedStore({ store });
    const coldTable = new DerivationTable({ cas: coldCas, allowed: new Set([fn]), sandbox: coldSandbox, policy: { mode: 'execute' } });
    const cold = await ContinuationChain.open({ cas: coldCas, table: coldTable, definition, seedRef, acceptSeed });
    const verified = await cold.verifyCandidate(view.ref, 3);
    if (verified.ref !== view.ref || verified.sequence !== 900003) throw new Error('prefix_cold_adoption_failed');
    return { definition: definitionRef, seed: seedRef, head: view.ref, state: verified.stateRef,
      sequence: verified.sequence, status: verified.status };
  } finally { sandbox.dispose(); coldSandbox.dispose(); }
}

async function pinnedAdapterProbe() {
  const example = await pinnedFixture();
  const producer = await example.open();
  const view = await producer.advance({ target: 3, maxTransitions: 3 });
  const cold = await example.open(example.table({ cas: new ContentAddressedStore({ store: example.store }) }));
  const replay = await cold.verifyCandidate(view.ref, 3);
  if (replay.ref !== view.ref || replay.stateRef !== await example.put(3) || example.executed.length !== 6) {
    throw new Error('continuation_adapter_replay_failed');
  }
  return { fn: example.fn, definition: example.definitionRef, seed: example.seedRef, head: view.ref, state: replay.stateRef };
}

async function continuationProbe() {
  const program = { ...CONTINUATION_PROGRAM, bytes: Uint8Array.from(CONTINUATION_PROGRAM.bytes) };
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

function nativeProbe() {
  const program = NATIVE_PROGRAM;
  const compiled = new WebAssembly.Module(Uint8Array.from(program.bytes));
  const fuel = new WebAssembly.Global({ value: 'i64', mutable: true }, 100000n);
  const depth = new WebAssembly.Global({ value: 'i32', mutable: true }, 0);
  const digest = bytes => bytesToHex(sha256Sync(bytes));
  const checkpoints = [], schedule = [3, 11, 5];
  let saved;
  for (let step = 0; step < 256; step++) {
    // Ordinary imported memory also runs without cross-origin-isolation headers. Shared-memory
    // aliases and one-executor scheduling have separate native/OS tests, not this browser claim.
    const memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
    let guest, suspended = false, boundary = -1n;
    const poll = () => {
      if (!guest) throw new Error('native_constructor_poll_before_registration');
      if (guest.exports.asyncify_get_state() === 2) { guest.exports.asyncify_stop_rewind(); return; }
      if (fuel.value > boundary) return;
      suspended = true;
      const stack = guest.exports[program.stackExport];
      new Uint8Array(stack.buffer).fill(0);
      const view = new DataView(stack.buffer);
      view.setUint32(0, 8, true); view.setUint32(4, stack.buffer.byteLength, true);
      guest.exports.asyncify_start_unwind(0);
    };
    if (saved) { fuel.value = BigInt(program.constructorFuelLimit); depth.value = 0; }
    guest = new WebAssembly.Instance(compiled, {
      env: { memory }, [program.fuelImport.module]: { fuel, depth, poll },
    });
    guest.exports[program.pollEnabledExport].value = 1;
    const stack = guest.exports[program.stackExport];
    if (saved) {
      new Uint8Array(memory.buffer).set(saved.memory); new Uint8Array(stack.buffer).set(saved.stack);
      program.globals.forEach((name, i) => { guest.exports[name].value = saved.globals[i]; });
      fuel.value = saved.fuel; depth.value = saved.depth;
      guest.exports.asyncify_start_rewind(0);
    }
    boundary = fuel.value - BigInt(schedule[step % schedule.length]);
    const value = guest.exports.run(9);
    if (!suspended) {
      if (value !== 81 || depth.value !== 0 || checkpoints.length < 2) throw new Error('native_observation_invalid');
      return { program: program.hash, transitions: step + 1, value, cumulativeFuel: String(100000n - fuel.value),
        checkpoints: digest(utf8(JSON.stringify(checkpoints))), memory: digest(new Uint8Array(memory.buffer)),
        globals: program.mutable.map(item => guest.exports[item.exported].value) };
    }
    guest.exports.asyncify_stop_unwind();
    saved = { memory: new Uint8Array(memory.buffer).slice(), stack: new Uint8Array(stack.buffer).slice(),
      globals: program.globals.map(name => guest.exports[name].value), fuel: fuel.value, depth: depth.value };
    checkpoints.push([digest(saved.memory), digest(saved.stack), saved.globals, String(saved.fuel), saved.depth]);
  }
  throw new Error('native_progress_failed');
}

function interruptWorkProbe() {
  const policy = { fuelPolicy: 'per-transition', maxFuel: 256, taskSliceFuel: 23, maxTasks: 2, maxCounterBytes: 8 };
  let work = createInterruptWorkMeter(policy);
  const checkpoints = [];
  for (const units of [27, 24, 19]) {
    work.beginTransition({ quantumFuel: 32 });
    work.debit({ kind: 'user', units, taskId: 0 });
    if (work.task(0).preemptionRequested) work.reserveTaskSlice(0);
    work.finishTransition();
    const bytes = JSON.stringify(work.snapshot());
    checkpoints.push(bytesToHex(sha256Sync(utf8(bytes))));
    work = createInterruptWorkMeter(policy, JSON.parse(bytes));
  }
  work.beginTransition({ quantumFuel: 32 });
  work.acknowledgeTaskSlice(0, 2n);
  work.debit({ kind: 'user', units: 4, taskId: 0 });
  work.acknowledgeTaskSlice(0, 1n);
  if (!work.task(0).preemptionRequested || work.task(0).completedSlices !== 2n) throw new Error('lost_callback_work');
  work.finishTransition();
  return { checkpoints, result: work.snapshot() };
}

function sharedWorkProbe() {
  const policy = { fuelPolicy: 'per-transition', maxFuel: 256, taskSliceFuel: 23, maxTasks: 2, maxCounterBytes: 8 };
  const schedule = [7, 11, 4], snapshots = [];
  let work = createContinuationWorkMeter(policy), transition = 0;
  const begin = () => {
    work.beginTransition({ quantumFuel: schedule[transition % schedule.length] });
    work.debit({ kind: 'restore', units: 3 });
    if (work.shouldYield()) throw new Error('restoration_spent_execution_allowance');
  };
  const finish = () => {
    work.debit({ kind: 'snapshot', units: 5 });
    work.finishTransition();
    const snapshot = work.snapshot();
    snapshots.push(bytesToHex(sha256Sync(utf8(JSON.stringify(snapshot)))));
    // Reconstruct from JSON instead of preserving any object identity.
    work = createContinuationWorkMeter(policy, JSON.parse(JSON.stringify(snapshot)));
    transition++;
  };
  begin();
  for (let i = 0; i < 48; i++) {
    work.debit({ kind: 'kernel', units: 2 });
    work.debit({ kind: 'user', units: 1 + i % 7, taskId: i % 2 });
    work.debit({ kind: 'host', units: 1 });
    if (work.task(i % 2).preemptionRequested) work.acknowledgeTaskSlice(i % 2);
    if (work.shouldYield() && i !== 47) { finish(); begin(); }
  }
  finish();
  const result = work.snapshot();
  if (result.byKind.kernel !== '96' || result.byKind.user !== '189' || result.byKind.host !== '48' ||
      BigInt(result.byKind.restore) !== BigInt(transition * 3) || BigInt(result.byKind.snapshot) !== BigInt(transition * 5) ||
      result.tasks.some(task => BigInt(task.completedSlices) < 3n)) throw new Error('shared_work_observation_invalid');
  const failing = createContinuationWorkMeter({ ...policy, maxFuel: 10 });
  failing.beginTransition({ quantumFuel: 4 });
  failing.debit({ kind: 'kernel', units: 4 });
  failing.debit({ kind: 'user', units: 4, taskId: 0 });
  const failures = [];
  for (const action of [() => failing.debit({ kind: 'host', units: 3 }), () => failing.finishTransition(), () => failing.snapshot()]) {
    try { action(); throw new Error('failed_work_published'); }
    catch (error) { failures.push(String(error)); }
  }
  if (!failures[0].includes('HARD_FUEL') || !failures.slice(1).every(error => error.includes('FAILED_CANDIDATE'))) {
    throw new Error('shared_work_failure_atomicity_invalid');
  }
  return { result, checkpoints: bytesToHex(sha256Sync(utf8(JSON.stringify(snapshots)))), failures };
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
    const processCode = await putBlobDag(cas, buildTestWasiProcWasm());
    const processFiles = await putTreeDag(cas, Object.fromEntries([['__proto__', 'ordinary file'], ['data/input.txt', 'process input']]));
    const processDrv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2', profile: 'wasi-proc-v2', fn: casRef(processCode.hash),
      inputs: [{ name: 'files', ref: processFiles.ref }],
      params: { args: ['deterministic-process'], env: { LANG: 'C' }, intentId: 'process-determinism-probe', authorTimestampMs: 1700000000000, pageRoots: [] },
      limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 1000000 }, verifiable: true,
    });
    const processResult = await evaluateDerivation({
      drvRefOrHash: processDrv.ref, cas,
      runners: { 'wasi-proc-v2': { '*': createWasiProcessRunner() } },
    });
    const processNode = await cas.get(processResult.outputHash, 'public');
    if (!processNode || decodeWasiProcessResultNode(processNode.bytes).exitCode !== 0) throw new Error('process_derivation_failed');
    // Pin the fixture's clock, keys and nonce so every host signs the exact same bytes.
    const identity = createLogIdentity({ signingSeed: new Uint8Array(32).fill(4), wrapSeed: new Uint8Array(64).fill(5) });
    const { genesis: template } = buildLogGenesis({ creator: identity, finality: 'none', createdAtMs: 0 });
    const body = { ...template, nonce: '07'.repeat(16) };
    const logId = computeGenesisLogId(body);
    const genesis = { ...body, logId };
    const reducer = "export default { reduce(s, tx, ctx) { return { ok: true, state: { count: (s?.count ?? 0) + 1, effect: ctx.effectId('receipt') } } } }";
    const module = casRef(await cas.put(utf8(reducer), [], 'public'));
    // A binding names the interpreter it runs under (4c): without it the program is unrunnable here
    // and every command is refused (vm:module_rejected), so no outcome would be accepted
    const binding = { domain: 'public', topic: 'app', module, exportName: 'default', imports: {}, builtins: {}, initialState: null,
      interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF };
    const program = createModuleProgram({ ...binding, programHash: bindingProgramHash(binding) }, { logId, cas, sandbox });
    const replica = () => new LogSession({ genesis, logId, identity, domains: genesis.domains, now: () => 10,
      programs: [program], initialBindings: [{ domain: 'public', topic: 'app', programHash: program.hash, initialState: null }] });
    // ML-DSA signing is hedged (fresh randomness per signature), and a fact's id covers its signature:
    // pin the hedge while these three are signed, so every host signs, and so folds, the same bytes
    const random = globalThis.crypto.getRandomValues;
    globalThis.crypto.getRandomValues = bytes => bytes.fill(9);
    let facts;
    try {
      facts = [1, 2, 3].map(authorTime => signFact({
        v: 1, author: identity.publicKey, authorTime, label: 'public', target: { kind: 'log', logId },
        commandId: 'request-' + authorTime,
        ...(authorTime === 2 ? { assumes: [{ topic: 'app', lastOpId: null }] } : {}),
        parts: [{ kind: 'command', topic: 'app', command: 'inc', input: authorTime }],
      }, identity.signingSeed));
    } finally {
      globalThis.crypto.getRandomValues = random;
    }
    const session = replica();
    await session.ingestPeerFacts('public', [facts[1]]);
    await session.ingestPeerFacts('public', [facts[0], facts[2]]);
    const ordered = replica();
    await ordered.ingestPeerFacts('public', facts);
    if (ordered.computeStateRoot() !== session.computeStateRoot()) throw new Error('application_replay_diverged');
    const engine = session.getEngine('public');
    const outcomes = facts.map(fact => engine.getOutcome(computeFactId(fact), 0)?.status);
    const state = engine.getTopicState('app');
    if (outcomes.join(',') !== 'accepted,rejected,accepted' || state.count !== 2 || !/^[0-9a-f]{64}$/.test(state.effect))
      throw new Error('application_outcomes_invalid');
    const application = { revision: session.computeStateRoot(), state, outcomes };
    const continuation = await continuationProbe();
    return { qjsDrv: qjs.drvRef, qjsOut: qjs.outputRef, modelResults,
      refutedOutput: refutation.outputRef, counterexample: refutation.result.counterexampleRef,
      fencesDrv: fences.drvRef, fencesOut: fences.outputRef,
      processDrv: processResult.drvRef, processOut: processResult.outputRef, application, continuation,
      lean: await leanProbe(leanExportBytes, nanodaBytes),
      native: nativeProbe(), sharedWork: sharedWorkProbe(), interruptWork: interruptWorkProbe(),
      finitePrefix: await finitePrefixProbe(wasmModule), pinnedAdapter: await pinnedAdapterProbe() };

  } finally {
    sandbox.dispose();
  }
}
`

const NODE_ENTRY = `${PROBE_FN}
import { readFileSync } from 'node:fs';
runVerifyProbe(undefined, readFileSync('specs/lean/ledger-v1.export')).then(r => console.log(JSON.stringify(r))).catch(err => { console.error(err); process.exit(1); });
`

function runNodeOnce() {
  const out = execFileSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', NODE_ENTRY], { cwd: root, encoding: 'utf8' })
  return JSON.parse(/** @type {string} */ (out.trim().split('\n').pop()))
}

async function runChromium() {
  const req = createRequire(join(root, 'packages/materializer/package.json'))
  let playwright = null
  try {
    playwright = await import('@playwright/test')
  } catch {
    try {
      const loaded = await import(req.resolve('playwright', { paths: [root] }))
      playwright = loaded.chromium ? loaded : loaded.default
    } catch {
      const store = join(root, 'node_modules/.pnpm')
      const dirName = existsSync(store) ? readdirSync(store).filter(d => /^playwright@\d/u.test(d)).sort().at(-1) : undefined
      if (dirName !== undefined) {
        const loaded = await import(join(store, dirName, 'node_modules/playwright/index.mjs'))
        playwright = loaded.chromium ? loaded : loaded.default
      }
    }
  }
  playwright = playwright?.chromium === undefined ? playwright?.default ?? null : playwright
  if (playwright === null) return { skipped: 'playwright not installed' }

  const wasmPath = join(req.resolve('@jitl/quickjs-ng-wasmfile-release-sync/package.json'), '../dist/emscripten-module.wasm')
  const wasm = readFileSync(wasmPath)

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
    // As the session artifact (tools/package-peer-session.mjs): binaryen imports `module` only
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
  const browserCode = bundled.outputFiles[0].text

  let browser
  try {
    browser = await playwright.chromium.launch(values['chromium-executable'] ? { executablePath: resolve(values['chromium-executable']) } : {})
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
    await page.waitForFunction(() => globalThis.__verifyResult !== undefined, null, { timeout: 60_000 })
    const raw = await page.evaluate(() => globalThis.__verifyResult)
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

const chromium = await runChromium()
if (chromium && typeof chromium === 'object' && 'skipped' in chromium) {
  if (values['require-browser']) throw new Error(`Chromium verification is required: ${chromium.skipped}`)
  console.log('Cross-process Node verification determinism OK (Chromium skipped:', chromium.skipped, '):', nodeA)
} else if (JSON.stringify(nodeA) !== JSON.stringify(chromium)) {
  console.error('Node vs Chromium determinism mismatch:', { node: nodeA, chromium })
  process.exit(1)
} else {
  console.log('Cross-host (Node x2 + Chromium) verification determinism OK:', nodeA)
}
