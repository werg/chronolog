import { REDUCER_REJECTION_PRELUDE } from './reducer-rejection.js'
import { utf8 } from '@chronolog/canonical'
import { COMMAND_WORD, LOG_WORDS, PROGRAM_WORD, type JsonValue } from '@chronolog/protocol'
import {
  decodePackageNode,
  decodeVerifyResultNode,
  parseCasRef,
  putDerivationNode,
  putPackageDag,
  readBlobDag,
  type CasPartition,
  type ContentAddressedStore,
  type VerifyResultNode,
} from '@chronolog/records'
import { evaluateDerivation } from './derivation.js'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules, STANDARD_MODULE_IMPORTS, standardModulesIn } from './std-modules.js'

/** Canonical entry source of the deterministic `chronolog-prop-qjs` harness package. */
export function expectedPropHarnessEntry(hasSuite: boolean): string {
  return hasSuite
    ? `import { runPropSuite } from '__engine__';\nimport * as targetMod from '__target__';\nimport * as suiteMod from '__suite__';\nexport default { derive(payload) { return runPropSuite(targetMod, suiteMod, payload); } };\n`
    : `import { runPropSuite } from '__engine__';\nimport * as targetMod from '__target__';\nexport default { derive(payload) { return runPropSuite(targetMod, null, payload); } };\n`
}

/**
 * Pure deterministic `quickjs-inline` reducer verification engine (`chronolog-prop-qjs`).
 *
 * Runs directly inside Chronolog's `QuickJsSandbox` across Node, browsers, and Cloudflare Workers
 * with identical fuel, memory, and shadow-stack metering. Produces a canonical
 * `chronolog-verify-result/v1` JSON CAS node (`verdict: 'passed-bounded' | 'refuted' | 'inconclusive'`).
 */
export const CHRONOLOG_PROP_QJS_SOURCE = `
import { canonicalJson, sha256 } from 'chronolog:crypto';
import { put as casPut } from 'chronolog:cas';
${REDUCER_REJECTION_PRELUDE}

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function genAdversarialPayload(rng, step) {
  const kind = Math.floor(rng() * 10);
  if (kind === 0) return null;
  if (kind === 1) return {};
  if (kind === 2) return [];
  if (kind === 3) return { action: 'unknown_' + step, value: Math.floor(rng() * 1000) - 500 };
  if (kind === 4) return { delta: Math.floor(rng() * 200) - 100, count: Math.floor(rng() * 50) };
  if (kind === 5) return { id: 'item_' + (step % 5), text: 'x'.repeat(Math.floor(rng() * 32)) };
  if (kind === 6) return { action: 'set', key: 'k' + (step % 4), value: rng() > 0.5 };
  if (kind === 7) return { action: 'delete', id: 'item_' + (step % 5) };
  if (kind === 8) return { nested: { a: [1, 2, null, 's'], b: true } };
  return 'raw_string_' + step;
}

function deepCloneJson(v) {
  return v === undefined ? undefined : JSON.parse(JSON.stringify(v));
}

// Whoever calls holds every word here. What is no word is refused.
const LOG_WORDS = ${JSON.stringify(LOG_WORDS)};
const isWord = word => typeof word === 'string' && (LOG_WORDS.includes(word) || ${String(PROGRAM_WORD)}.test(word) || ${String(COMMAND_WORD)}.test(word));
function hold(word, asking) {
  if (!isWord(word)) __reject('capability:unknown', word);
  if (asking !== undefined && (asking === null || typeof asking !== 'object' || Array.isArray(asking)
    || !Object.keys(asking).every(key => key === 'at' || key === 'who'))) __reject('capability:asking');
  return true;
}

function makeFakeCtx(logId, config, tx) {
  return Object.freeze({
    logId: logId || '0'.repeat(64),
    config: config === undefined ? null : config,
    can: hold,
    need(word, asking) { hold(word, asking); },
    inCircle() { return false; },
    via(word, asking) { hold(word, asking); return null; },
    only(word, asking) { hold(word, asking); return [[]]; },
    reject: __reject,
    effectId(slot) {
      if (typeof slot !== 'string' || slot.length === 0 || slot.length > 128) __reject('effect:slot_invalid');
      return sha256(canonicalJson(['effect', tx.opId, tx.updateIndex, slot]));
    },
    topic() { return null; },
    query() { return null; },
    topicLastOpId() { return null; },
    authorLastOpId() { return null; },
  });
}

// Match the production call boundary: a deliberate rejection is an outcome, while any
// other exception refutes crash safety. Rejected calls do not advance application state.
function invokeReducer(reducer, state, tx, ctx) {
  try { return reducer.reduce(state, tx, ctx); }
  catch (error) {
    if (!error || error.__chronologReject !== true) throw error;
    return { ok: false, code: error.code,
      ...(error.detail === undefined ? {} : { detail: error.detail }) };
  }
}

// A bounded sampler, not a schema satisfiability solver. Explicit suites can provide
// domain-aware generators; the default interleaves described commands with malformed inputs.
function sampleSchema(schema, rng, depth = 0) {
  if (!schema || typeof schema !== 'object' || depth > 6) return null;
  if (Object.prototype.hasOwnProperty.call(schema, 'const')) return deepCloneJson(schema.const);
  if (Array.isArray(schema.enum) && schema.enum.length) return deepCloneJson(schema.enum[Math.floor(rng() * schema.enum.length)]);
  const choices = schema.oneOf || schema.anyOf;
  if (Array.isArray(choices) && choices.length) return sampleSchema(choices[Math.floor(rng() * choices.length)], rng, depth + 1);
  const type = Array.isArray(schema.type) ? schema.type[Math.floor(rng() * schema.type.length)] : schema.type;
  if (type === 'boolean') return rng() >= 0.5;
  if (type === 'null') return null;
  if (type === 'integer' || type === 'number') {
    const min = Math.ceil(typeof schema.minimum === 'number' ? schema.minimum : 0);
    const max = Math.floor(typeof schema.maximum === 'number' ? schema.maximum : min + 16);
    const span = Math.max(0, Math.min(1024, max - min));
    return min + Math.floor(rng() * (span + 1));
  }
  if (type === 'string') {
    const min = Math.min(128, Math.max(0, Math.ceil(schema.minLength || 0)));
    const max = Math.min(128, Math.max(min, schema.maxLength === undefined ? min + 8 : schema.maxLength));
    return 'x'.repeat(min + Math.floor(rng() * (max - min + 1)));
  }
  if (type === 'array') {
    const min = Math.min(8, Math.max(0, Math.ceil(schema.minItems || 0)));
    const max = Math.min(8, Math.max(min, schema.maxItems === undefined ? min + 2 : schema.maxItems));
    return Array.from({ length: min + Math.floor(rng() * (max - min + 1)) }, () => sampleSchema(schema.items, rng, depth + 1));
  }
  const properties = schema.properties;
  if (type === 'object' || properties) {
    const result = {};
    const required = new Set(Array.isArray(schema.required) ? schema.required : []);
    for (const key of Object.keys(properties || {}).sort().slice(0, 64)) {
      if (required.has(key) || rng() >= 0.5) result[key] = sampleSchema(properties[key], rng, depth + 1);
    }
    return result;
  }
  return null;
}

function validateReducerResult(res) {
  if (!res || typeof res !== 'object' || Array.isArray(res)) return 'result_not_object';
  if (typeof res.ok !== 'boolean') return 'result_ok_not_boolean';
  if (res.ok) {
    if (res.state === undefined) return 'result_missing_state';
    try { canonicalJson(res.state); } catch { return 'result_state_not_json'; }
    if (res.events !== undefined) {
      if (!Array.isArray(res.events)) return 'result_events_not_array';
      try { canonicalJson(res.events); } catch { return 'result_events_not_json'; }
    }
  } else if (typeof res.code !== 'string' || res.code.length === 0) {
    return 'result_missing_error_code';
  }
  return null;
}

function writeResult(resultObj) {
  const json = canonicalJson(resultObj);
  const hash = casPut(json, []);
  return { output: 'cas:sha256-' + hash };
}

export function runPropSuite(targetMod, suiteMod, payload) {
  const inputs = (payload && payload.inputs) || {};
  const params = (payload && payload.params) || {};
  const targetRef = inputs.target;
  const suiteRef = inputs.suite || null;
  const engineRef = typeof params.engineRef === 'string' ? params.engineRef : targetRef;
  const exportName = typeof params.exportName === 'string' ? params.exportName : 'default';
  const bindingIdentity = typeof params.bindingIdentity === 'string' ? params.bindingIdentity : null;
  const publicTargetRef = typeof params.publicTargetRef === 'string' ? params.publicTargetRef : targetRef;
  const publicSpecRef = typeof params.publicSpecRef === 'string' ? params.publicSpecRef : (suiteRef || publicTargetRef);
  const salted = publicTargetRef.startsWith('salted:') || publicSpecRef.startsWith('salted:');
  const seeds = Array.isArray(params.seeds) && params.seeds.length > 0 ? params.seeds : [1, 2, 3, 4];
  const runsPerSeed = typeof params.runsPerSeed === 'number' && params.runsPerSeed >= 1 ? Math.floor(params.runsPerSeed) : 16;
  const maxSteps = typeof params.maxSteps === 'number' && params.maxSteps >= 1 ? Math.floor(params.maxSteps) : 8;
  const maxFuel = typeof params.maxFuel === 'number' ? params.maxFuel : 500000;
  const initialStates = Array.isArray(params.initialStates) && params.initialStates.length > 0 ? params.initialStates : [null];
  const config = params.config === undefined ? null : params.config;

  const reducer = targetMod && targetMod[exportName];
  if (!reducer || typeof reducer.reduce !== 'function') {
    return writeResult({
      format: 'chronolog-verify-result/v1',
      engineRef,
      kind: 'prop-suite',
      verdict: 'refuted',
      reason: 'missing_reduce_export:' + exportName,
      bindingIdentity,
      targetRef: publicTargetRef,
      specRef: publicSpecRef,
      scope: { exportName, seeds, runsPerSeed, maxSteps, maxFuel },
      obligations: [{ name: 'export_has_reduce', status: 'failed' }],
      counterexampleRef: null,
    });
  }

  const suite = suiteMod ? (suiteMod.default || suiteMod) : null;
  const customInvariants = suite && suite.invariants && typeof suite.invariants === 'object' ? suite.invariants : {};
  const customNames = Object.keys(customInvariants).sort();
  const obligationMap = {
    __proto__: null,
    determinism: 'passed-bounded',
    json_safety: 'passed-bounded',
    no_crash_on_fuzz: 'passed-bounded',
  };
  for (const name of customNames) obligationMap[name] = 'passed-bounded';

  let failure = null;
  let describedCommands = [];
  try {
    const description = typeof reducer.describe === 'function' ? reducer.describe() : null;
    if (description && Array.isArray(description.commands)) {
      describedCommands = description.commands.filter(entry => entry && typeof entry.name === 'string')
        .slice().sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
      // What the log asks for before the command runs. With another need it refuses every command of the program
      const wrong = describedCommands.find(entry => entry.needs !== undefined && (!isWord(entry.needs) || entry.needs.startsWith('do:')));
      if (wrong !== undefined) {
        obligationMap.command_needs = 'failed';
        failure = { reason: 'describe_needs:' + wrong.name };
      }
    }
  } catch (error) {
    obligationMap.no_crash_on_fuzz = 'failed';
    failure = { reason: 'describe_threw:' + String(error && error.message || error) };
  }
  let accepted = 0, rejected = 0, namedInvocations = 0;

  outer:
  for (const seed of seeds) {
    if (failure !== null) break;
    const rng = mulberry32(Number(seed) || 1);
    for (let run = 0; run < runsPerSeed; run++) {
      const baseState = suite && typeof suite.initialState === 'function'
        ? suite.initialState(rng)
        : initialStates[run % initialStates.length];
      let state = deepCloneJson(baseState);
      for (let step = 0; step < maxSteps; step++) {
        const described = describedCommands.length > 0 && step % 2 === 0
          ? describedCommands[(run + Math.floor(step / 2)) % describedCommands.length] : null;
        const payloadIn = suite && typeof suite.generateInput === 'function'
          ? suite.generateInput(rng, deepCloneJson(state), step)
          : described ? { command: described.name, arguments: sampleSchema(described.input || { type: 'object' }, rng) }
          : genAdversarialPayload(rng, step);
        if (payloadIn && typeof payloadIn.command === 'string') namedInvocations++;
        const author = sha256('author:' + seed + ':' + (step % 3));
        const opId = sha256('op:' + seed + ':' + run + ':' + step);
        const makeTx = () => Object.freeze({
          author,
          authorTimestampMs: 1700000000000 + step * 1000,
          clockMs: 1700000000000 + step * 1000,
          opId,
          operationId: 'op-' + seed + '-' + run + '-' + step,
          visibility: 'public',
          updateIndex: 0,
          updates: [{ topic: 'target', input: deepCloneJson(payloadIn) }],
          payload: deepCloneJson(payloadIn),
        });
        // Recreate nested inputs and capture the first response before a second
        // invocation can mutate the same object and conceal divergence.
        const runOnce = () => {
          const tx = makeTx();
          const ctx = makeFakeCtx(null, deepCloneJson(config), tx);
          return invokeReducer(reducer, deepCloneJson(state), tx, ctx);
        };
        let res1, res2, first, second, vErr;
        try {
          res1 = runOnce();
          vErr = validateReducerResult(res1);
          if (vErr === null) {
            first = canonicalJson(res1);
            res2 = runOnce();
            vErr = validateReducerResult(res2);
            if (vErr === null) second = canonicalJson(res2);
          }
        } catch (err) {
          obligationMap.no_crash_on_fuzz = 'failed';
          failure = { reason: 'reducer_threw:' + String(err && err.message || err), seed, run, step, payload: payloadIn };
          break outer;
        }
        if (vErr !== null) {
          obligationMap.json_safety = 'failed';
          failure = { reason: vErr, seed, run, step, payload: payloadIn };
          break outer;
        }
        if (first !== second) {
          obligationMap.determinism = 'failed';
          failure = { reason: 'nondeterministic_reduce', seed, run, step, payload: payloadIn };
          break outer;
        }
        res1 = JSON.parse(first);
        if (res1.ok) accepted++; else rejected++;
        const nextState = res1.ok ? res1.state : state;
        for (const invName of customNames) {
          let ok = false;
          try {
            ok = customInvariants[invName](deepCloneJson(state), deepCloneJson(nextState), deepCloneJson(payloadIn), deepCloneJson(res1)) === true;
          } catch {
            ok = false;
          }
          if (!ok) {
            obligationMap[invName] = 'failed';
            failure = { reason: 'invariant_failed:' + invName, seed, run, step, payload: payloadIn };
            break outer;
          }
        }
        state = nextState;
      }
    }
  }

  const obligations = Object.keys(obligationMap).sort().map(name => ({
    name, status: failure !== null && obligationMap[name] !== 'failed' ? 'inconclusive' : obligationMap[name],
  }));
  let counterexampleRef = null;
  if (failure !== null && !salted) {
    counterexampleRef = 'cas:sha256-' + casPut(canonicalJson(failure), []);
  }
  return writeResult({
    format: 'chronolog-verify-result/v1',
    engineRef,
    kind: 'prop-suite',
    verdict: failure === null ? 'passed-bounded' : 'refuted',
    reason: failure === null ? null : failure.reason,
    bindingIdentity,
    targetRef: publicTargetRef,
    specRef: publicSpecRef,
    scope: { exportName, seeds, runsPerSeed, maxSteps, maxFuel,
      coverage: { accepted, rejected, namedInvocations } },
    obligations,
    counterexampleRef,
  });
}
`.trimStart()

export interface EnsurePropQjsEngineResult {
  readonly pkgHash: string
  readonly pkgRef: string
}

/** Store the deterministic `chronolog-prop-qjs` package into CAS (`chronolog-pkg/v1`). */
export async function putPropQjsEngine(
  cas: ContentAddressedStore,
  partition: CasPartition = 'public',
): Promise<EnsurePropQjsEngineResult> {
  const pkg = await putPackageDag(cas, {
    name: 'chronolog-prop-qjs',
    version: '1.0.0',
    runtime: 'esm-quickjs',
    files: { 'index.js': utf8(CHRONOLOG_PROP_QJS_SOURCE) },
    exports: { '.': 'index.js' },
    dependencies: {},
    builtins: ['chronolog:crypto', 'chronolog:cas'],
  }, partition)
  return { pkgHash: pkg.hash, pkgRef: pkg.ref }
}

export interface VerifyReducerDerivationOptions {
  readonly cas: ContentAddressedStore
  readonly targetRef: string
  readonly suiteRef?: string
  readonly exportName?: string
  readonly bindingIdentity?: string | null
  readonly config?: JsonValue
  readonly initialStates?: readonly JsonValue[]
  readonly seeds?: readonly number[]
  readonly runsPerSeed?: number
  readonly maxSteps?: number
  readonly maxFuel?: number
  readonly maxMemoryBytes?: number
  readonly partition?: CasPartition
  readonly sandbox?: QuickJsSandbox
}

export interface VerifyReducerDerivationResult {
  readonly engineRef: string
  readonly drvHash: string
  readonly drvRef: string
  readonly outputHash: string
  readonly outputRef: string
  readonly result: VerifyResultNode
}

/**
 * Compile and evaluate a deterministic `quickjs-inline` `chronolog-drv/v2` verification derivation
 * against a packed `chronolog-pkg/v1` reducer. Produces identical `drvRef` and `outputRef` hashes
 * on Node, browsers, and Cloudflare Workers.
 */
export async function verifyReducerPackage(
  options: VerifyReducerDerivationOptions,
): Promise<VerifyReducerDerivationResult> {
  const partition: CasPartition = options.partition ?? 'public'
  const engine = await putPropQjsEngine(options.cas, partition)
  const seeds = options.seeds ?? [1, 2, 3, 4]
  const runsPerSeed = options.runsPerSeed ?? 12
  const maxSteps = options.maxSteps ?? 8
  const maxFuel = options.maxFuel ?? 500_000
  const maxMemoryBytes = options.maxMemoryBytes ?? 32 * 1024 * 1024
  const exportName = options.exportName ?? 'default'

  const inputs = [
    { name: 'target', ref: options.targetRef },
    ...(options.suiteRef === undefined ? [] : [{ name: 'suite', ref: options.suiteRef }]),
  ]

  const harnessEntry = expectedPropHarnessEntry(options.suiteRef !== undefined)

  // Recursively traverse target/suite packages AND all of their package dependencies to collect
  // every transitively referenced `chronolog/*` standard module and link them into
  // `harnessPkg.dependencies` so `cas.collectSubgraph([drvHash])` is 100% self-contained and
  // version-pinned across Chronolog upgrades!
  const referencedStdDeps = new Set<string>()
  const pkgQueue: string[] = options.suiteRef === undefined ? [options.targetRef] : [options.targetRef, options.suiteRef]
  const visitedPkgs = new Set<string>()
  while (pkgQueue.length > 0) {
    const pkgRef = pkgQueue.shift()!
    if (visitedPkgs.has(pkgRef)) continue
    visitedPkgs.add(pkgRef)
    const node = await options.cas.get(parseCasRef(pkgRef), partition)
    if (node === null) continue
    try {
      const pkg = decodePackageNode(node.bytes)
      for (const fileRef of Object.values(pkg.files)) {
        const bytes = await readBlobDag(options.cas, parseCasRef(fileRef), partition)
        if (bytes !== null) for (const name of standardModulesIn(new TextDecoder().decode(bytes))) referencedStdDeps.add(name)
      }
      for (const depRef of Object.values(pkg.dependencies)) {
        if (!visitedPkgs.has(depRef)) pkgQueue.push(depRef)
      }
    } catch { /* non-package node */ }
  }
  const stdImports = await seedStandardModules(options.cas, referencedStdDeps, partition)

  const harnessPkg = await putPackageDag(options.cas, {
    name: 'chronolog-prop-qjs-harness',
    version: '1.0.0',
    runtime: 'esm-quickjs',
    files: { 'index.js': utf8(harnessEntry) },
    exports: { '.': 'index.js' },
    dependencies: {
      __engine__: engine.pkgRef,
      __target__: options.targetRef,
      ...(options.suiteRef === undefined ? {} : { __suite__: options.suiteRef }),
      ...stdImports,
    },
    builtins: ['chronolog:crypto', 'chronolog:cas'],
  }, partition)

  const drvStored = await putDerivationNode(options.cas, {
    format: 'chronolog-drv/v2',
    profile: 'quickjs-inline',
    fn: harnessPkg.ref,
    inputs,
    params: {
      engineRef: engine.pkgRef,
      exportName,
      bindingIdentity: options.bindingIdentity ?? null,
      publicTargetRef: options.targetRef,
      publicSpecRef: options.suiteRef ?? options.targetRef,
      seeds: [...seeds],
      runsPerSeed,
      maxSteps,
      maxFuel,
      ...(options.config === undefined ? {} : { config: options.config }),
      ...(options.initialStates === undefined ? {} : { initialStates: [...options.initialStates] }),
    },
    limits: { maxMemoryBytes, maxFuel },
    verifiable: true,
  }, partition)

  const ownSandbox = options.sandbox === undefined
  const sandbox = options.sandbox ?? new QuickJsSandbox()
  try {
    const evaluated = await evaluateDerivation({
      drvRefOrHash: drvStored.ref,
      cas: options.cas,
      sandbox,
      partition,
      imports: STANDARD_MODULE_IMPORTS,
    })
    const outBytes = await readBlobDag(options.cas, parseCasRef(evaluated.outputRef), partition)
    const rawNode = outBytes ?? (await options.cas.get(evaluated.outputHash, partition))?.bytes
    if (rawNode === undefined || rawNode === null) {
      throw new Error(`VERIFY_RESULT_MISSING_IN_CAS:${evaluated.outputRef}`)
    }
    const result = decodeVerifyResultNode(rawNode)
    return {
      engineRef: engine.pkgRef,
      drvHash: drvStored.hash,
      drvRef: drvStored.ref,
      outputHash: evaluated.outputHash,
      outputRef: evaluated.outputRef,
      result,
    }
  } finally {
    if (ownSandbox) sandbox.dispose()
  }
}
