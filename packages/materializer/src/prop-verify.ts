import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import {
  casRef,
  computeCasHash,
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
import { STANDARD_MODULE_IMPORTS, STANDARD_MODULE_SOURCES } from './std-modules.js'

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

function makeFakeCtx(author, logId, config) {
  return Object.freeze({
    logId: logId || '0'.repeat(64),
    config: config === undefined ? null : config,
    can(cap) {
      return cap === 'writer' || cap === 'reader' || cap === 'member' || cap === 'administrator';
    },
    reject(code, detail) {
      return detail === undefined ? { ok: false, code: String(code) } : { ok: false, code: String(code), detail: String(detail) };
    },
    topic() { return null; },
    query() { return null; },
    mount() { return null; },
    mountQuery() { return null; },
    opOutcome() { return null; },
    topicLastOpId() { return null; },
    authorLastOpId() { return null; },
  });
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
    determinism: 'passed-bounded',
    json_safety: 'passed-bounded',
    no_crash_on_fuzz: 'passed-bounded',
  };
  for (const name of customNames) obligationMap[name] = 'passed-bounded';

  let failure = null;

  outer:
  for (const seed of seeds) {
    const rng = mulberry32(Number(seed) || 1);
    for (let run = 0; run < runsPerSeed; run++) {
      const baseState = suite && typeof suite.initialState === 'function'
        ? suite.initialState(rng)
        : initialStates[run % initialStates.length];
      let state = deepCloneJson(baseState);
      for (let step = 0; step < maxSteps; step++) {
        const payloadIn = suite && typeof suite.generateInput === 'function'
          ? suite.generateInput(rng, deepCloneJson(state), step)
          : genAdversarialPayload(rng, step);
        const author = sha256('author:' + seed + ':' + (step % 3));
        const opId = sha256('op:' + seed + ':' + run + ':' + step);
        const txObj = Object.freeze({
          author,
          authorTimestampMs: 1700000000000 + step * 1000,
          opId,
          operationId: 'op-' + seed + '-' + run + '-' + step,
          visibility: 'public',
          payload: deepCloneJson(payloadIn),
        });
        const ctx = makeFakeCtx(author, null, config);
        let res1, res2;
        try {
          res1 = reducer.reduce(deepCloneJson(state), txObj, ctx);
          res2 = reducer.reduce(deepCloneJson(state), txObj, ctx);
        } catch (err) {
          obligationMap.no_crash_on_fuzz = 'failed';
          failure = { reason: 'reducer_threw:' + String(err && err.message || err), seed, run, step, payload: payloadIn };
          break outer;
        }
        const vErr = validateReducerResult(res1);
        if (vErr !== null) {
          obligationMap.json_safety = 'failed';
          failure = { reason: vErr, seed, run, step, payload: payloadIn };
          break outer;
        }
        if (canonicalJson(res1) !== canonicalJson(res2)) {
          obligationMap.determinism = 'failed';
          failure = { reason: 'nondeterministic_reduce', seed, run, step, payload: payloadIn };
          break outer;
        }
        const nextState = res1.ok ? res1.state : state;
        for (const invName of customNames) {
          let ok = false;
          try {
            ok = Boolean(customInvariants[invName](deepCloneJson(state), deepCloneJson(nextState), payloadIn, res1));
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

  const obligations = Object.keys(obligationMap).sort().map(name => ({ name, status: obligationMap[name] }));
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
    scope: { exportName, seeds, runsPerSeed, maxSteps, maxFuel },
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
  const referencedStdDeps: Record<string, string> = {}
  const stdRefRe = /['"](chronolog\/[a-z0-9/_-]+)['"]/gu
  const scanQueue: string[] = []
  const enqueueStdRefs = (text: string): void => {
    for (const m of text.matchAll(stdRefRe)) {
      const spec = m[1]!
      if (referencedStdDeps[spec] !== undefined) continue
      const stdHashRef = STANDARD_MODULE_IMPORTS[spec]
      const stdSrc = STANDARD_MODULE_SOURCES[spec]
      if (stdHashRef !== undefined && stdSrc !== undefined) {
        referencedStdDeps[spec] = stdHashRef
        scanQueue.push(spec)
      }
    }
  }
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
        if (bytes !== null) enqueueStdRefs(new TextDecoder().decode(bytes))
      }
      for (const depRef of Object.values(pkg.dependencies)) {
        if (!visitedPkgs.has(depRef)) pkgQueue.push(depRef)
      }
    } catch { /* non-package node */ }
  }
  while (scanQueue.length > 0) {
    const spec = scanQueue.shift()!
    const src = STANDARD_MODULE_SOURCES[spec]!
    await options.cas.put(utf8(src), [], partition)
    enqueueStdRefs(src)
  }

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
      ...referencedStdDeps,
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

/** Compute the CAS hash of `chronolog-prop-qjs` source without needing a store (for diagnostics). */
export function propQjsSourceDigest(): string {
  return casRef(computeCasHash(utf8(CHRONOLOG_PROP_QJS_SOURCE), []))
}
