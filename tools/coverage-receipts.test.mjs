import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createRequire } from 'node:module';
import test from 'node:test';
import { planCoverage } from './coverage-plan.mjs';
import { assertMergedTotals, assertPrerequisites, sha256, validateShardSet } from './coverage-receipts.mjs';

const require = createRequire(import.meta.url);
const { parse, stringify } = createRequire(require.resolve('vitest/package.json'))('flatted');
const identity = {
  source: 'a'.repeat(40), tree: 'b'.repeat(40), cleanTracked: true, checkoutRoot: '/repo',
  lockHash: 'lock', configHash: 'config', plannerHash: 'planner', inventoryHash: 'inventory',
  runId: '123', runAttempt: '2', versions: { node: '24.22.3', pnpm: '10.12.4', vitest: '3.2.7', provider: '3.2.7' },
};
const profile = { provider: 'v8', timingNotQualifiedByCoverage: ['maxGap < 200ms'] };
const files = ['packages/p/a.test.ts', 'packages/p/b.test.ts'];
const plan = planCoverage(files, {}, 2);

function seal(artifact, report, blob) {
  artifact.tests = Buffer.from(JSON.stringify(report));
  artifact.blob = Buffer.from(stringify(blob));
  artifact.receipt.reports = Object.fromEntries([['blob.json', artifact.blob], ['tests.json', artifact.tests]]
    .map(([name, bytes]) => [name, { sha256: sha256(bytes), bytes: bytes.length }]));
  return artifact;
}

function fixture() {
  const artifacts = plan.shards.map(shard => {
    const path = '/repo/' + shard.files[0];
    const coveragePath = '/repo/packages/p/source.ts';
    const coverageMap = { [coveragePath]: { path: coveragePath, statementMap: { 0: { start: { line: 1, column: 0 }, end: { line: 1, column: 1 } } }, fnMap: {}, branchMap: {}, s: { 0: 1 }, f: {}, b: {} } };
    const assertion = { fullName: 'passes', status: 'passed', duration: 1, failureMessages: [] };
    const report = { success: true, numFailedTests: 0, numFailedTestSuites: 0, numPendingTestSuites: 0, numTodoTests: 0,
      numTotalTests: 1, numPassedTests: 1, numPendingTests: 0, coverageMap,
      testResults: [{ name: path, status: 'passed', message: '', assertionResults: [assertion] }] };
    const task = { type: 'test', name: 'passes', mode: 'run', result: { state: 'pass' } };
    const blob = ['3.2.7', [{ filepath: path, projectName: '', result: { state: 'pass' }, tasks: [task] }], [], [['', []]], coverageMap, 10];
    const receipt = { format: 'chronolog-coverage-shard/v1', index: shard.index, count: 2, identity: JSON.parse(JSON.stringify(identity)), profile,
      assignedFiles: shard.files, exitCode: 0, signal: null, error: null };
    return seal({ receipt }, report, blob);
  });
  return { identity, plan, artifacts, profile, allowedSkips: {} };
}

function mutateReports(input, change) {
  const artifact = input.artifacts[0];
  const report = JSON.parse(artifact.tests);
  const blob = parse(artifact.blob.toString());
  change(report, blob);
  seal(artifact, report, blob);
}

test('complete successful shards preserve every assigned file and independent report agreement', () => {
  const checked = validateShardSet(fixture());
  assert.deepEqual(checked.flatMap(item => item.files).sort(), files);
  assert.equal(checked.reduce((sum, item) => sum + item.passed, 0), 2);
});

test('missing, extra and duplicate shards cannot produce aggregate success', () => {
  for (const change of [input => input.artifacts.pop(), input => input.artifacts.push(input.artifacts[0]), input => { input.artifacts[1] = input.artifacts[0]; }]) {
    const input = fixture(); change(input);
    assert.throws(() => validateShardSet(input), /COVERAGE_SHARD/);
  }
});

test('source, tree, lock, config, planner, inventory, versions and workflow attempt are all bound', () => {
  for (const field of ['source', 'tree', 'lockHash', 'configHash', 'plannerHash', 'inventoryHash', 'runId', 'runAttempt', 'checkoutRoot', 'cleanTracked']) {
    const input = fixture(); input.artifacts[0].receipt.identity[field] = 'different';
    assert.throws(() => validateShardSet(input), /IDENTITY_MISMATCH/, field);
  }
  const input = fixture(); input.artifacts[0].receipt.identity.versions.node = '22';
  assert.throws(() => validateShardSet(input), /IDENTITY_MISMATCH/);
});

test('a failed child cannot be rescued by JsonReporter success, and absent or tampered reports fail', () => {
  const failed = fixture(); failed.artifacts[0].receipt.exitCode = 1;
  assert.throws(() => validateShardSet(failed), /CHILD_FAILED/);
  const missing = fixture(); delete missing.artifacts[0].blob;
  assert.throws(() => validateShardSet(missing), /REPORT_MISSING/);
  const tampered = fixture(); tampered.artifacts[0].blob = Buffer.concat([tampered.artifacts[0].blob, Buffer.from(' ')]);
  assert.throws(() => validateShardSet(tampered), /REPORT_TAMPERED/);
});

test('the actual current inventory rejects omitted files and newly introduced tests', () => {
  const omitted = fixture();
  mutateReports(omitted, report => { report.testResults = []; });
  assert.throws(() => validateShardSet(omitted), /INVENTORY_EMPTY/);
  const added = fixture(); added.plan = planCoverage([...files, 'packages/p/new.test.ts'], {}, 2);
  assert.throws(() => validateShardSet(added), /ASSIGNMENT_MISMATCH/);
});

test('raw blob incomplete states and unhandled errors fail even when JSON claims success', () => {
  for (const state of ['run', 'queued', 'todo', 'fail', 'unknown']) {
    const input = fixture(); mutateReports(input, (_report, blob) => { blob[1][0].tasks[0].result.state = state; });
    assert.throws(() => validateShardSet(input), /BLOB_TEST_INCOMPLETE/, state);
  }
  const input = fixture(); mutateReports(input, (_report, blob) => { blob[2].push({ message: 'unhandled rejection' }); });
  assert.throws(() => validateShardSet(input), /BLOB_UNHANDLED_ERRORS/);
  const unfinishedSuite = fixture();
  mutateReports(unfinishedSuite, (report, blob) => {
    report.testResults[0].assertionResults[0].fullName = 'unfinished passes';
    blob[1][0].tasks = [{ type: 'suite', name: 'unfinished', mode: 'run', tasks: blob[1][0].tasks }];
  });
  assert.throws(() => validateShardSet(unfinishedSuite), /BLOB_SUITE_INCOMPLETE/);
});

test('only exact recorded skips are allowed; pending cases, new skips and lost expected skips fail', () => {
  const skipped = fixture();
  mutateReports(skipped, (report, blob) => {
    report.testResults[0].assertionResults[0].status = 'skipped';
    report.numPassedTests = 0; report.numPendingTests = 1;
    blob[1][0].tasks[0].result.state = 'skip';
  });
  assert.throws(() => validateShardSet(skipped), /UNEXPECTED_SKIP/);
  skipped.allowedSkips = { [skipped.plan.shards[0].files[0]]: ['passes'] };
  assert.equal(validateShardSet(skipped)[0].skipped.length, 1);
  const pending = fixture(); mutateReports(pending, report => { report.testResults[0].assertionResults[0].status = 'pending'; });
  assert.throws(() => validateShardSet(pending), /ASSERTION_INCOMPLETE/);
  const absent = fixture(); absent.allowedSkips = skipped.allowedSkips;
  assert.throws(() => validateShardSet(absent), /EXPECTED_SKIPS_CHANGED/);
});

test('empty coverage, disagreeing coverage maps, forged totals and wrong native versions fail', () => {
  const empty = fixture(); mutateReports(empty, (report, blob) => { report.coverageMap = {}; blob[4] = {}; });
  assert.throws(() => validateShardSet(empty), /MAP_EMPTY/);
  const mismatch = fixture(); mutateReports(mismatch, (_report, blob) => { Object.values(blob[4])[0].s[0] = 2; });
  assert.throws(() => validateShardSet(mismatch), /MAP_MISMATCH/);
  const totals = fixture(); mutateReports(totals, report => { report.numTotalTests++; });
  assert.throws(() => validateShardSet(totals), /TOTALS_MISMATCH/);
  const version = fixture(); mutateReports(version, (_report, blob) => { blob[0] = '3.2.6'; });
  assert.throws(() => validateShardSet(version), /BLOB_VERSION/);
});

test('required verify refuses a missing or failed uninstrumented, build, or coverage prerequisite', () => {
  const names = ['fast-js', 'cross-platform', 'build-and-packages', 'coverage-shards'];
  const good = Object.fromEntries(names.map(name => [name, { result: 'success' }]));
  assert.doesNotThrow(() => assertPrerequisites(good));
  for (const name of names) {
    assert.throws(() => assertPrerequisites({ ...good, [name]: { result: 'failure' } }), /PREREQUISITE_FAILED/);
    const absent = { ...good }; delete absent[name];
    assert.throws(() => assertPrerequisites(absent), /PREREQUISITE_FAILED/);
  }
});

test('a locally consistent merged report cannot omit a passed case or change the shard skip union', () => {
  const shards = [{ passed: 2, skipped: ['one'] }, { passed: 3, skipped: ['two'] }];
  assert.doesNotThrow(() => assertMergedTotals({ passed: 5, skipped: ['two', 'one'] }, shards));
  assert.throws(() => assertMergedTotals({ passed: 4, skipped: ['one', 'two'] }, shards), /MERGED_PASSED_MISMATCH/);
  assert.throws(() => assertMergedTotals({ passed: 5, skipped: ['one'] }, shards), /MERGED_SKIPPED_MISMATCH/);
});
