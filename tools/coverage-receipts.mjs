import { createHash } from 'node:crypto';
import { Buffer } from 'node:buffer';
import { createRequire } from 'node:module';
import { normalizeInventory } from './coverage-plan.mjs';

const require = createRequire(import.meta.url);
const vitestRequire = createRequire(require.resolve('vitest/package.json'));
const { parse: parseBlob } = vitestRequire('flatted');

export function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value !== null && typeof value === 'object') return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  return JSON.stringify(value);
}
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export const digest = value => sha256(canonical(value));
const equal = (actual, expected, code) => { if (canonical(actual) !== canonical(expected)) throw new Error(code); };
const requireThat = (condition, code) => { if (!condition) throw new Error(code); };

export function assertPrerequisites(needs) {
  for (const name of ['fast-js', 'cross-platform', 'build-and-packages', 'coverage-shards']) {
    requireThat(needs?.[name]?.result === 'success', 'COVERAGE_PREREQUISITE_FAILED: ' + name);
  }
}

export function assertMergedTotals(merged, shards) {
  requireThat(merged.passed === shards.reduce((sum, shard) => sum + shard.passed, 0), 'COVERAGE_MERGED_PASSED_MISMATCH');
  equal([...merged.skipped].sort(), shards.flatMap(shard => shard.skipped).sort(), 'COVERAGE_MERGED_SKIPPED_MISMATCH');
}

function assertCoverageMap(coverage) {
  requireThat(coverage && !Array.isArray(coverage) && typeof coverage === 'object' && Object.keys(coverage).length > 0, 'COVERAGE_MAP_EMPTY');
  let hits = 0;
  for (const [file, value] of Object.entries(coverage)) {
    requireThat(value?.path === file && value.statementMap && value.fnMap && value.branchMap && value.s && value.f && value.b, 'COVERAGE_MAP_INVALID');
    for (const count of Object.values(value.s)) {
      requireThat(Number.isFinite(count) && count >= 0, 'COVERAGE_MAP_INVALID_COUNT');
      hits += count;
    }
  }
  requireThat(hits > 0, 'COVERAGE_MAP_NO_EXECUTION');
}

export function validateTestReport(report, root, assignedFiles, allowedSkips, requireCoverage = true) {
  requireThat(report?.success === true && report.numFailedTests === 0 && report.numFailedTestSuites === 0 &&
    report.numPendingTestSuites === 0 && report.numTodoTests === 0, 'COVERAGE_TEST_REPORT_FAILED');
  requireThat(Array.isArray(report.testResults), 'COVERAGE_TEST_REPORT_INVALID');
  const files = normalizeInventory(root, report.testResults.map(file => ({ file: file.name })));
  equal(files, [...assignedFiles].sort(), 'COVERAGE_TEST_FILES_MISMATCH');
  const seenSkips = [];
  let passed = 0;
  const cases = new Map();
  for (const file of report.testResults) {
    const path = normalizeInventory(root, [{ file: file.name }])[0];
    requireThat(file.status === 'passed' && !file.message && Array.isArray(file.assertionResults) && file.assertionResults.length > 0, 'COVERAGE_TEST_FILE_INCOMPLETE: ' + path);
    const assertions = [];
    for (const item of file.assertionResults) {
      requireThat(typeof item.fullName === 'string' && Array.isArray(item.failureMessages) && item.failureMessages.length === 0, 'COVERAGE_ASSERTION_INVALID');
      if (item.status === 'passed') {
        requireThat(Number.isFinite(item.duration) && item.duration >= 0, 'COVERAGE_ASSERTION_INCOMPLETE');
        passed++;
      } else if (item.status === 'skipped') {
        requireThat((allowedSkips[path] ?? []).includes(item.fullName), 'COVERAGE_UNEXPECTED_SKIP: ' + path + ': ' + item.fullName);
        seenSkips.push(path + ':' + item.fullName);
      } else throw new Error('COVERAGE_ASSERTION_INCOMPLETE: ' + item.fullName);
      assertions.push({ name: item.fullName, status: item.status });
    }
    cases.set(path, assertions.sort((a, b) => canonical(a).localeCompare(canonical(b))));
  }
  const expectedSkips = assignedFiles.flatMap(file => (allowedSkips[file] ?? []).map(name => file + ':' + name)).sort();
  equal(seenSkips.sort(), expectedSkips, 'COVERAGE_EXPECTED_SKIPS_CHANGED');
  equal([report.numTotalTests, report.numPassedTests, report.numPendingTests], [passed + seenSkips.length, passed, seenSkips.length], 'COVERAGE_TEST_TOTALS_MISMATCH');
  if (requireCoverage) assertCoverageMap(report.coverageMap);
  return { files, cases, passed, skipped: seenSkips };
}

function blobCases(tasks, prefix = []) {
  requireThat(Array.isArray(tasks), 'COVERAGE_BLOB_TASKS_INVALID');
  return tasks.flatMap(task => {
    requireThat(task && typeof task.name === 'string', 'COVERAGE_BLOB_TASK_INVALID');
    if (task.type === 'suite') {
      const completed = task.result && ['pass', 'skip'].includes(task.result.state);
      const skipped = !task.result && task.mode === 'skip';
      requireThat(!task.result?.errors?.length && (completed || skipped), 'COVERAGE_BLOB_SUITE_INCOMPLETE');
      return blobCases(task.tasks, [...prefix, task.name]);
    }
    requireThat(task.type === 'test' && !task.result?.errors?.length, 'COVERAGE_BLOB_TEST_INVALID');
    const state = task.result?.state ?? task.mode;
    requireThat(state === 'pass' || state === 'skip', 'COVERAGE_BLOB_TEST_INCOMPLETE');
    return [{ name: [...prefix, task.name].join(' '), status: state === 'pass' ? 'passed' : 'skipped' }];
  });
}

export function validateBlob(bytes, report, identity, assignment, allowedSkips) {
  const blob = parseBlob(bytes.toString('utf8'));
  requireThat(Array.isArray(blob) && blob.length === 6 && blob[0] === identity.versions.vitest, 'COVERAGE_BLOB_VERSION');
  const [ , files, errors, modules, coverage, elapsed] = blob;
  requireThat(Array.isArray(errors) && errors.length === 0, 'COVERAGE_BLOB_UNHANDLED_ERRORS');
  requireThat(Array.isArray(files) && Array.isArray(modules) && Number.isFinite(elapsed) && elapsed > 0, 'COVERAGE_BLOB_INVALID');
  const checked = validateTestReport(report, identity.checkoutRoot, assignment, allowedSkips);
  equal(normalizeInventory(identity.checkoutRoot, files.map(file => ({ file: file.filepath, projectName: file.projectName }))), checked.files, 'COVERAGE_BLOB_FILES_MISMATCH');
  for (const file of files) {
    requireThat(file.result?.state === 'pass' && !file.result.errors?.length, 'COVERAGE_BLOB_FILE_INCOMPLETE');
    const path = normalizeInventory(identity.checkoutRoot, [{ file: file.filepath }])[0];
    const cases = blobCases(file.tasks).sort((a, b) => canonical(a).localeCompare(canonical(b)));
    equal(cases, checked.cases.get(path), 'COVERAGE_BLOB_CASES_MISMATCH');
  }
  assertCoverageMap(coverage);
  equal(coverage, report.coverageMap, 'COVERAGE_MAP_MISMATCH');
  return checked;
}

export function validateShardSet({ identity, plan, artifacts, allowedSkips, profile }) {
  requireThat(Array.isArray(artifacts) && artifacts.length === plan.count, 'COVERAGE_SHARD_COUNT');
  const seen = new Set();
  const checked = [];
  for (const artifact of artifacts) {
    const { receipt, blob, tests } = artifact;
    requireThat(receipt?.format === 'chronolog-coverage-shard/v1', 'COVERAGE_RECEIPT_INVALID');
    requireThat(Number.isInteger(receipt.index) && receipt.index > 0 && receipt.index <= plan.count && !seen.has(receipt.index), 'COVERAGE_SHARD_DUPLICATE_OR_INVALID');
    seen.add(receipt.index);
    equal(receipt.identity, identity, 'COVERAGE_IDENTITY_MISMATCH');
    equal(receipt.profile, profile, 'COVERAGE_PROFILE_MISMATCH');
    equal(receipt.count, plan.count, 'COVERAGE_SHARD_COUNT');
    const assignment = plan.shards[receipt.index - 1].files;
    equal(receipt.assignedFiles, assignment, 'COVERAGE_ASSIGNMENT_MISMATCH');
    requireThat(receipt.exitCode === 0 && receipt.signal === null && receipt.error === null, 'COVERAGE_CHILD_FAILED');
    requireThat(Buffer.isBuffer(blob) && Buffer.isBuffer(tests), 'COVERAGE_REPORT_MISSING');
    equal(receipt.reports, {
      'blob.json': { sha256: sha256(blob), bytes: blob.length },
      'tests.json': { sha256: sha256(tests), bytes: tests.length },
    }, 'COVERAGE_REPORT_TAMPERED');
    const report = JSON.parse(tests.toString('utf8'));
    const result = validateBlob(blob, report, identity, assignment, allowedSkips);
    checked.push({ index: receipt.index, passed: result.passed, skipped: result.skipped, files: result.files });
  }
  equal(checked.flatMap(item => item.files).sort(), plan.inventory, 'COVERAGE_COMPLETE_INVENTORY_MISMATCH');
  return checked.sort((a, b) => a.index - b.index);
}
