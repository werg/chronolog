#!/usr/bin/env node
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import process from 'node:process';
import { COVERAGE_SHARD_COUNT, normalizeInventory, planCoverage, readCoverageCosts } from './coverage-plan.mjs';
import { assertMergedTotals, assertPrerequisites, canonical, digest, sha256, validateBlob, validateShardSet, validateTestReport } from './coverage-receipts.mjs';
import { validateCoverageProfile } from './coverage-profile-setup.mjs';

const configFiles = ['vitest.config.ts', 'tools/coverage-shards.config.mjs', 'tools/coverage-profile.json', 'tools/coverage-profile-setup.mjs', 'test/coverage-profile.ts', 'tools/coverage-skips.json'];
const plannerFiles = ['tools/coverage-plan.mjs', 'tools/coverage-sequencer.mjs', 'tools/coverage-costs.json', 'tools/coverage-receipts.mjs', 'tools/coverage-qualification.mjs'];
const readJson = path => JSON.parse(readFileSync(path, 'utf8'));
const writeJson = (path, value) => writeFileSync(path, JSON.stringify(value, null, 2) + '\n');
const git = (root, args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();
const vitest = root => join(root, 'node_modules/vitest/vitest.mjs');
const hashes = (root, files) => Object.fromEntries(files.map(file => [file, sha256(readFileSync(join(root, file)))]));

export function sourceIdentity(root, inventory) {
  root = realpathSync(root);
  if (realpathSync(git(root, ['rev-parse', '--show-toplevel'])) !== root) throw new Error('COVERAGE_REPOSITORY_ROOT');
  if (git(root, ['status', '--porcelain', '--untracked-files=no'])) throw new Error('COVERAGE_DIRTY_SOURCE');
  const tracked = new Set(execFileSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8' }).split('\0'));
  for (const file of [...inventory, ...configFiles, ...plannerFiles, 'pnpm-lock.yaml']) {
    if (!tracked.has(file)) throw new Error('COVERAGE_UNTRACKED_INPUT: ' + file);
  }
  const require = createRequire(join(root, 'package.json'));
  const version = name => readJson(require.resolve(name + '/package.json')).version;
  const runId = process.env.GITHUB_RUN_ID ?? 'local';
  const runAttempt = process.env.GITHUB_RUN_ATTEMPT ?? '1';
  if (process.env.CI && (!/^\d+$/.test(runId) || !/^\d+$/.test(runAttempt))) throw new Error('COVERAGE_RUN_IDENTITY_MISSING');
  const versions = { node: process.versions.node,
    pnpm: execFileSync('pnpm', ['--version'], { cwd: root, encoding: 'utf8' }).trim(),
    vitest: version('vitest'), provider: version('@vitest/coverage-v8') };
  if (versions.vitest !== '3.2.7' || versions.provider !== '3.2.7') throw new Error('COVERAGE_NATIVE_FORMAT_VERSION_UNQUALIFIED');
  return {
    source: git(root, ['rev-parse', 'HEAD']), tree: git(root, ['rev-parse', 'HEAD^{tree}']),
    cleanTracked: true, checkoutRoot: root, platform: process.platform, arch: process.arch,
    lockHash: sha256(readFileSync(join(root, 'pnpm-lock.yaml'))),
    configHash: digest(hashes(root, configFiles)), plannerHash: digest(hashes(root, plannerFiles)),
    inventoryHash: digest(inventory), versions, runId, runAttempt,
  };
}

export function discoverCoverage(root, outputFile) {
  mkdirSync(dirname(outputFile), { recursive: true });
  const child = spawnSync(process.execPath, [vitest(root), 'list', '--filesOnly', '--json=' + outputFile], { cwd: root, stdio: 'inherit' });
  if (child.status !== 0 || child.signal || child.error) throw new Error('COVERAGE_DISCOVERY_FAILED');
  return normalizeInventory(root, readJson(outputFile));
}

function sameIdentity(root, inventory, expected) {
  if (canonical(sourceIdentity(root, inventory)) !== canonical(expected)) throw new Error('COVERAGE_SOURCE_CHANGED_DURING_RUN');
}

export function runShard(root, index, count = COVERAGE_SHARD_COUNT) {
  root = realpathSync(root);
  if (!Number.isInteger(index) || !Number.isInteger(count) || count < 1 || index < 1 || index > count) throw new Error('COVERAGE_SHARD_ARGUMENT');
  const output = join(root, 'artifacts', 'coverage-shard-' + index);
  rmSync(output, { recursive: true, force: true });
  mkdirSync(output, { recursive: true });
  const inventory = discoverCoverage(root, join(output, 'inventory.json'));
  const identity = sourceIdentity(root, inventory);
  const plan = planCoverage(inventory, readCoverageCosts(root), count);
  const profile = readJson(join(root, 'tools/coverage-profile.json'));
  validateCoverageProfile(profile);
  const allowedSkips = readJson(join(root, 'tools/coverage-skips.json'));
  writeJson(join(output, 'plan.json'), plan);
  const assignedFiles = plan.shards[index - 1].files;
  const args = [vitest(root), 'run', '--coverage', '--no-file-parallelism', '--maxWorkers=1',
    '--shard=' + index + '/' + count, '--config=./tools/coverage-shards.config.mjs',
    '--reporter=default', '--reporter=blob', '--reporter=json',
    '--outputFile.blob=' + join(output, 'blob.json'), '--outputFile.json=' + join(output, 'tests.json'),
    '--coverage.reportsDirectory=' + join(output, 'coverage'),
    ...['statements', 'branches', 'functions', 'lines'].map(name => '--coverage.thresholds.' + name + '=0')];
  const child = spawnSync(process.execPath, args, { cwd: root, stdio: 'inherit' });
  const receipt = { format: 'chronolog-coverage-shard/v1', identity, index, count, assignedFiles, profile,
    exitCode: child.status, signal: child.signal ?? null, error: child.error?.message ?? null, reports: {} };
  try {
    sameIdentity(root, inventory, identity);
    const blob = readFileSync(join(output, 'blob.json'));
    const tests = readFileSync(join(output, 'tests.json'));
    receipt.reports = { 'blob.json': { sha256: sha256(blob), bytes: blob.length }, 'tests.json': { sha256: sha256(tests), bytes: tests.length } };
    if (child.status !== 0 || child.signal || child.error) throw new Error('COVERAGE_CHILD_FAILED');
    validateBlob(blob, JSON.parse(tests.toString('utf8')), identity, assignedFiles, allowedSkips);
  } catch (error) {
    receipt.error = error instanceof Error ? error.message : String(error);
  }
  writeJson(join(output, 'receipt.json'), receipt);
  if (receipt.error || receipt.exitCode !== 0 || receipt.signal) throw new Error(receipt.error ?? 'COVERAGE_CHILD_FAILED');
  return receipt;
}

export function mergeShards(root, inputDirectory, count = COVERAGE_SHARD_COUNT) {
  root = realpathSync(root);
  assertPrerequisites(JSON.parse(process.env.COVERAGE_QUALIFICATION_NEEDS ?? 'null'));
  const output = join(root, 'artifacts', 'coverage-qualification');
  rmSync(output, { recursive: true, force: true });
  mkdirSync(output, { recursive: true });
  const inventory = discoverCoverage(root, join(output, 'inventory.json'));
  const identity = sourceIdentity(root, inventory);
  const plan = planCoverage(inventory, readCoverageCosts(root), count);
  const profile = readJson(join(root, 'tools/coverage-profile.json'));
  validateCoverageProfile(profile);
  const allowedSkips = readJson(join(root, 'tools/coverage-skips.json'));
  const entries = readdirSync(inputDirectory, { withFileTypes: true });
  if (entries.length !== count || entries.some(entry => !entry.isDirectory())) throw new Error('COVERAGE_ARTIFACT_SET_INVALID');
  const artifacts = entries.map(entry => {
    const directory = join(inputDirectory, entry.name);
    return { receipt: readJson(join(directory, 'receipt.json')), blob: readFileSync(join(directory, 'blob.json')), tests: readFileSync(join(directory, 'tests.json')), directory };
  });
  const checked = validateShardSet({ identity, plan, artifacts, allowedSkips, profile });
  const blobs = join(root, 'artifacts', 'coverage-blobs');
  rmSync(blobs, { recursive: true, force: true });
  mkdirSync(blobs, { recursive: true });
  for (const artifact of artifacts) writeFileSync(join(blobs, 'shard-' + artifact.receipt.index + '.json'), artifact.blob);
  rmSync(join(root, 'coverage'), { recursive: true, force: true });
  // Native Vitest reads the original Flatted blobs, merges all maps, then enforces
  // the unchanged repository thresholds with allTestsRun=true. This runs no tests.
  const mergedTests = join(output, 'tests.json');
  const child = spawnSync(process.execPath, [vitest(root), 'run', '--merge-reports=' + blobs, '--coverage',
    '--reporter=default', '--reporter=json', '--outputFile.json=' + mergedTests], { cwd: root, stdio: 'inherit' });
  sameIdentity(root, inventory, identity);
  let validationError = child.error?.message ?? null;
  if (child.status === 0 && !child.signal && existsSync(mergedTests)) {
    try { assertMergedTotals(validateTestReport(readJson(mergedTests), root, inventory, allowedSkips, false), checked); }
    catch (error) { validationError = error instanceof Error ? error.message : String(error); }
  }
  const result = { format: 'chronolog-coverage-qualification/v1', identity, profile, shards: checked,
    exitCode: child.status, signal: child.signal ?? null, error: validationError,
    nativeMergedTests: existsSync(mergedTests) ? { sha256: sha256(readFileSync(mergedTests)), bytes: readFileSync(mergedTests).length } : null,
    coverageSummary: existsSync(join(root, 'coverage/coverage-summary.json')) ? readJson(join(root, 'coverage/coverage-summary.json')) : null };
  writeJson(join(output, 'receipt.json'), result);
  if (child.status !== 0 || child.signal || result.error || !result.nativeMergedTests || !result.coverageSummary?.total) throw new Error('COVERAGE_NATIVE_MERGE_FAILED');
  // The merge reporter runs before the provider emits its aggregate coverage map.
  // Validate all merged cases here; the native provider's exit and summary above
  // are authoritative for the independently merged coverage thresholds.
  return result;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const [command, value, ...extra] = process.argv.slice(2);
    if (extra.length) throw new Error('COVERAGE_ARGUMENTS');
    if (command === 'check-needs' && value === undefined) assertPrerequisites(JSON.parse(process.env.COVERAGE_QUALIFICATION_NEEDS ?? 'null'));
    else if (command === 'shard' && /^[1-4]$/.test(value ?? '')) runShard(process.cwd(), Number(value));
    else if (command === 'merge' && value) mergeShards(process.cwd(), resolve(value));
    else throw new Error('Usage: coverage-qualification.mjs shard <1-4> | merge <download-directory> | check-needs');
  } catch (error) {
    process.stderr.write((error instanceof Error ? error.stack : String(error)) + '\n');
    process.exitCode = 1;
  }
}
