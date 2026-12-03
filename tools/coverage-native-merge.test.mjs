import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import process from 'node:process';
import test from 'node:test';
import { mergeShards, runShard } from './coverage-qualification.mjs';

const source = resolve(import.meta.dirname, '..');
const files = [
  'coverage-plan.mjs', 'coverage-costs.json', 'coverage-sequencer.mjs', 'coverage-receipts.mjs',
  'coverage-qualification.mjs', 'coverage-shards.config.mjs', 'coverage-profile.json', 'coverage-profile-setup.mjs', 'coverage-skips.json',
];
const git = (root, args) => execFileSync('git', args, { cwd: root, stdio: 'pipe' });
function commit(root) {
  git(root, ['add', '.']);
  git(root, ['-c', 'user.name=Coverage fixture', '-c', 'user.email=coverage@example.invalid', 'commit', '-qm', 'Fixture source']);
}
function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'chronolog-coverage-'));
  for (const dir of ['tools', 'test', 'packages/p']) mkdirSync(join(root, dir), { recursive: true });
  for (const file of files) cpSync(join(source, 'tools', file), join(root, 'tools', file));
  cpSync(join(source, 'test/coverage-profile.ts'), join(root, 'test/coverage-profile.ts'));
  cpSync(join(source, 'pnpm-lock.yaml'), join(root, 'pnpm-lock.yaml'));
  symlinkSync(join(source, 'node_modules'), join(root, 'node_modules'), 'dir');
  writeFileSync(join(root, '.gitignore'), 'node_modules\nartifacts\ncoverage\n');
  writeFileSync(join(root, 'package.json'), JSON.stringify({ type: 'module', packageManager: 'pnpm@10.12.4' }));
  writeFileSync(join(root, 'vitest.config.ts'), [
    "import { defineConfig } from 'vitest/config'",
    'export default defineConfig({ test: {',
    "  globalSetup: ['./tools/coverage-profile-setup.mjs'], include: ['packages/**/*.test.ts'], testTimeout: 30000,",
    "  coverage: { provider: 'v8', include: ['packages/p/source.ts'], reporter: ['text', 'json-summary'],",
    '    thresholds: { statements: 70, branches: 70, functions: 75, lines: 70 } }',
    '} })',
  ].join('\n'));
  writeFileSync(join(root, 'packages/p/source.ts'), [
    'export function a() { return 1 }',
    'export function b() { return 2 }',
    'export function c() { return 3 }',
  ].join('\n'));
  writeFileSync(join(root, 'packages/p/a.test.ts'), [
    "import { it, expect } from 'vitest'",
    "import { a } from './source.js'",
    "import { coverageTimeout, qualifiesUninstrumentedTiming } from '../../test/coverage-profile.js'",
    "it('runs real code with the actual resolved instrumentation profile', () => {",
    '  expect(a()).toBe(1)',
    "  const instrumented = process.env.EXPECT_PROFILE === 'v8'",
    '  expect(qualifiesUninstrumentedTiming()).toBe(!instrumented)',
    "  expect(coverageTimeout('warm-history-listing', 30000)).toBe(instrumented ? 90000 : 30000)",
    '})',
  ].join('\n'));
  writeFileSync(join(root, 'packages/p/b.test.ts'), [
    "import { it, expect } from 'vitest'",
    "import { b } from './source.js'",
    "it('covers the second function', () => expect(b()).toBe(2))",
  ].join('\n'));
  git(root, ['init', '-q']); commit(root);
  return root;
}

function runBoth(root) {
  for (const index of [1, 2]) runShard(root, index, 2);
  const input = join(root, 'artifacts/downloads');
  rmSync(input, { recursive: true, force: true });
  mkdirSync(input, { recursive: true });
  for (const index of [1, 2]) cpSync(join(root, 'artifacts/coverage-shard-' + index), join(input, 'shard-' + index), { recursive: true });
  return input;
}

test('real native blobs enforce aggregate thresholds and the actual profiler controls only named harness allowances', { timeout: 120_000 }, () => {
  const root = fixture();
  const names = ['COVERAGE_QUALIFICATION_NEEDS', 'EXPECT_PROFILE', 'CHRONOLOG_COVERAGE_PROFILE'];
  const previous = Object.fromEntries(names.map(name => [name, process.env[name]]));
  try {
    process.env.COVERAGE_QUALIFICATION_NEEDS = JSON.stringify(Object.fromEntries(
      ['fast-js', 'cross-platform', 'build-and-packages', 'coverage-shards'].map(name => [name, { result: 'success' }])));
    process.env.EXPECT_PROFILE = 'v8';
    const failing = runBoth(root);
    // Both child shards passed; together they leave one real function uncovered.
    // Native aggregate thresholds must still reject the complete validated set.
    assert.throws(() => mergeShards(root, failing, 2), /NATIVE_MERGE_FAILED/);
    const failed = JSON.parse(readFileSync(join(root, 'artifacts/coverage-qualification/receipt.json')));
    assert.notEqual(failed.exitCode, 0);
    assert.equal(failed.coverageSummary.total.functions.pct, 66.66);

    writeFileSync(join(root, 'packages/p/b.test.ts'), [
      "import { it, expect } from 'vitest'",
      "import { b, c } from './source.js'",
      "it('covers the remaining functions', () => { expect(b()).toBe(2); expect(c()).toBe(3) })",
    ].join('\n'));
    commit(root);
    const passing = mergeShards(root, runBoth(root), 2);
    assert.equal(passing.exitCode, 0);
    assert.equal(passing.coverageSummary.total.functions.pct, 100);
    assert.equal(passing.shards.reduce((sum, shard) => sum + shard.passed, 0), 2);

    // A caller-supplied environment flag cannot relax the ordinary profile.
    process.env.EXPECT_PROFILE = 'ordinary';
    process.env.CHRONOLOG_COVERAGE_PROFILE = 'v8-precise';
    const ordinary = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', '--no-file-parallelism'], { cwd: root, stdio: 'inherit' });
    assert.equal(ordinary.status, 0);
  } finally {
    for (const name of names) {
      if (previous[name] === undefined) delete process.env[name]; else process.env[name] = previous[name];
    }
    rmSync(root, { recursive: true, force: true });
  }
});
