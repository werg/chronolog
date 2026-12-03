import assert from 'node:assert/strict';
import test from 'node:test';
import { FALLBACK_COST_MS, normalizeInventory, planCoverage } from './coverage-plan.mjs';

test('LPT separates expensive files, is deterministic under input permutation, and covers every file once', () => {
  const files = Array.from({ length: 60 }, (_, i) => 'packages/p/' + String(i).padStart(2, '0') + '.test.ts');
  const weights = Object.fromEntries(files.map((file, i) => [file, i < 4 ? 1_000_000 - i * 10_000 : (i % 7 + 1) * 1_000]));
  const plan = planCoverage(files, weights);
  assert.deepEqual(planCoverage([...files].reverse(), weights), plan);
  assert.deepEqual(plan.shards.flatMap(shard => shard.files).sort(), files);
  assert.ok(plan.shards.every(shard => shard.files.filter(file => files.indexOf(file) < 4).length === 1));
  assert.ok(Math.max(...plan.shards.map(s => s.estimatedMs)) - Math.min(...plan.shards.map(s => s.estimatedMs)) <= 7_000);
});

test('a newly discovered file gets a positive fallback cost and is never omitted', () => {
  const plan = planCoverage(['a', 'b', 'c', 'new'], { a: 10, b: 20, c: 30 });
  assert.equal(plan.shards.flatMap(s => s.files).filter(file => file === 'new').length, 1);
  assert.equal(plan.shards.find(s => s.files.includes('new')).estimatedMs, FALLBACK_COST_MS);
});

test('inventory rejects duplicates, escaped roots, unsupported projects and invalid costs', () => {
  const root = '/repo';
  assert.deepEqual(normalizeInventory(root, [{ file: '/repo/packages/p/a.test.ts' }]), ['packages/p/a.test.ts']);
  assert.throws(() => normalizeInventory(root, [{ file: '/elsewhere/packages/p/a.test.ts' }]), /INVENTORY_PATH/);
  assert.throws(() => normalizeInventory(root, [{ file: 'packages/p/a.test.ts', projectName: 'other' }]), /INVENTORY_INVALID/);
  assert.throws(() => normalizeInventory(root, [{ file: 'packages/p/a.test.ts' }, { file: 'packages/p/a.test.ts' }]), /DUPLICATE/);
  assert.throws(() => planCoverage(['a', 'a', 'b', 'c'], {}), /DUPLICATE/);
  assert.throws(() => planCoverage(['a', 'b', 'c', 'd'], { a: 0 }), /COST_INVALID/);
});
