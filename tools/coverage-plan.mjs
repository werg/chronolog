import { readFileSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';

export const COVERAGE_SHARD_COUNT = 4;
export const FALLBACK_COST_MS = 1_000;

export function normalizeInventory(root, entries) {
  if (!Array.isArray(entries) || entries.length === 0) throw new Error('COVERAGE_INVENTORY_EMPTY');
  const files = entries.map(entry => {
    if (!entry || typeof entry.file !== 'string' || (entry.projectName && entry.projectName !== '')) throw new Error('COVERAGE_INVENTORY_INVALID');
    const file = relative(resolve(root), resolve(root, entry.file)).replaceAll('\\', '/');
    if (isAbsolute(file) || file.startsWith('../') || !/^(packages|test|tools)\/.+\.test\.ts$/.test(file)) throw new Error('COVERAGE_INVENTORY_PATH: ' + file);
    return file;
  });
  if (new Set(files).size !== files.length) throw new Error('COVERAGE_INVENTORY_DUPLICATE');
  return files.sort();
}

export function readCoverageCosts(root) {
  const data = JSON.parse(readFileSync(resolve(root, 'tools/coverage-costs.json'), 'utf8'));
  if (data.format !== 'chronolog-coverage-costs/v1' || !data.weights || typeof data.weights !== 'object') throw new Error('COVERAGE_COSTS_INVALID');
  for (const [file, value] of Object.entries(data.weights)) {
    if (!Number.isSafeInteger(value) || value <= 0) throw new Error('COVERAGE_COST_INVALID: ' + file);
  }
  return data.weights;
}

/** Longest-processing-time assignment. Costs affect scheduling only, never test limits. */
export function planCoverage(files, weights, count = COVERAGE_SHARD_COUNT) {
  if (!Number.isInteger(count) || count < 1 || count > 64 || !Array.isArray(files) || files.length < count) throw new Error('COVERAGE_PLAN_INVALID');
  if (new Set(files).size !== files.length || files.some(file => typeof file !== 'string' || !file)) throw new Error('COVERAGE_PLAN_DUPLICATE_OR_INVALID');
  const cost = file => {
    const value = weights[file] ?? FALLBACK_COST_MS;
    if (!Number.isSafeInteger(value) || value <= 0) throw new Error('COVERAGE_COST_INVALID: ' + file);
    return value;
  };
  const ordered = [...files].sort((a, b) => cost(b) - cost(a) || (a < b ? -1 : a > b ? 1 : 0));
  const shards = Array.from({ length: count }, (_, i) => ({ index: i + 1, estimatedMs: 0, files: [] }));
  for (const file of ordered) {
    const shard = shards.reduce((best, candidate) => candidate.estimatedMs < best.estimatedMs ? candidate : best);
    shard.files.push(file);
    shard.estimatedMs += cost(file);
  }
  for (const shard of shards) shard.files.sort();
  return { count, inventory: [...files].sort(), shards };
}
