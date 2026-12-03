import { BaseSequencer } from 'vitest/node';
import { normalizeInventory, planCoverage, readCoverageCosts } from './coverage-plan.mjs';

export default class CoverageSequencer extends BaseSequencer {
  async shard(specifications) {
    const root = this.ctx.config.root;
    const inventory = normalizeInventory(root, specifications.map(spec => ({ file: spec.moduleId, projectName: spec.project.name })));
    const { index, count } = this.ctx.config.shard;
    const plan = planCoverage(inventory, readCoverageCosts(root), count);
    const selected = new Set(plan.shards[index - 1]?.files);
    if (selected.size === 0) throw new Error('COVERAGE_SHARD_EMPTY');
    return specifications.filter(spec => selected.has(normalizeInventory(root, [{ file: spec.moduleId }])[0]));
  }
}
