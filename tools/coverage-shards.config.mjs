import { mergeConfig } from 'vitest/config';
import base from '../vitest.config.ts';
import CoverageSequencer from './coverage-sequencer.mjs';

// Vitest 3.2.7 expects a constructor here; a CLI string is not dynamically imported.
// The original coverage thresholds/exclusions remain in the base configuration.
export default mergeConfig(base, { test: { sequence: { sequencer: CoverageSequencer } } });
