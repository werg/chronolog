import assert from 'node:assert/strict';
import test from 'node:test';
import process from 'node:process';
import { resolvedTestProfile, validateCoverageProfile } from './coverage-profile-setup.mjs';

test('only actual resolved V8 instrumentation selects the coverage harness profile', () => {
  const previous = process.env.CHRONOLOG_COVERAGE_PROFILE;
  try {
    process.env.CHRONOLOG_COVERAGE_PROFILE = 'v8-precise';
    assert.equal(resolvedTestProfile({ coverage: { enabled: false, provider: 'v8' } }), 'uninstrumented');
    assert.equal(resolvedTestProfile({}), 'uninstrumented');
    assert.equal(resolvedTestProfile({ coverage: { enabled: true, provider: 'v8' } }), 'v8-precise');
    assert.throws(() => resolvedTestProfile({ coverage: { enabled: true, provider: 'istanbul' } }), /UNSUPPORTED_PROVIDER/);
  } finally {
    if (previous === undefined) delete process.env.CHRONOLOG_COVERAGE_PROFILE;
    else process.env.CHRONOLOG_COVERAGE_PROFILE = previous;
  }
});

test('instrumented harness allowances must remain finite positive deadlines', () => {
  const profile = instrumentedMs => ({ format: 'chronolog-coverage-profile/v1', provider: 'v8', allowances: { case: { ordinaryMs: 30000, instrumentedMs } } });
  assert.doesNotThrow(() => validateCoverageProfile(profile(60000)));
  for (const invalid of [0, -1, Infinity, NaN, 29999]) assert.throws(() => validateCoverageProfile(profile(invalid)), /DEADLINE_INVALID/);
});
