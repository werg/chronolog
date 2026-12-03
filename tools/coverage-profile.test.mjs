import assert from 'node:assert/strict';
import test from 'node:test';
import process from 'node:process';
import { resolvedTestProfile } from './coverage-profile-setup.mjs';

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
