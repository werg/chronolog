import process from 'node:process'

// Vitest 3 has a fixed 60s worker RPC timeout. Measuring synchronous work
// with V8 can exhaust it even though the test itself passes. Narrow the
// exception to that RPC on the instrumented pass. Normal tests allow none.
export function isCoverageUpdateTimeout(error) {
  return error.message === '[vitest-worker]: Timeout calling "onTaskUpdate"' &&
    /vitest[/\\]dist[/\\]chunks[/\\]rpc\./u.test(error.stack ?? '')
}

export default class CoverageReporter {
  onTestRunEnd(_modules, errors) {
    if (errors.some(error => !isCoverageUpdateTimeout(error))) process.exitCode = 1
  }
}
