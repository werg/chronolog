import { coverageConfigDefaults, defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    allowOnly: false,
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json-summary'],
      exclude: [
        ...coverageConfigDefaults.exclude,
        // Generated qualification bundles and vendored WASM sources are not project source.
        'artifacts/**',
        // Release/doc CLI scripts executed by CI jobs; their library logic (tools/lib) stays in coverage.
        'tools/*.ts',
        'tools/*.mjs',
        // CI's cache of check results runs around the suite, its tracer in every worker: not measured by it
        'tools/check-cache/**',
      ],
      thresholds: {
        statements: 70,
        branches: 70,
        functions: 75,
        lines: 70,
      },
    },
    // Temporary files of the run, its workers and the tools they start go with the run
    globalSetup: ['./tools/lib/vitest-owned-tmp.ts'],
    include: ['packages/**/*.test.ts', 'test/**/*.test.ts', 'tools/**/*.test.ts'],
    testTimeout: 30_000,
  },
})
