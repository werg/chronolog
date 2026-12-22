import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    allowOnly: false,
    // Temporary files of the run, its workers and the tools they start go with the run
    globalSetup: ['./tools/lib/vitest-owned-tmp.ts'],
    include: ['packages/**/*.test.ts', 'test/**/*.test.ts', 'tools/**/*.test.ts'],
    testTimeout: 30_000,
  },
})
