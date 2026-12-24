import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    allowOnly: false,
    // Temporary files of the run, its workers and the tools they start go with the run
    globalSetup: ['./tools/lib/vitest-owned-tmp.ts'],
    setupFiles: ['./tools/lib/vitest-loud.ts', './tools/lib/vitest-asked-names.ts'],
    include: ['packages/**/*.test.ts'],
    testTimeout: 30_000,
  },
})
