import { defineConfig } from 'vitest/config'

/** Explicit native gate: no skipped substitute when the real pinned core is unavailable. */
export default defineConfig({
  test: { allowOnly: false, include: ['packages/verify/src/native-*.integration.ts'], testTimeout: 60_000, hookTimeout: 60_000, fileParallelism: false },
})
