import { defineConfig } from 'vitest/config'
import { tap } from './tap.ts'

export default defineConfig({
  root: new URL('../..', import.meta.url).pathname,
  plugins: [tap()],
  resolve: { alias: ['authority', 'canonical'].map(p => ({ find: new RegExp(`^@chronolog/${p}$`), replacement: new URL(`../../packages/${p}/src/index.ts`, import.meta.url).pathname })) },
  test: {
    allowOnly: false,
    globalSetup: ['./tools/lib/vitest-owned-tmp.ts'],
    setupFiles: ['./tools/lib/vitest-loud.ts', './tools/lib/vitest-asked-names.ts', './spikes/rights/setup.ts'],
    include: ['packages/**/*.test.ts', 'spikes/rights/*.test.ts'],
    testTimeout: 600_000, hookTimeout: 600_000,
  },
})
