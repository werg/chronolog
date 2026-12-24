import { defineConfig } from 'vitest/config'

// The host's side of the prototypes: npx vitest run --config spikes/shown/vitest.config.mjs   (at the repository's root)
export default defineConfig({ test: { include: ['spikes/shown/host/**/*.test.mjs'], testTimeout: 60_000 } })
