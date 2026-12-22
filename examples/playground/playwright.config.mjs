// First: the run's temporary files (its browsers' profiles included) live in an owned run directory
import '../../tools/lib/contain-tmp.mjs'
import { defineConfig } from '@playwright/test'
import process from 'node:process'
import { resolve } from 'node:path'

const root = resolve(import.meta.dirname, '../..')
const deployed = process.env.CHRONOLOG_PLAYGROUND_URL
export default defineConfig({
  timeout: 90_000, expect: { timeout: 15_000 },
  testDir: import.meta.dirname, testMatch: 'reservation.spec.mjs',
  outputDir: resolve(root, 'artifacts/playground-tests'),
  ...(deployed ? {} : { webServer: { command: 'pnpm demo', cwd: root, env: { PORT: '18642' }, url: 'http://127.0.0.1:18642/' } }),
  use: { baseURL: deployed ?? 'http://127.0.0.1:18642/' },
})
