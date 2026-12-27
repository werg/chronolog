import { mkdirSync } from 'node:fs'
import { afterAll, expect } from 'vitest'
import { record } from './compare.ts'

const dir = process.env['RIGHTS_OUT']!
mkdirSync(dir, { recursive: true })
record(dir, () => { const s = expect.getState(); return `${s.testPath?.split('/').at(-1) ?? ''}: ${s.currentTestName ?? ''}${(globalThis as { rightsPage?: number }).rightsPage === undefined ? '' : ` #${(globalThis as { rightsPage?: number }).rightsPage}`}` })
afterAll(() => { (globalThis as { __rights?: { end(): void } }).__rights?.end() })
