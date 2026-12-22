// Only the mutation runner selects this config. The production module and
// the test suite are read from the checkout, with one edit before compilation.
import { readFileSync, writeFileSync } from 'node:fs'
import { relative, resolve, sep } from 'node:path'
import process from 'node:process'
import { defineConfig } from 'vitest/config'
import { applyMutation } from './lib/mutations.mjs'

const { suite, mutation, report } = JSON.parse(readFileSync(process.env.CHRONOLOG_MUTATION_PLAN, 'utf8'))
const root = process.cwd()
let applied = 0
export default defineConfig({
  plugins: [{
    name: 'chronolog-source-mutation',
    enforce: 'pre',
    transform(code, id) {
      if (!mutation || resolve(id) !== resolve(root, mutation.source)) return
      applied++
      return applyMutation(code.replaceAll('\r\n', '\n'), mutation)
    },
  }],
  test: {
    // One file: without this the pool also starts an idle worker for every other core
    include: [suite], fileParallelism: false, allowOnly: false, testTimeout: 30_000, cache: false,
    reporters: [{
      onTestRunEnd(modules, errors, reason) {
        const tests = [], issues = [...errors]
        for (const file of modules) {
          issues.push(...file.errors())
          for (const block of file.children.allSuites()) issues.push(...block.errors())
          for (const test of file.children.allTests()) {
            const result = test.result()
            tests.push({ title: test.name, fullName: test.fullName, state: result.state,
              errors: (result.errors ?? []).map(e => ({ name: e.name, message: e.message, ...(e.cause?.name ? { cause: e.cause.name } : {}) })) })
          }
        }
        writeFileSync(report, JSON.stringify({
          files: modules.map(file => relative(root, file.moduleId).split(sep).join('/')),
          issues: issues.map(e => e.message), reason, tests, applied,
        }))
      },
    }],
  },
})
