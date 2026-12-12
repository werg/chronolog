// Keep the standalone browser kit and OS independent of a monorepo checkout.
// The shipping peer-session tarballs can move to this export at their next pin.
import { readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { URL } from 'node:url'
import process from 'node:process'
import { createHash } from 'node:crypto'
import ts from 'typescript'

const source = readFileSync(new URL('../packages/peer-session/src/operation-plan.ts', import.meta.url), 'utf8')
const hash = createHash('sha256').update(source).digest('hex')
const artifact = '// Chronolog peer-session/src/operation-plan.ts sha256:' + hash + '\n' +
  ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2023, module: ts.ModuleKind.ESNext } }).outputText
const args = process.argv.slice(2)
const write = args[0] === '--write'
if (write) args.shift()
if (!args.length) throw Error('Usage: node tools/export-operation.mjs [--write] <operation.mjs> ...')
for (const path of args.map(name => resolve(name))) {
  if (write) writeFileSync(path, artifact)
  else if (readFileSync(path,'utf8') !== artifact) throw Error('Operation artifact differs: ' + path)
}
