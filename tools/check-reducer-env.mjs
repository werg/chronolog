import { readFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { STANDARD_PROGRAMS } from '../packages/materializer/src/std/programs/manifest.mjs'

const root = resolve(import.meta.dirname, '..')
const envPath = join(root, 'packages/materializer/reducer-env.d.ts')
const envText = await readFile(envPath, 'utf8')
// The pages and prolly shims live with their host bridge (`pages-bridge.ts`).
const sandboxText = [
  await readFile(join(root, 'packages/materializer/src/quickjs-sandbox.ts'), 'utf8'),
  await readFile(join(root, 'packages/materializer/src/pages-bridge.ts'), 'utf8'),
].join('\n')

/** Parse `declare module '<name>' { ... }` blocks and their exported symbol names. */
function parseAmbientDeclarations(dts) {
  const modules = new Map()
  const modRe = /declare\s+module\s+['"]([^'"]+)['"]\s*\{/gu
  let match
  while ((match = modRe.exec(dts)) !== null) {
    const modName = match[1]
    let depth = 1
    let idx = match.index + match[0].length
    while (idx < dts.length && depth > 0) {
      const ch = dts[idx]
      if (ch === '{') depth++
      else if (ch === '}') depth--
      idx++
    }
    const body = dts.slice(match.index + match[0].length, idx - 1)
    const symbols = new Set()
    for (const m of body.matchAll(/^\s*export\s+(?:(?:function|const|let|var|class)\s+([A-Za-z0-9_$]+)|default\b)/gmu)) {
      symbols.add(m[1] ?? 'default')
    }
    modules.set(modName, symbols)
  }
  return modules
}

function extractSourceExports(src) {
  const symbols = new Set()
  for (const m of src.matchAll(/^export\s+(?:default\b|(?:async\s+)?function\s+([A-Za-z0-9_$]+)|const\s+([A-Za-z0-9_$]+)|let\s+([A-Za-z0-9_$]+)|\{\s*([^}]+)\})/gmu)) {
    if (m[0].startsWith('export default')) {
      symbols.add('default')
    } else if (m[1]) {
      symbols.add(m[1])
    } else if (m[2]) {
      symbols.add(m[2])
    } else if (m[3]) {
      symbols.add(m[3])
    } else if (m[4]) {
      for (const part of m[4].split(',')) {
        const cleaned = part.trim()
        if (!cleaned) continue
        const asMatch = /\bas\s+([A-Za-z0-9_$]+)$/u.exec(cleaned)
        symbols.add(asMatch ? asMatch[1] : cleaned)
      }
    }
  }
  return symbols
}

const declared = parseAmbientDeclarations(envText)
const errors = []

// 1. Verify builtin exports match quickjs-sandbox.ts shims
const shimMap = {
  'chronolog:crypto': /const CRYPTO_MODULE_SHIM = `([\s\S]*?)`/u,
  'chronolog:cas': /const CAS_MODULE_SHIM = `([\s\S]*?)`/u,
  'chronolog:blob': /const BLOB_MODULE_SHIM = `([\s\S]*?)`/u,
  'chronolog:wasm': /const WASM_MODULE_SHIM = `([\s\S]*?)`/u,
  'chronolog:sqlite': /const SQLITE_MODULE_SHIM = `([\s\S]*?)`/u,
  'chronolog:pages': /export const PAGES_MODULE_SHIM = `([\s\S]*?)`/u,
  'chronolog:prolly': /export const PROLLY_MODULE_SHIM = `([\s\S]*?)`/u,
}
for (const [modName, re] of Object.entries(shimMap)) {
  const m = re.exec(sandboxText)
  if (!m) {
    errors.push(`Could not locate shim for ${modName} in quickjs-sandbox.ts or pages-bridge.ts`)
    continue
  }
  const actual = extractSourceExports(m[1])
  const dtsSymbols = declared.get(modName)
  if (!dtsSymbols) {
    errors.push(`Missing ambient module declaration for ${modName}`)
    continue
  }
  for (const sym of actual) {
    if (!dtsSymbols.has(sym)) errors.push(`${modName}: missing export '${sym}' in reducer-env.d.ts`)
  }
  for (const sym of dtsSymbols) {
    if (!actual.has(sym)) errors.push(`${modName}: extra export '${sym}' not present in sandbox shim`)
  }
}

// 2. Verify every program in manifest.mjs is declared with exact matching exports
for (const prog of STANDARD_PROGRAMS) {
  const src = await readFile(join(root, 'packages/materializer/src/std/programs', prog.file), 'utf8')
  const actual = extractSourceExports(src)
  const dtsSymbols = declared.get(prog.name)
  if (!dtsSymbols) {
    errors.push(`Missing ambient module declaration for ${prog.name} (${prog.file})`)
    continue
  }
  for (const sym of actual) {
    if (!dtsSymbols.has(sym)) errors.push(`${prog.name}: missing export '${sym}' in reducer-env.d.ts`)
  }
  for (const sym of dtsSymbols) {
    if (!actual.has(sym)) errors.push(`${prog.name}: extra export '${sym}' not present in ${prog.file}`)
  }
}

if (errors.length > 0) {
  process.stderr.write(`reducer-env.d.ts drift check failed (${errors.length} issue(s)):\n`)
  for (const err of errors) process.stderr.write(`  - ${err}\n`)
  process.exit(1)
}
process.stdout.write(`reducer-env.d.ts OK (${declared.size} ambient modules verified against sandbox shims and manifest.mjs).\n`)
