/**
 * Generates `packages/materializer/src/std/jets.generated.ts`: native jets of the standard control
 * modules, compiled from the exact `STANDARD_MODULE_SOURCES` text whose hash selects them.
 *
 *   pnpm tsx tools/build-std-jets.ts          # rewrite the generated file
 *   pnpm tsx tools/build-std-jets.ts --check  # fail when it is out of date (run by the jets test)
 *
 * Each module becomes a factory `(__jet_rt, __jet_c) => exports`, instantiated afresh per invocation (module
 * state never outlives a call, as in a fresh QuickJS context). The transform keeps the source's
 * semantics and only adds instrumentation through the guard object `c`:
 *
 * - every function body and loop iteration adds its static poll weight to `c.p` and calls
 *   `c.tick()` when it passes `c.next` (the wall-clock watchdog of unmetered calls and the poll
 *   upper bound of metered ones, see `native-jets.ts`);
 * - every function tracks its depth in `c.d` (`c.deep()` bails out to the VM past `c.maxDepth`);
 * - every catch clause rethrows the jet runtime's own aborts first (`c.rethrow(e)`), so a bailout,
 *   watchdog stop or missing dependency is as uncatchable as the VM's.
 *
 * Imports become `rt.import(specifier)` (builtins and other standard modules), exports the
 * factory's return value.
 */
import { writeFileSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { STANDARD_MODULE_IMPORTS, STANDARD_MODULE_SOURCES } from '../packages/materializer/src/std-modules.js'

/** Standard modules compiled to jets (the control-plane bindings and their dependencies). */
export const JETTED_MODULES = [
  'chronolog/admission',
  'chronolog/branches',
  'chronolog/groups',
  'chronolog/keybox',
  'chronolog/seals',
  'chronolog/publications',
  'chronolog/mounts',
  'chronolog/builders',
] as const

/** Poll weight of one region entry, and of each counted AST node inside it. */
const REGION_BASE_WEIGHT = 16
const NODE_WEIGHT = 32

/**
 * Identifiers a jet may not mention: the globals the VM's determinism prelude removes or disables
 * (a jet runs in the host realm, where they exist), dynamic code and host-only APIs.
 */
const FORBIDDEN_GLOBALS = new Set([
  'Date', 'random', 'performance', 'Intl', 'WeakRef', 'FinalizationRegistry', 'globalThis', 'eval', 'Function',
  'setTimeout', 'setInterval', 'queueMicrotask', 'process', 'require', 'Proxy', 'Reflect', 'localeCompare',
  'toLocaleString', 'crypto', 'fetch', 'self', 'window', 'Atomics', 'SharedArrayBuffer', 'WebAssembly',
])

interface Edit { readonly pos: number; readonly text: string; readonly order: number }

function isFunctionLike(n: ts.Node): n is ts.FunctionLikeDeclaration {
  return ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n)
    || ts.isGetAccessorDeclaration(n) || ts.isSetAccessorDeclaration(n) || ts.isConstructorDeclaration(n)
}
function isLoop(n: ts.Node): n is ts.IterationStatement {
  return ts.isForStatement(n) || ts.isForInStatement(n) || ts.isForOfStatement(n) || ts.isWhileStatement(n) || ts.isDoStatement(n)
}

/** Static poll weight of a region: its own nodes, excluding nested functions and loop bodies. */
function regionWeight(root: ts.Node): number {
  let count = 0
  const visit = (n: ts.Node): void => {
    if (n !== root && isFunctionLike(n)) return
    if (n !== root && isLoop(n)) {
      // The loop's header runs (at least once) in the enclosing region; its body is its own region.
      const header = ts.isForStatement(n) ? [n.initializer, n.condition, n.incrementor]
        : ts.isForInStatement(n) || ts.isForOfStatement(n) ? [n.initializer, n.expression]
          : [(n as ts.WhileStatement | ts.DoStatement).expression]
      for (const h of header) if (h !== undefined) visit(h)
      count++
      return
    }
    count++
    ts.forEachChild(n, visit)
  }
  visit(root)
  return REGION_BASE_WEIGHT + NODE_WEIGHT * count
}

function tickCall(weight: number): string {
  return `if ((__jet_c.p += ${weight}) > __jet_c.next) __jet_c.tick();`
}

/** The jet factory body for one module source. */
function transformModule(spec: string, source: string): { body: string; imports: string[]; exportNames: string[] } {
  const sf = ts.createSourceFile(`${spec}.js`, source, ts.ScriptTarget.ES2022, true, ts.ScriptKind.JS)
  const edits: Edit[] = []
  const imports = new Set<string>()
  const exportNames: string[] = []
  let order = 0
  const insert = (pos: number, text: string): void => { edits.push({ pos, text, order: order++ }) }
  const replace = (start: number, end: number, text: string): void => {
    edits.push({ pos: start, text: `\u0000DEL${String(end)}\u0000${text}`, order: order++ })
  }

  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt)) {
      const from = (stmt.moduleSpecifier as ts.StringLiteral).text
      imports.add(from)
      const clause = stmt.importClause
      const parts: string[] = []
      if (clause?.name !== undefined) parts.push(`default: ${clause.name.text}`)
      const bindings = clause?.namedBindings
      if (bindings !== undefined && ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) parts.push(el.propertyName === undefined ? el.name.text : `${el.propertyName.text}: ${el.name.text}`)
      }
      if (bindings !== undefined && ts.isNamespaceImport(bindings)) throw new Error(`JET_NAMESPACE_IMPORT:${spec}`)
      replace(stmt.getStart(sf), stmt.getEnd(), `const { ${parts.join(', ')} } = __jet_rt.import(${JSON.stringify(from)});`)
      continue
    }
    if (ts.isExportAssignment(stmt)) {
      replace(stmt.getStart(sf), stmt.expression.getStart(sf), 'const __jet_default = ')
      exportNames.push('default')
      continue
    }
    if (ts.isExportDeclaration(stmt)) throw new Error(`JET_EXPORT_LIST:${spec}`)
    const mods = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined
    const exportMod = mods?.find(m => m.kind === ts.SyntaxKind.ExportKeyword)
    if (exportMod !== undefined) {
      replace(exportMod.getStart(sf), exportMod.getEnd() + 1, '')
      if (ts.isVariableStatement(stmt)) {
        for (const d of stmt.declarationList.declarations) {
          if (!ts.isIdentifier(d.name)) throw new Error(`JET_EXPORT_PATTERN:${spec}`)
          exportNames.push(d.name.text)
        }
      } else if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) && stmt.name !== undefined) {
        exportNames.push(stmt.name.text)
      } else {
        throw new Error(`JET_EXPORT_KIND:${spec}`)
      }
    }
  }

  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && FORBIDDEN_GLOBALS.has(n.text)) throw new Error(`JET_NONDETERMINISTIC:${spec}:${n.text}`)
    if (isFunctionLike(n) && n.asteriskToken !== undefined) throw new Error(`JET_GENERATOR:${spec}`)
    if (isFunctionLike(n) && (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.AsyncKeyword)) throw new Error(`JET_ASYNC:${spec}`)
    if (isFunctionLike(n) && n.body !== undefined) {
      const weight = regionWeight(n.body)
      if (ts.isBlock(n.body)) {
        const stmts = n.body.statements
        let first = 0
        while (first < stmts.length && ts.isExpressionStatement(stmts[first]!) && ts.isStringLiteral((stmts[first] as ts.ExpressionStatement).expression)) first++
        const at = first < stmts.length ? stmts[first]!.getStart(sf) : n.body.getEnd() - 1
        const afterDirectives = first === 0 ? n.body.getStart(sf) + 1 : stmts[first - 1]!.getEnd()
        insert(first === 0 ? afterDirectives : at, ` ${tickCall(weight)} if (++__jet_c.d > __jet_c.maxDepth) __jet_c.deep(); try { `)
        insert(n.body.getEnd() - 1, ' } finally { __jet_c.d--; } ')
      } else {
        insert(n.body.getStart(sf), `{ ${tickCall(weight)} if (++__jet_c.d > __jet_c.maxDepth) __jet_c.deep(); try { return (`)
        insert(n.body.getEnd(), '); } finally { __jet_c.d--; } }')
      }
    }
    if (isLoop(n)) {
      const body = n.statement
      const header = ts.isForStatement(n) ? [n.condition, n.incrementor] : ts.isWhileStatement(n) || ts.isDoStatement(n) ? [n.expression] : []
      let weight = regionWeight(body)
      for (const h of header) if (h !== undefined) weight += regionWeight(h)
      insert(body.getStart(sf), `{ ${tickCall(weight)} `)
      insert(body.getEnd(), ' }')
    }
    if (ts.isCatchClause(n)) {
      const decl = n.variableDeclaration
      if (decl === undefined) {
        replace(n.getStart(sf), n.block.getStart(sf) + 1, 'catch (__jet_e) { __jet_c.rethrow(__jet_e); ')
      } else {
        if (!ts.isIdentifier(decl.name)) throw new Error(`JET_CATCH_PATTERN:${spec}`)
        insert(n.block.getStart(sf) + 1, ` __jet_c.rethrow(${decl.name.text}); `)
      }
    }
    if (ts.isTryStatement(n) && n.finallyBlock !== undefined) throw new Error(`JET_FINALLY:${spec}`)
    if (ts.isClassDeclaration(n) || ts.isClassExpression(n)) throw new Error(`JET_CLASS:${spec}`)
    ts.forEachChild(n, visit)
  }
  visit(sf)

  // Apply edits back to front; at one position, later-registered insertions go first so closing
  // text nests inside opening text registered by an enclosing node.
  edits.sort((a, b) => b.pos - a.pos || b.order - a.order)
  let out = source
  for (const e of edits) {
    if (e.text.startsWith('\u0000DEL')) {
      const end = Number(e.text.slice(4, e.text.indexOf('\u0000', 4)))
      const text = e.text.slice(e.text.indexOf('\u0000', 4) + 1)
      out = out.slice(0, e.pos) + text + out.slice(end)
    } else {
      out = out.slice(0, e.pos) + e.text + out.slice(e.pos)
    }
  }
  const moduleWeight = regionWeight(sf)
  const ret = exportNames.map(name => (name === 'default' ? 'default: __jet_default' : name)).join(', ')
  return {
    body: `${tickCall(moduleWeight)}\n${out}\nreturn { ${ret} };`,
    imports: [...imports],
    exportNames,
  }
}

export function generateJets(): string {
  const entries: string[] = []
  for (const spec of JETTED_MODULES) {
    const source = STANDARD_MODULE_SOURCES[spec]
    if (source === undefined) throw new Error(`JET_UNKNOWN_MODULE:${spec}`)
    const { body, imports, exportNames } = transformModule(spec, source)
    entries.push(`  ${JSON.stringify(spec)}: {
    spec: ${JSON.stringify(spec)},
    ref: ${JSON.stringify(STANDARD_MODULE_IMPORTS[spec])},
    imports: ${JSON.stringify(imports)},
    exports: ${JSON.stringify(exportNames)},
    instantiate(__jet_rt, __jet_c) {
${body}
    },
  },`)
  }
  return `// @ts-nocheck
/* eslint-disable */
// GENERATED by tools/build-std-jets.ts from STANDARD_MODULE_SOURCES. Do not edit; run
// \`pnpm tsx tools/build-std-jets.ts\` after changing a standard module.
import type { StdJet } from '../native-jets.js'

export const STD_JETS: Readonly<Record<string, StdJet>> = {
${entries.join('\n')}
}
`
}

const target = fileURLToPath(new URL('../packages/materializer/src/std/jets.generated.ts', import.meta.url))
if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  const text = generateJets()
  if (process.argv.includes('--check')) {
    const current = readFileSync(target, 'utf8')
    if (current !== text) { process.stderr.write('jets.generated.ts is out of date: run pnpm tsx tools/build-std-jets.ts\n'); process.exit(1) }
  } else {
    writeFileSync(target, text)
    process.stdout.write(`wrote ${target}\n`)
  }
}
