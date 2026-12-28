// Strict no-new-JavaScript guardrail (`pnpm typecheck`): fails if ANY `.js`, `.mjs`, `.cjs`, or
// `.jsx` file exists outside the explicit glue / byte-pinned allowlist (QuickJS sandbox verbatim
// programs/fixtures covered by `tsconfig.programs.json`, plus Emscripten output, historical
// byte-pinned fixture, and ESLint config glue).
import { execFileSync } from 'node:child_process'
import console from 'node:console'
import { existsSync } from 'node:fs'
import process from 'node:process'
import { resolve } from 'node:path'
import { fileURLToPath, URL } from 'node:url'
import ts from 'typescript'

const root = resolve(fileURLToPath(new URL('..', import.meta.url)))

/** QuickJS sandbox verbatim reducer programs and fixtures checked as JS (no TS stripping in QuickJS). */
export const PROGRAMS_PROJECT = 'tsconfig.programs.json'

/** Non-program JavaScript files explicitly allowlisted as generated output, historical byte-pinned fixtures, or config glue. */
export const ALLOWED_GLUE: ReadonlyMap<string, string> = new Map([
  ['packages/sqlite-cas/wasm/sqlite-cas.mjs', 'Emscripten generated output (tools/build-sqlite-cas.ts)'],
  ['packages/materializer/wasm/quickjs.mjs', 'Emscripten generated output (tools/pin-quickjs.ts)'],
  ['packages/materializer/wasm/quickjs-ffi.mjs', 'the interface of quickjs-emscripten 0.32.0, as its package has it (tools/pin-quickjs.ts)'],
  ['test/fixtures/registry/b73a4cd.mjs', 'historical released registry program fixture, kept byte-for-byte'],
  ['eslint.config.mjs', 'ESLint flat config glue'],
  ['spikes/root-program/edge/worker.js', 'a measurement under workerd, run by its own script (spikes/root-program)'],
])

/** Return repository-relative JS files outside the QuickJS program project and explicit glue allowlist. */
export function disallowedJsFiles(files: readonly string[], programFiles: ReadonlySet<string>): string[] {
  return files.filter(file => !programFiles.has(file) && !ALLOWED_GLUE.has(file))
}

function projectJsFiles(project: string): Set<string> {
  const read = ts.readConfigFile(resolve(root, project), p => ts.sys.readFile(p))
  if (read.error) throw new Error(ts.flattenDiagnosticMessageText(read.error.messageText, '\n'))
  const fileNames = ts.parseJsonConfigFileContent(read.config, ts.sys, root).fileNames
  return new Set(
    fileNames
      .map(file => file.slice(root.length + 1).replaceAll('\\', '/'))
      .filter(file => /\.(?:[cm]?js|jsx)$/u.test(file)),
  )
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const programFiles = projectJsFiles(PROGRAMS_PROJECT)
  const files = execFileSync(
    'git',
    ['ls-files', '-z', '--cached', '--others', '--exclude-standard', '--', '*.js', '*.mjs', '*.cjs', '*.jsx'],
    { cwd: root, encoding: 'utf8' },
  ).split('\0').filter(file => file.length > 0 && existsSync(resolve(root, file)))
  const disallowed = disallowedJsFiles(files, programFiles)
  if (disallowed.length > 0) {
    console.error(
      `Disallowed JavaScript files found (write TypeScript .ts instead; only ${PROGRAMS_PROJECT} QuickJS verbatim programs and ALLOWED_GLUE in tools/check-no-js.ts are exempt):\n  ${disallowed.join('\n  ')}`,
    )
    process.exit(1)
  }
}
