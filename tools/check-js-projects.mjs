// Every hand-written JavaScript file belongs to a type-checked project (`pnpm typecheck`): a new
// file no tsconfig includes fails here rather than going unchecked.
import { execFileSync } from 'node:child_process'
import console from 'node:console'
import process from 'node:process'
import { resolve } from 'node:path'
import { fileURLToPath, URL } from 'node:url'
import ts from 'typescript'

const root = resolve(fileURLToPath(new URL('..', import.meta.url)))
export const PROJECTS = ['tsconfig.scripts.json', 'tsconfig.programs.json']
/** Not hand-written, so not checked. */
export const UNCHECKED = new Map([
  ['packages/sqlite-cas/wasm/sqlite-cas.mjs', 'Emscripten output (tools/build-sqlite-cas.mjs)'],
  ['test/fixtures/registry/b73a4cd.mjs', 'a released registry program, kept byte for byte'],
])

/** The files of `files` (repository-relative) no project includes and no exemption names. */
export function uncovered(files, checked) {
  return files.filter(file => !checked.has(file) && !UNCHECKED.has(file))
}

function projectFiles(project) {
  const read = ts.readConfigFile(resolve(root, project), ts.sys.readFile)
  if (read.error) throw new Error(ts.flattenDiagnosticMessageText(read.error.messageText, '\n'))
  return ts.parseJsonConfigFileContent(read.config, ts.sys, root).fileNames
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const checked = new Set(PROJECTS.flatMap(projectFiles).map(file => file.slice(root.length + 1).replaceAll('\\', '/')))
  const files = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard', '--', '*.js', '*.mjs', '*.cjs'],
    { cwd: root, encoding: 'utf8' }).split('\0').filter(Boolean)
  const missed = uncovered(files, checked)
  if (missed.length > 0) {
    console.error(`JavaScript no type-checked project includes (add it to ${PROJECTS.join(' or ')}):\n  ${missed.join('\n  ')}`)
    process.exit(1)
  }
}
