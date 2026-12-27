/**
 * An app in Lean, from its file to a screen: `chronolog-ui <command> <module>`, in the folder of the Lean package that has the module. That package requires the library `ui`, which is in the folder `lean`
 * of this one. All it makes lies in the folder `out` beside the module.
 *
 *   try Board ["Tasks"]   the app by itself, for two people, whether or not it is proved yet. Open the address that it says
 *   take Board            Board.program: what the app is made of, not checked
 *   spec Board [law]      Board.spec.json: what a log asks of each release of it. The owner's `same_effect` has to be proved for it, and a second kernel (Lean's own `con-ron`) has to take all that it pins.
 *                         For the owner of a log, whenever the rules, the promise or the libraries change. With another theorem of the module than `keeps` it is Board.law.spec.json, for
 *                         whoever holds an app to a law of their own beside the log's (`verifyAlternativeUi`)
 *   release Board [law…]  Board.release: the app with its proof, held to that spec here before anybody else does it, and to those of the other theorems too
 *   all Board Tasks+law…  spec, take and release of each, after they are built together. After a `+`: the laws of its own that it is held to as well
 *   page Board <folder> ["Tasks"]   take, spec and release, and of them a page's folder for Tendriller: put it in a workspace's pages/ and `tendril page publish` it. Only the
 *                         files in it that are made are written, so its tendril.json stays as it is once it is there
 *   tendriller <folder>   what Tendriller has of this package (its docs/tutorial/shared/vendor/verified-app)
 */
import { execFile } from 'node:child_process'
import { existsSync } from 'node:fs'
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { gunzipSync, gzip, gzipSync } from 'node:zlib'
import { makeApp, namesOf, programOf } from './app.js'
import { buildForTendriller, buildTry, type Beside, type Over } from './build.js'
import { check } from './check.js'
import { checkers, leanProgram } from './lean.js'
import { pack } from './pack.js'
import { KNOWN, typeOf } from './translate.js'

/** For whoever has apps over more than a topic, such as a ledger, and runs `ui` from a script of their own. */
export interface Own {
  /** What such an app is tried over. */
  readonly over?: (module: string) => Promise<Over>
  /** What a page's configuration says of an app that has more under it than its owner's acts. */
  readonly page?: (module: string) => Readonly<Record<string, unknown>>
  /** What Tendriller is to have beside this package. */
  readonly beside?: () => Promise<Beside>
}

const run = promisify(execFile), AXIOMS = ['propext', 'Classical.choice', 'Quot.sound'], NAMES = fileURLToPath(new URL('../lean/run/Names.lean', import.meta.url))
/** What a tool said, without the lines on what went well. */
const saidOf = (error: unknown): string => {
  const { stdout = '', stderr = '' } = error as { readonly stdout?: string | Uint8Array; readonly stderr?: string | Uint8Array }, text = (x: string | Uint8Array) => (typeof x === 'string' ? x : new TextDecoder().decode(x))
  return `${text(stdout)}\n${text(stderr)}`.split('\n').filter(l => l.trim() !== '' && !/^[✔ℹ]/u.test(l)).join('\n') || String(error)
}

/** The Lean package in `folder`. */
export function leanPackage(folder: string) {
  const out = (name: string) => join(folder, 'out', name)
  const lake = async (...args: string[]) => (await run('lake', args, { cwd: folder, maxBuffer: 2 ** 30, encoding: 'buffer' })).stdout
  const build = async (...modules: string[]): Promise<void> => { try { await lake('build', ...modules) } catch (error) { throw new Error(saidOf(error), { cause: error }) } }
  /** Whatever these rest on, for a proof checker. `all`: also what no app may need, but a runtime knows by its name. */
  const exported = async (module: string, roots: readonly string[], all: boolean): Promise<Uint8Array> => {
    await build(module)
    const names = (await lake('env', 'lean', '--run', NAMES, ...(all ? ['all'] : []), module)).toString().split('\n').filter(Boolean)
    return new Uint8Array(await promisify(gzip)(await lake('env', 'leanexport', module, '--', ...new Set([...roots, ...names, ...(all ? KNOWN : [])])), { level: 1 }))
  }
  const save = async (name: string, bytes: Uint8Array | string): Promise<void> => { await mkdir(out(''), { recursive: true }); await writeFile(out(name), bytes); console.log(`${out(name)}  ${Math.ceil(bytes.length / 1024)} KB`) }
  return { folder, out, lake, build, exported, save }
}
type LeanPackage = ReturnType<typeof leanPackage>

/** What an owner has to have proved before a log goes by their words: that the same words always have the same effect. */
async function sameEffect({ folder }: LeanPackage, module: string): Promise<void> {
  const { rules } = namesOf(module), child = run('lake', ['env', 'lean', '--stdin'], { cwd: folder, maxBuffer: 2 ** 30 })
  child.child.stdin!.end(`import ${module}\nexample : (${rules}).SameEffect := ${module}.same_effect\n#print axioms ${module}.same_effect\n`)
  const said = await child.then(({ stdout }) => stdout, (error: unknown) => { throw new Error(`${module} needs a proof \`theorem same_effect : ${rules}.SameEffect\`: two commands with the same words must do the same.\n${saidOf(error)}`) })
  const more = (/depends on axioms: \[([^\]]*)\]/u.exec(said)?.[1] ?? '').split(',').map(a => a.trim()).filter(a => a && !AXIOMS.includes(a))
  if (more.length > 0) throw new Error(`${module}.same_effect rests on ${more.join(', ')}`)
}
/** Whatever a spec pins, no release has to prove again. So the second kernel looks at all of it here, as `lean-program spec` does with the first. The one that a log asks is too slow for this. */
async function second({ lake, out }: LeanPackage, exported: Uint8Array): Promise<void> {
  const prefix = (await lake('env', 'lean', '--print-prefix')).toString().trim(), dir = (await mkdir(out(''), { recursive: true }), await mkdtemp(out('spec-')))
  try {
    await writeFile(join(dir, 'all.ndjson'), gunzipSync(exported))
    await run(join(prefix, 'bin/con-ron'), ['--jobs=2', join(dir, 'all.ndjson')]).catch((error: unknown) => { throw new Error(`The second kernel refuses this: ${saidOf(error).trim().slice(0, 600)}`) })
  } finally { await rm(dir, { recursive: true, force: true }) }
}

/** `at`: the folder of the Lean package. What goes wrong is thrown, with what to do about it. */
export async function ui(args: readonly string[], own: Own = {}, at = '.'): Promise<void> {
  const [command, module = '', ...rest] = args, lean = leanPackage(resolve(at)), { out, exported, save } = lean, { app, keeps } = namesOf(module)
  if (command === undefined || !['all', 'tendriller'].includes(command)) {
    if (module && !existsSync(join(lean.folder, `${module.replaceAll('.', '/')}.lean`))) throw new Error(`There is no ${module}.lean in ${lean.folder}. Go to the folder of the Lean package that has it`)
  }
  /** What is asked for: theorems of the module, by their names in it. */
  const theorems = (names: readonly string[]) => names.length === 0 ? [keeps] : names.map(name => `${module}.${name}`)
  const specOf = (law: string) => law === keeps ? `${module}.spec.json` : `${law}.spec.json`
  const take = async () => leanProgram(['take', ...programOf(module)], await exported(module, programOf(module), false))

  if (command === 'all') {
    const asked = [module, ...rest].filter(Boolean).map(one => one.split('+') as [string, ...string[]])
    // Every app is built before the lanes begin: one may import another, and two builds of one module at once lose its files
    await lean.build(...asked.map(([name]) => name))
    // One app can take about 3 GB while its proof is exported and checked
    const cap = Number(process.env['UI_WORKERS'] ?? 2), left = [...asked], lanes = Math.max(1, Math.min(left.length, cap, Math.floor(process.availableMemory() / 6e9)))
    await Promise.all(Array.from({ length: lanes }, async () => {
      for (let one; (one = left.shift()) !== undefined;) {
        const [name, ...laws] = one
        for (const step of [['spec', name], ...laws.map(law => ['spec', name, law]), ['take', name], ['release', name, ...laws]]) await ui(step, own, at)
      }
    }))
  } else if (command === 'take' && module) {
    const program = await take()
    // So that whoever writes an app hears here of what a device would refuse
    makeApp(new TextDecoder().decode(program), module)
    await save(`${module}.program`, program)
  } else if (command === 'spec' && module) {
    const law = theorems(rest)[0]!, exports = await exported(module, [keeps, law, ...programOf(module)], true)
    await sameEffect(lean, module)
    await second(lean, exports)
    await save(specOf(law), await leanProgram(['spec', law, ...programOf(module), '--', ...KNOWN, 'Ui.'], exports))
  } else if (command === 'release' && module) {
    const laws = [...new Set([keeps, ...theorems(rest)])], specs = await Promise.all(laws.map(async law => new Uint8Array(await readFile(out(specOf(law)))))), roots = [...laws, ...programOf(module)]
    const pins = specs.map(spec => JSON.parse(new TextDecoder().decode(spec)) as { readonly pins: Readonly<Record<string, string | null>> })
    const release = new Uint8Array(gzipSync(pack(gunzipSync(await exported(module, roots, false)).toString(), pins, roots), { level: 9 })), both = await checkers()
    for (const spec of specs) await check(both, release, spec)
    await save(`${module}.release`, release)
  } else if (command === 'try' && module) {
    const program = new TextDecoder().decode(await take()), signs = makeApp(program, module).reducer === null
    if (signs && !own.over) throw new Error(`${module} is over no topic of its own, so it has to be said what it is over (\`over\`, for \`ui\` from a script)`)
    const files = await buildTry({ program, module, title: rest[0] ?? module, ...(signs ? { over: await own.over!(module) } : {}) })
    const server = createServer((request, response) => {
      const name = (request.url ?? '/').slice(1) || 'index.html', body = Object.hasOwn(files, name) ? files[name] : undefined
      response.writeHead(body === undefined ? 404 : 200, { 'content-type': name.endsWith('.html') ? 'text/html' : 'text/javascript', 'cache-control': 'no-store' }).end(body ?? '')
    })
    server.listen(Number(process.env['PORT'] ?? 0), '127.0.0.1', () => { const address = server.address(); console.log(`${app}: http://127.0.0.1:${typeof address === 'object' ? address!.port : ''}/`) })
  } else if (command === 'page' && module) {
    const [folder, title = module] = rest, topic = module.toLowerCase()
    if (!folder) throw new Error('Say in which folder the page is to be')
    for (const step of ['take', 'spec', 'release']) await ui([step, module], own, at)
    const program = await readFile(out(`${module}.program`), 'utf8'), { reducer, kind } = makeApp(program, module), manifest = join(folder, 'tendril.json')
    if (reducer === null) throw new Error(`${module} signs for a program of another kind, and has no topic of its own that says who is who. For a verified page put it beside one (Ui.Together)`)
    await mkdir(join(folder, 'verified'), { recursive: true })
    await writeFile(join(folder, 'verified/rules.mjs'), `// @ts-nocheck Made of the app (ui page ${module}). Its log runs it.\n${reducer}`)
    for (const [from, to] of [['spec.json', 'spec.json'], ['release', 'app.release']]) await writeFile(join(folder, `verified/${to}`), await readFile(out(`${module}.${from}`)))
    const verified = { module, topic, releases: 'app', ...kind !== 'Ui.Together' ? {} : typeOf(program, 'Owner.none') === null ? own.page?.(module) : { owner: true } }
    if (!existsSync(manifest)) await writeFile(manifest, JSON.stringify({ format: 'tendriller-page/v1', name: topic, title, verified }, null, 2) + '\n')
    console.log(`${folder}  a page for Tendriller`)
  } else if (command === 'tendriller' && module) {
    // Here the first argument is the folder
    const folder = resolve(module), built = await buildForTendriller(await own.beside?.())
    await mkdir(folder, { recursive: true })
    for (const old of await readdir(folder)) if (/^tab-[A-Z0-9]+\.js$/u.test(old) && !Object.hasOwn(built, old)) await rm(join(folder, old), { force: true })
    for (const [name, bytes] of Object.entries(built)) { await writeFile(join(folder, name), bytes); console.log(`${join(folder, name)}  ${Math.ceil(bytes.length / 1024)} KB`) }
  } else throw new Error('chronolog-ui try, take, spec, release, page <module>, all <module…>, or tendriller <folder>')
}

/** The same as a program: what goes wrong is said, and the exit code is 1. */
export const main = (own?: Own, at?: string): Promise<void> => ui(process.argv.slice(2), own, at).catch((error: unknown) => { console.error(error instanceof Error ? error.message : error); process.exitCode = 1 })
