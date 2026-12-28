/**
 * Work on one repository with the packages of another as they are on this disk:
 *
 *   node ~/chronolog/tools/local.ts <repository> [--from <checkout>]... [--only <package>]...
 *   node ~/chronolog/tools/local.ts <repository> --back
 *
 * Every checkout named by `--from` (this one by default) says in its package.json how it makes its packages:
 * `"localPackages": { "<name>": "<command that writes into $OUT>" }`. They are made from the files as they are, once for each
 * state of the checkout, and put in the place of what npm or pnpm installed. Only `node_modules` changes, never a manifest or
 * a lock, so nothing of it can be committed and an install from the lock (`--back`, or `npm ci`) ends it.
 */
import { execFileSync, spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, existsSync, globSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { parseArgs } from 'node:util'

interface Manifest { readonly version?: string; readonly localPackages?: Readonly<Record<string, string>>; readonly dependencies?: Readonly<Record<string, string>> }
interface Made { readonly name: string; readonly dir: string }

const manifestOf = (dir: string) => JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as Manifest
const git = (dir: string, ...args: string[]) => execFileSync('git', args, { cwd: dir, encoding: 'utf8', maxBuffer: 1 << 28 })

/** The files of a checkout as they are now, what isn't committed included. */
function stateOf(checkout: string): string {
  const hash = createHash('sha256').update(git(checkout, 'rev-parse', 'HEAD')).update(git(checkout, 'diff', '--binary', 'HEAD'))
  for (const file of git(checkout, 'ls-files', '-z', '--others', '--exclude-standard').split('\0').filter(Boolean)) {
    if (lstatSync(join(checkout, file)).isFile()) hash.update(`${file}\0`).update(readFileSync(join(checkout, file)))
  }
  return hash.digest('hex')
}

/** Every place where `repository` has `name` installed: npm's one, or pnpm's for each set of peers. */
export function placesOf(repository: string, name: string): string[] {
  const own = git(repository, 'ls-files', '-z', '--', 'package.json', '*/package.json').split('\0').filter(Boolean).map(file => join(repository, dirname(file), 'node_modules', name))
  const pnpm = globSync(`node_modules/.pnpm/${name.replace('/', '+')}@*/node_modules/${name}`, { cwd: repository }).map(file => join(repository, file))
  const inside = `${realpathSync(repository)}/`
  return [...new Set([...own, ...pnpm].filter(existsSync).map(place => realpathSync(place)))]
    .filter(place => place.startsWith(inside) && place.includes('/node_modules/'))
}

/** Makes one package, unless it is there for this state of the checkout. */
async function make(checkout: string, state: string, name: string, command: string): Promise<Made> {
  const out = join(checkout, 'node_modules/.cache/local-packages', name.replace('/', '+')), stamp = join(out, 'state'), dir = join(out, 'package')
  if (existsSync(stamp) && readFileSync(stamp, 'utf8') === state) return { name, dir }
  rmSync(out, { recursive: true, force: true })
  mkdirSync(out, { recursive: true })
  const said: Buffer[] = []
  await new Promise<void>((done, fail) => {
    const child = spawn(command, { cwd: checkout, shell: true, env: { ...process.env, OUT: out }, stdio: ['ignore', 'pipe', 'pipe'] })
    for (const stream of [child.stdout, child.stderr]) stream.on('data', (part: Buffer) => { said.push(part) })
    child.on('error', fail)
    child.on('close', code => { if (code === 0) done(); else fail(new Error(`${name}: ${command} ended with ${code}\n${Buffer.concat(said).toString().slice(-4_000)}`)) })
  })
  if (!existsSync(dir)) {
    const archives = readdirSync(out).filter(file => file.endsWith('.tgz'))
    if (archives.length !== 1) throw new Error(`${name}: ${command} made ${archives.length} archives in ${out}`)
    execFileSync('tar', ['-xzf', archives[0]!], { cwd: out })
  }
  writeFileSync(stamp, state)
  return { name, dir }
}

/** Puts a made package in the place of an installed one. What was there may share its files with a store, so it goes as a whole. */
export function put({ name, dir }: Made, place: string): string[] {
  const next = `${place}.local-${process.pid}`
  cpSync(dir, next, { recursive: true })
  const nested = join(place, 'node_modules')
  if (existsSync(nested)) renameSync(nested, join(next, 'node_modules'))
  rmSync(place, { recursive: true, force: true })
  renameSync(next, place)
  // An install would have brought these
  const has = (dep: string) => { for (let at = place; at !== dirname(at); at = dirname(at)) if (existsSync(join(at, 'node_modules', dep))) return true; return false }
  return Object.keys(manifestOf(place).dependencies ?? {}).filter(dep => !has(dep)).map(dep => `${name} needs ${dep}, which is not installed here`)
}

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: { from: { type: 'string', multiple: true }, only: { type: 'string', multiple: true }, back: { type: 'boolean', default: false } } })
  if (positionals.length !== 1) throw new Error('usage: node tools/local.ts <repository> [--from <checkout>]... [--only <package>]... | <repository> --back')
  const repository = resolve(positionals[0]!)
  if (values.back) {
    const pnpm = existsSync(join(repository, 'pnpm-lock.yaml'))
    execFileSync(pnpm ? 'pnpm' : 'npm', pnpm ? ['install', '--frozen-lockfile', '--force', '--ignore-scripts'] : ['ci', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: repository, stdio: 'inherit' })
    return
  }
  const wanted = (name: string) => values.only === undefined || values.only.some(only => name === only || name.endsWith(`/${only}`))
  const jobs = (values.from ?? [resolve(import.meta.dirname, '..')]).flatMap(from => {
    const checkout = resolve(from), state = stateOf(checkout)
    return Object.entries(manifestOf(checkout).localPackages ?? {}).flatMap(([name, command]) => {
      const places = wanted(name) ? placesOf(repository, name) : []
      return places.length === 0 ? [] : [{ checkout, state, name, command, places }]
    })
  })
  if (jobs.length === 0) throw new Error(`${repository} has none of these packages installed`)
  const made: { readonly job: typeof jobs[number]; readonly package: Made }[] = [], queue = [...jobs]
  // All are made before one is put in place, so a build that fails leaves the repository as it was
  await Promise.all(Array.from({ length: 3 }, async () => { for (let job = queue.shift(); job !== undefined; job = queue.shift()) made.push({ job, package: await make(job.checkout, job.state, job.name, job.command) }) }))
  const lacking = new Set<string>()
  for (const { job, package: one } of made) for (const place of job.places) {
    for (const line of put(one, place)) lacking.add(line)
    console.log(`${job.name} ${manifestOf(place).version} from ${job.checkout} in ${relative(repository, place)}`)
  }
  for (const line of lacking) console.log(line)
  console.log(`node ${relative(process.cwd(), import.meta.filename)} ${positionals[0]} --back goes back to the versions of the lock`)
}

if (import.meta.main) await main()
