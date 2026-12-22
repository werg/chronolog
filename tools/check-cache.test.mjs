// The incremental checks, end to end on a small repository: a pass is reused only while everything
// its run read is as it was, and only a traced pass is ever stored (docs/VERIFICATION.md).
import assert from 'node:assert/strict'
import { cpSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import test from 'node:test'
import { checkFiles, storedPasses } from './check-cache/files.mjs'
import { InputReader } from './check-cache/inputs.mjs'
import { mutationKeys, reusedVerdicts, traceable } from './check-cache/mutations.mjs'
import { ResultStore, checkEnv, runKey } from './check-cache/store.mjs'
import { inventory } from './lib/mutations.mjs'
import { ownedTempDir } from './lib/owned-temp.mjs'

const repository = realpathSync(resolve(import.meta.dirname, '..'))
const SOURCES = {
  'package.json': '{ "name": "fixture", "type": "module" }',
  'pnpm-lock.yaml': 'lockfileVersion: 9',
  'vitest.config.ts': "import { defineConfig } from 'vitest/config'\nexport default defineConfig({ test: { include: ['src/**/*.test.ts'] } })\n",
  'src/value.ts': "import { data } from './data.js'\nexport const value: string = 'v:' + data()\n",
  'src/data.ts': "import { readdirSync, readFileSync } from 'node:fs'\n" +
    "export const data = (): string => readFileSync(new URL('../fixtures/data.txt', import.meta.url), 'utf8').trim() + readdirSync(new URL('../fixtures/list', import.meta.url)).length\n",
  'src/value.test.ts': "import { expect, it } from 'vitest'\nimport { value } from './value.js'\n" +
    "it('reads through', () => { expect(value).toBe('v:one1'); expect(process.env.CHRONOLOG_FLAG ?? 'none').toBe('none') })\n",
  // What a child process reads is an input too
  'src/child.test.ts': "import { execFileSync } from 'node:child_process'\nimport { expect, it } from 'vitest'\n" +
    "it('asks a child', () => { expect(execFileSync(process.execPath, ['scripts/print.mjs'], { encoding: 'utf8' })).toBe('child') })\n",
  'scripts/print.mjs': "import { readFileSync } from 'node:fs'\nprocess.stdout.write(readFileSync('fixtures/child.txt', 'utf8').trim())\n",
  'src/environment.test.ts': "import { expect, it } from 'vitest'\nit('sees no variable the key leaves out', () => { expect(process.env.UNDECLARED).toBeUndefined() })\n",
  // Never stored
  'src/shell.test.ts': "import { execFileSync } from 'node:child_process'\nimport { it } from 'vitest'\nit('runs a program', () => { execFileSync('sh', ['-c', 'true']) })\n",
  'src/writes.test.ts': "import { writeFileSync } from 'node:fs'\nimport { it } from 'vitest'\nit('writes', () => { writeFileSync('fixtures/out.txt', 'x') })\n",
  'src/fails.test.ts': "import { expect, it } from 'vitest'\nit('passes', () => {})\nit('fails', () => { expect(1).toBe(2) })\n",
  'src/skips.test.ts': "import { it } from 'vitest'\nit('passes', () => {})\nit.skip('is skipped', () => {})\n",
  'src/dice.fuzz.test.ts': "import { it } from 'vitest'\nit('draws', () => {})\n",
  // A pass that does not repeat, for a reason no trace shows
  'src/flaky.test.ts': "import { existsSync } from 'node:fs'\nimport { tmpdir } from 'node:os'\nimport { join } from 'node:path'\nimport { expect, it } from 'vitest'\n" +
    "it('depends on the machine', () => { expect(existsSync(join(tmpdir(), 'check-cache-broken'))).toBe(false) })\n",
  'fixtures/data.txt': 'one', 'fixtures/child.txt': 'child', 'fixtures/list/a': '', 'README.md': 'unread',
}

function fixture() {
  const dir = realpathSync(ownedTempDir('chronolog-check-cache-'))
  const root = join(dir, 'repo')
  const write = (path, text) => { mkdirSync(dirname(join(root, path)), { recursive: true }); writeFileSync(join(root, path), text) }
  for (const [path, text] of Object.entries(SOURCES)) write(path, text)
  // A directory of its own: Vite writes its bundled configuration there
  mkdirSync(join(root, 'node_modules'))
  for (const name of readdirSync(join(repository, 'node_modules'))) {
    if (!name.startsWith('.vite')) symlinkSync(join(repository, 'node_modules', name), join(root, 'node_modules', name))
  }
  symlinkSync(join(repository, 'tools'), join(root, 'tools'))
  const env = { ...process.env, UNDECLARED: 'present' }
  return { dir, root, env, write, store: () => new ResultStore(join(dir, 'store')), done: () => rmSync(dir, { recursive: true, force: true }) }
}

const tests = names => names.map(name => `src/${name}.test.ts`)

test('a traced pass is reused until any input changes, and nothing else is stored', async () => {
  const f = fixture()
  try {
    const files = tests(['value', 'child', 'environment', 'shell', 'writes', 'fails', 'skips', 'dice.fuzz'])
    const options = { root: f.root, suite: 'strict', files, env: f.env, stdio: /** @type {const} */ ('ignore') }
    const first = await checkFiles({ ...options, store: f.store(), commit: 'c1' })
    const status = Object.fromEntries([...first.rows].map(([file, row]) => [file.slice(4, -8), row.status]))
    assert.deepEqual(status, { value: 'passed', child: 'passed', environment: 'passed', shell: 'passed', writes: 'passed',
      fails: 'failed', skips: 'failed', 'dice.fuzz': 'passed' })
    assert.ok(first.problems.includes('src/fails.test.ts: failed') && first.problems.includes('src/skips.test.ts: failed'))
    assert.match(first.rows.get('src/shell.test.ts').unstored.join(), /cannot follow: sh -c true/)
    assert.match(first.rows.get('src/writes.test.ts').unstored.join(), /writes inside the repository: fixtures\/out\.txt/)
    for (const file of tests(['value', 'child', 'environment'])) assert.deepEqual(first.rows.get(file).unstored ?? [], [], file)
    // The failure beside them costs the other files' passes nothing
    assert.deepEqual([...storedPasses({ ...options, store: f.store() }).why].slice(0, -1), tests(['shell', 'writes', 'fails', 'skips']).map(file => [file, 'no stored pass']))

    const reusable = (more = {}) => [...storedPasses({ ...options, store: f.store(), ...more }).known.keys()].map(file => file.slice(4, -8))
    const changed = (path, text, expected) => {
      let before = null
      try { before = readFileSync(join(f.root, path), 'utf8') } catch { /* new */ }
      f.write(path, text)
      assert.deepEqual(reusable(), expected, path)
      if (before === null) rmSync(join(f.root, path))
      else f.write(path, before)
      assert.deepEqual(reusable(), ['value', 'child', 'environment'], path + ' restored')
    }
    changed('README.md', 'edited', ['value', 'child', 'environment'])
    changed('src/value.test.ts', SOURCES['src/value.test.ts'] + '\n', ['child', 'environment'])
    changed('src/value.ts', SOURCES['src/value.ts'] + '\n', ['child', 'environment'])
    changed('src/data.ts', SOURCES['src/data.ts'] + '\n', ['child', 'environment'])
    changed('fixtures/data.txt', 'two', ['child', 'environment'])
    changed('fixtures/list/b', '', ['child', 'environment'])
    // `./value.js` finds value.ts only while there is no value.js. Vite's main process looks for it,
    // on behalf of nobody in particular, so every file that ran beside it runs again
    changed('src/value.js', "export const value = 'other'\n", [])
    changed('scripts/print.mjs', SOURCES['scripts/print.mjs'] + '\n', ['value', 'environment'])
    changed('fixtures/child.txt', 'else', ['value', 'environment'])
    for (const path of ['vitest.config.ts', 'pnpm-lock.yaml', 'package.json']) changed(path, SOURCES[path] + '\n', [])
    assert.deepEqual(reusable({ env: { ...f.env, CHRONOLOG_FLAG: 'set' } }), [])
    assert.deepEqual(reusable({ env: { ...f.env, UNDECLARED: 'other' } }), ['value', 'child', 'environment'])
    assert.deepEqual(reusable({ suite: 'portable' }), [])
    assert.deepEqual(reusable({ args: ['--retry=1'] }), [])

    // Reuse stands for the run: each file once, and the failing ones run again
    const second = await checkFiles({ ...options, store: f.store(), commit: 'c2' })
    for (const file of tests(['value', 'child', 'environment'])) assert.deepEqual(second.rows.get(file), { status: 'reused', tests: 1, ms: 0, commit: 'c1' })
    assert.equal(second.rows.size, files.length)
    assert.ok(second.problems.includes('src/fails.test.ts: failed'))
    f.write('fixtures/data.txt', 'two')
    const third = await checkFiles({ ...options, files: tests(['value', 'child']), store: f.store() })
    assert.deepEqual(tests(['value', 'child']).map(file => third.rows.get(file).status), ['failed', 'reused'])

    // A damaged store holds nothing
    const path = join(f.dir, 'store', 'results.json'), text = readFileSync(path, 'utf8')
    f.write('fixtures/data.txt', 'one')
    for (const damaged of ['', text.slice(0, -9), text.replaceAll('"version":1', '"version":0'), text.replaceAll('"tests":1', '"tests":9')]) {
      writeFileSync(path, damaged)
      assert.deepEqual(reusable(), [])
    }
    rmSync(path)
    assert.deepEqual(reusable(), [])
  } finally { f.done() }
})

test('what esbuild bundles is an input, though its own process reads it', async () => {
  const f = fixture()
  try {
    f.write('src/bundle.test.ts', "import { build, buildSync } from 'esbuild'\nimport { expect, it } from 'vitest'\n" +
      "it('bundles', async () => { for (const run of [build, buildSync]) expect((await run({ entryPoints: ['bundled/a.js'], bundle: true, write: false })).outputFiles.length).toBe(1) })\n")
    f.write('bundled/a.js', "import './b.js'\n")
    f.write('bundled/b.js', 'console.log(1)\n')
    const options = { root: f.root, suite: 'strict', files: tests(['bundle']), env: f.env, stdio: /** @type {const} */ ('ignore') }
    const { rows, problems } = await checkFiles({ ...options, store: f.store() })
    assert.deepEqual([problems, rows.get('src/bundle.test.ts').unstored], [[], undefined])
    assert.equal(storedPasses({ ...options, store: f.store() }).known.size, 1)
    f.write('bundled/b.js', 'console.log(2)\n')
    assert.equal(storedPasses({ ...options, store: f.store() }).why.get('src/bundle.test.ts'), 'changed: bundled/b.js')
  } finally { f.done() }
})

test('an audit runs what a stored pass covers and fails where it no longer passes', async () => {
  const f = fixture(), broken = join(tmpdir(), 'check-cache-broken')
  try {
    const options = { root: f.root, suite: 'strict', files: tests(['environment', 'flaky']), env: f.env, stdio: /** @type {const} */ ('ignore') }
    assert.deepEqual((await checkFiles({ ...options, store: f.store(), commit: 'c1' })).problems, [])
    writeFileSync(broken, '')
    assert.deepEqual((await checkFiles({ ...options, store: f.store() })).problems, [], 'reuse cannot see it')
    const audit = await checkFiles({ ...options, store: f.store(), audit: true })
    assert.deepEqual([...audit.rows.values()].map(row => row.status), ['passed', 'failed'])
    assert.ok(audit.problems.some(problem => /flaky\.test\.ts: the store holds a pass \(c1\)/.test(problem)), audit.problems.join('\n'))
  } finally { rmSync(broken, { force: true }); f.done() }
})

test('coverage totals are those of one whole run, whichever files are reused', async () => {
  const f = fixture()
  try {
    f.write('src/other.ts', 'export const pick = (n: number): string => n > 0 ? "more" : "none"\nexport const unused = (): number => 1\n')
    f.write('src/other.test.ts', "import { expect, it } from 'vitest'\nimport { pick } from './other.js'\nit('picks', () => { expect(pick(1)).toBe('more') })\n")
    f.write('src/dice.fuzz.test.ts', "import { expect, it } from 'vitest'\nimport { pick } from './other.js'\nit('picks none', () => { expect(pick(0)).toBe('none') })\n")
    f.write('src/untested.ts', 'export const nothing = (): number => 2\n')
    const files = tests(['value', 'other', 'dice.fuzz'])
    const thresholds = lines => ({ root: f.root, suite: 'coverage', files, env: f.env, stdio: /** @type {const} */ ('ignore'),
      args: ['--coverage.include=src/**/*.ts', '--coverage.reporter=json-summary', '--coverage.thresholds.lines=' + lines] })
    const summary = () => {
      const { total, ...rest } = JSON.parse(readFileSync(join(f.root, 'coverage/coverage-summary.json'), 'utf8'))
      return { total, files: Object.keys(rest).length }
    }
    const { spawnSync } = await import('node:child_process')
    const whole = spawnSync(process.execPath, ['node_modules/vitest/vitest.mjs', 'run', ...files, '--coverage', '--coverage.provider=v8',
      ...thresholds(1).args], { cwd: f.root, env: checkEnv(f.env), encoding: 'utf8' })
    assert.equal(whole.status, 0, whole.stderr + whole.stdout)
    const expected = summary()
    assert.equal(expected.files, 4)
    assert.deepEqual((await checkFiles({ ...thresholds(1), store: f.store(), commit: 'c1' })).problems, [])
    assert.deepEqual(summary(), expected)
    const again = await checkFiles({ ...thresholds(1), store: f.store() })
    assert.deepEqual([...again.rows.values()].map(row => row.status), ['reused', 'reused', 'passed'])
    assert.deepEqual(summary(), expected)
    // A long run is split into parts, a process each, and the last totals them all
    const split = new ResultStore(join(f.dir, 'split'))
    for (const file of files) split.durations[file] = 10 * 60_000
    assert.deepEqual((await checkFiles({ ...thresholds(1), store: split })).problems, [])
    assert.deepEqual(summary(), expected)
    // The thresholds hold over the reused files too
    assert.ok((await checkFiles({ ...thresholds(99), store: f.store() })).problems.includes('Vitest failed: 1'))
  } finally { f.done() }
})

test('a kill stands for exactly one mutation, one judge and unchanged inputs; compiled cases always run', () => {
  const dir = realpathSync(ownedTempDir('chronolog-check-cache-'))
  try {
    const cases = inventory(), [c] = cases.filter(traceable), run = runKey(repository)
    const store = new ResultStore(dir), keys = mutationKeys(repository, run), reader = new InputReader(repository)
    const inputs = [c.source, c.suite].map(path => /** @type {[any, string, string]} */ (['f', path, reader.value('f', path)]))
    store.add({ key: keys.verdict(c), unit: c.id, inputs, value: { status: 'killed', ms: 5 }, commit: 'c1' })
    const reused = (list, k = keys, r = reader) => [...reusedVerdicts(list, store, k, r).keys()]
    assert.deepEqual(reused(cases), [c.id])
    for (const field of ['id', 'source', 'suite', 'test', 'find', 'replace', 'group']) assert.deepEqual(reused([{ ...c, [field]: c[field] + ' ' }]), [], field)
    for (const path of [c.source, c.suite]) {
      const edited = Object.assign(new InputReader(repository), { value: (type, stored) => stored === path ? 'edited' : reader.value(type, stored) })
      assert.deepEqual(reused([c], keys, edited), [], path)
    }
    for (const change of [{ node: 'v0' }, { lockfile: 'other' }, { installed: 'other' }, { os: 'other' }, { runner: 'other' }, { env: { CI: 'other' } }]) {
      assert.deepEqual(reused([c], mutationKeys(repository, { ...run, ...change })), [])
    }
    // A judge that changed judges again
    const copy = join(dir, 'copy')
    for (const path of ['tools/test-mutations.mjs', 'tools/lib/mutations.mjs', 'tools/vitest.mutation.config.mjs']) cpSync(join(repository, path), join(copy, path))
    assert.equal(mutationKeys(copy, run).verdict(c), keys.verdict(c))
    writeFileSync(join(copy, 'tools/lib/mutations.mjs'), '// edited\n')
    assert.deepEqual(reused([c], mutationKeys(copy, run)), [])
    // No other status is taken, should one ever be there, nor a kill of a case the tracer cannot follow
    const [other] = cases.filter(x => traceable(x) && x.id !== c.id), [compiled] = cases.filter(x => !traceable(x))
    store.add({ key: keys.verdict(other), unit: other.id, inputs, value: { status: 'survived' }, commit: null })
    store.add({ key: keys.verdict(compiled), unit: compiled.id, inputs, value: { status: 'killed' }, commit: null })
    assert.deepEqual(reused(cases), [c.id])
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('only a push to main writes the store, in every workflow', () => {
  const dir = join(repository, '.github/workflows')
  let saves = 0
  for (const name of ['ci.yml', 'crypto-verification.yml', 'release.yml', 'release-hardening.yml']) {
    const steps = readFileSync(join(dir, name), 'utf8').split(/\n {6}- /)
    for (const step of steps.filter(step => step.includes('checks-v1-'))) {
      assert.doesNotMatch(step, /uses: actions\/cache@/, 'a combined restore and save')
      if (!step.includes('actions/cache/save@')) continue
      saves += 1
      assert.match(step, /if: always\(\) && github\.event_name == 'push' && github\.ref == 'refs\/heads\/main' && /)
    }
    for (const step of steps.filter(step => /mutation-shards\.mjs collect/.test(step))) assert.match(step, /if: github\.event_name == 'push' && github\.ref == 'refs\/heads\/main'\n/)
  }
  assert.equal(saves, 4)
})
