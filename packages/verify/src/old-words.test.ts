import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { oldWords } from './old-words.js'

/**
 * Programs, SQL and sessions ask for the words of the log (`LOG_WORDS`, `do:<command>`, what a log declares), and never for the name of a role. A program that
 * asks for a role gets an error at its first write, so what is written here has to be free of it: programs, tools, examples, and the code that docs show.
 */
const REPOSITORY = fileURLToPath(new URL('../../../', import.meta.url))
const FOLDERS = ['../../../tools/', '../../../examples/', '../../../bench/', '../../../docs/', '../../../AGENTS.md', '../../../README.md'].map(path => fileURLToPath(new URL(path, import.meta.url)))
/** Packages that no other test here loads, and that are read as well. */
const ALSO = ['@chronolog/ui', '@chronolog/pack', '@chronolog/authority', '@chronolog/he']

/** Files that say an old word on purpose, and which: to see it refused, or to say what became of it. Any other in them counts. */
const ON_PURPOSE: Readonly<Record<string, readonly string[]>> = {
  'docs/POWERS.md': ['requiredScope', 'requiredCapability'],
  'packages/materializer/src/prop-verify.test.ts': ['administrator'],
  'packages/materializer/src/quickjs-sandbox.test.ts': ['administrator', 'scope:x', 'agent'],
  'packages/materializer/src/std/guests.test.ts': ['administrator', 'publishers'],
  'packages/materializer/src/std/needs.test.ts': ['administrator'],
  'packages/peer-session/src/can-at-a-place.test.ts': ['administrator'],
  'packages/peer-session/src/command-needs.test.ts': ['administrator', 'do:x'],
  'packages/peer-session/src/log-authority-view.test.ts': ['administrator'],
  'packages/peer-session/src/log-modules.test.ts': ['admin', 'administrator', 'agent', 'bnid'],
  'packages/peer-session/src/rights-over-a-port.test.ts': ['administrator', 'bnid'],
  'packages/protocol/src/effect-values.test.ts': ['administrator'],
  'packages/sqlite-cas/src/sqlite-cas.test.ts': ['nobody'],
}

function written(): Map<string, string> {
  const files = new Map<string, string>()
  const take = (path: string): void => {
    const name = relative(REPOSITORY, path).split(sep).join('/')
    if (/\.(?:[mc]?[jt]s|tsx|md)$/u.test(name) && !/\/old-words(?:\.test)?\.ts$/u.test(name)) files.set(name, readFileSync(path, 'utf8'))
  }
  const walk = (folder: string): void => {
    for (const entry of readdirSync(folder, { withFileTypes: true })) {
      const path = join(folder, entry.name)
      if (entry.isDirectory()) { if (!['node_modules', 'dist', 'target', 'artifacts', '.cache', '.lake', 'results'].includes(entry.name)) walk(path) } else if (entry.isFile()) take(path)
    }
  }
  walk(join(REPOSITORY, 'packages'))
  for (const path of FOLDERS) if (path.endsWith('.md')) take(path); else walk(path)
  return files
}

describe('the words that are asked for', () => {
  it('are words of the log in all that this repository runs, generates and shows', () => {
    const files = written()
    for (const name of ALSO) expect([...files.keys()].some(file => file.startsWith(`packages/${name.slice('@chronolog/'.length)}/src/`)), name).toBe(true)
    for (const file of ['packages/materializer/src/std/text/source.generated.ts', 'packages/materializer/src/std/programs/source.mjs', 'packages/materializer/reducer-env.d.ts', 'docs/AUTHORITY_MODEL.md']) expect(files.has(file), file).toBe(true)
    const meant = ({ file, said }: { readonly file: string; readonly said: string }): boolean =>
      (ON_PURPOSE[file] ?? []).some(word => said === word || said.endsWith(`'${word}'`) || said.endsWith(`'${word}')`))
    expect(oldWords(files).filter(found => !meant(found)).map(({ file, line, said }) => `${file}:${line} ${said}`)).toEqual([])
  }, 300_000)

  const said = (...sources: readonly string[]): string[] => oldWords(new Map(sources.map((text, i) => [i === 0 ? 'a.ts' : `b${i}.ts`, text]))).map(found => `${found.file}:${found.line} ${found.said}`)
  it.each([
    ['in the question itself', `if (!ctx.can('administrator')) return no`, [`a.ts:1 can('administrator')`]],
    ['in a question that refuses', `ctx.need("writer")`, [`a.ts:1 need('writer')`]],
    ['about somebody, as it used to be written', `ctx.can('writer', tx.author)`, [`a.ts:1 can('writer')`]],
    ['of a session and of the log\'s rules', `app.can('admin'); rules.can(who, 'deliver_keys', at); rights.holders('member', at)`, [`a.ts:1 can('admin')`, `a.ts:1 can('deliver_keys')`, `a.ts:1 holders('member')`]],
    ['where a program asks for what is no word at all', `ctx.can('agent'); ctx.can('confirmed'); ctx.can('bnid')`, [`a.ts:1 can('agent')`, `a.ts:1 can('confirmed')`, `a.ts:1 can('bnid')`]],
    ['put together', 'ctx.can(`scope:${name}`) || ctx.can("scope:" + name)', [`a.ts:1 can('scope:_x_')`]],
    ['in a constant, an object or a choice', `const W = 'publisher', ROLES = Object.freeze({ top: 'administrator', low: 'write' } as const)\nctx.can(W)\nctx.can(ROLES.top)\nctx.can(strict ? 'writer' : 'write')`,
      [`a.ts:2 can('publisher')`, `a.ts:3 can('administrator')`, `a.ts:4 can('writer')`]],
    ['in a list that is gone through', `const all = ['write', 'administrator']\nall.some(word => ctx.can(word))\nfor (const word of ['reader']) ctx.can(word)\nfor (const [who, word] of [['writer', 'member']]) app.can(word, { who })`,
      [`a.ts:2 can('administrator')`, `a.ts:3 can('reader')`, `a.ts:4 can('member')`]],
    ['as the default of a setting', `function f(ctx, { moderator = 'administrator' } = {}) { return ctx.can(moderator) }`, [`a.ts:1 can('administrator')`]],
    ['through a function that asks', `const hasCap = (ctx, cap, author) => ctx.can(cap, { who: author })\nhasCap(ctx, 'administrator', tx.author)\nhasCap(ctx, 'bind', 'writer')`, [`a.ts:2 hasCap('administrator')`]],
    ['through two of them, with a list', `function any(ctx, words) { return words.some(word => one(ctx, word)) }\nfunction one(ctx, word) { return ctx.can(word) }\nany(ctx, ['bind', 'writer'])`, [`a.ts:3 any('writer')`]],
    ['in what a command needs', `defineReducer({ commands: { retire: { needs: 'administrator', run }, sell: { needs: 'agent', run } } })`, [`a.ts:1 needs: 'administrator'`, `a.ts:1 needs: 'agent'`]],
    ['in settings of standard programs', `bind({ config: { adds: 'publisher', moderator: 'administrator', protectedBranches: { main: 'scope:release' }, permissions: { signal: 'admins' } } })\nconst effects = { word: 'administrator' }, step = { from: 'a', to: 'b', roles: ['writer'] }, policy = { write: { mode: 'publishers' } }`,
      [`a.ts:1 adds: 'publisher'`, `a.ts:1 moderator: 'administrator'`, `a.ts:1 protectedBranches: 'scope:release'`, `a.ts:1 permissions: 'admins'`, `a.ts:2 word: 'administrator'`, `a.ts:2 roles: 'writer'`, `a.ts:2 write: 'publishers'`]],
    ['in SQL', `db.query("SELECT chronolog_can('administrator')")\ndb.query('SELECT chronolog_can(\\'circle:x\\', ?)', [who])\ndb.query('SELECT chronolog_can(?, ?)', ['writer', who])`,
      [`a.ts:1 chronolog_can('administrator')`, `a.ts:2 chronolog_can('circle:x')`, `a.ts:3 chronolog_can(?) of 'writer'`]],
    ['in a program inside of a text', 'const SOURCE = `export default {\n  reduce(state, tx, ctx) { return ctx.can("writer") ? state : null },\n}`', [`a.ts:2 can('writer')`]],
    ['in a policy of a table inside of a program inside of a text', 'const SOURCE = `applyRls(db, { notes: { insert: "chronolog_can(\'administrator\')" } })`', [`a.ts:1 chronolog_can('administrator')`]],
    ['in names that are gone', `const spec = { requiredScope: 'x', adminOnly: true }\nif (app.isWriter()) write()`, ['a.ts:1 requiredScope', 'a.ts:1 adminOnly', 'a.ts:2 .isWriter(']],
    ['in names of roles and grants, where there are powers now', `import { STANDARD_ROLES, inviteIdOf } from '@chronolog/peer-session'\nawait app.setIssuers([])`, ['a.ts:1 STANDARD_ROLES', 'a.ts:1 inviteIdOf', 'a.ts:2 setIssuers']],
  ])('are found %s', (_, source, expected) => {
    expect(said(source).sort()).toEqual([...expected].sort())
  })

  it('are found through a function of another file, and in what docs show', () => {
    expect(said(`import { holds as has } from './b1.js'\nhas(ctx, 'administrator')`, `export function holds(ctx, name) { return ctx.can(name) }`)).toEqual([`a.ts:2 has('administrator')`])
    expect(oldWords(new Map([['a.md', 'Ask `ctx.can(\'writer\')`:\n\n```js\nconst may = word => ctx.can(word)\nmay(\'publisher\')\n```\n']])).map(({ line, said }) => `${line} ${said}`)).toEqual([`1 can('writer')`, `5 may('publisher')`])
  })

  it.each([
    ['names of roles that are given', `await admitPrincipal(host, logId, { admitter, principalHex: ann.id, role: 'writer' })\nawait page.give({ who: 'acct:ann', may: ['role:reader'], at: '/' })\nadmitAs(key, 'admin')\nconst words = { relation: 'words', at: '/', name: 'reader', may: ['read'] }`],
    ['people who are called so', `const people = { writer: ann }\nfor (const [who, role] of [[ann, 'writer']]) expect(app.can('write', { who })).toBe(true)\nconst reader = await open('reader')\napp.can('read', { who: reader.id })`],
    ['words, wherever they are asked', `ctx.can('bind', { at: 'writer' }); ctx.need('crm.sales'); ctx.can('do:retire', { at: '/' }); db.query("SELECT chronolog_can('moderate', NULL, '/')")\nconst spec = { retire: { needs: 'bind', run } }`],
  ])('are not mistaken for %s', (_, source) => {
    expect(said(source)).toEqual([])
  })
})
