import { seedStandardModules } from '@chronolog/materializer'
import type { LogRules, Standing } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { rightsFold, type FoldingDevice } from './rights-fold.fixture.js'

/** What a program says of words of its own, read from `describe()` by the host of programs, and what it is told of an agent and of the power it goes by (docs/POWERS.md §4). */
const describing = (words: string): string => `export default { reduce(state) { return { ok: true, state } }, query(state) { return state }, describe() { return { commands: [], words: ${words} } } }`
const wordsOf = async ({ program }: FoldingDevice) => program.wordsOf('public')
const page = (source: string) => rightsFold({ source, topics: ['crm'], imports: cas => seedStandardModules(cas, ['chronolog/reducer']) })

describe('the words of a program', () => {
  it('are read from what it describes', async () => {
    const shop = (words: string) => `import { defineReducer } from 'chronolog/reducer'
      export default defineReducer({ ${words} commands: { add: { run: state => ({ state }) } } })`
    expect(await wordsOf((await page(shop("words: { 'crm.sales': { label: 'Sales', lend: 'never' }, 'crm.boss': {} },"))).device())).toEqual({ 'crm.sales': { label: 'Sales', lend: 'never' }, 'crm.boss': {} })
    expect(await wordsOf((await page(shop(''))).device())).toEqual({})
    expect(await wordsOf((await page('export default { reduce(state) { return { ok: true, state } } }')).device())).toEqual({})
  }, 60_000)

  it.each([
    ['a list', "['crm.sales']"],
    ['a word of the log', '{ bind: {} }'],
    ['how it is lent, misspelt', "{ 'crm.sales': { lend: 'nobody' } }"],
    ['something that nobody knows', "{ 'crm.sales': { lends: 'never' } }"],
    ['a label that is no text', "{ 'crm.sales': { label: 7 } }"],
    ['too many', "Object.fromEntries(Array.from({ length: 65 }, (_, i) => ['crm.w' + i, {}]))"],
  ])('can\'t be read where they are %s, and then no command runs', async (_, words) => {
    const { owner, write, device } = await page(describing(words)), d = device()
    await expect(wordsOf(d)).rejects.toMatchObject({ name: 'ProgramRejectedError' })
    const out = await d.fold(write(owner, 'crm', 'add', {}))
    expect(out).toMatchObject({ status: 'rejected', totalFuel: 0 })
    expect(out.reason).toContain('COMMAND_WORDS_INVALID')
  }, 60_000)
})

it('a program is told who answers for an agent, and by which power somebody has a word', async () => {
  const tells = `export default {
    reduce(state, tx, ctx) { return { ok: true, state: { answers: tx.answers ?? null, write: ctx.via('write'), other: ctx.via('write', { who: '${'e'.repeat(64)}' }), elsewhere: ctx.via('write', { at: 'shop' }) } } },
    query(state) { return state },
  }`
  const { owner, view, write, device } = await page(tells), { engine } = device(), lent = { power: 'f'.repeat(64), head: 'acct:ann' }
  const entry = write(owner, 'crm', 'add', {}), at = entry.head.at!, author = entry.by
  const rules: LogRules = view.rulesAt('/', { position: at, dateMs: at }, { fuel: () => 10_000_000, signedIn: () => { /* nobody sends signals here */ } })
  const standing = (was: Standing): Standing => ({ ...was, agent: true, answers: 'ann' })
  const [out] = await engine.fold([{
    entry,
    rules: { ...rules, admit: (e, topic) => { const was = rules.admit(e, topic); return was === null ? null : standing(was) }, standsAs: e => standing(rules.standsAs(e)), via: (who, word, place) => (who === author && word === 'write' && place === 'topic:crm' ? lent : null) },
  }])
  expect(out).toMatchObject({ status: 'accepted' })
  expect(engine.getTopicState('crm')).toEqual({ answers: 'ann', write: lent, other: null, elsewhere: null })
}, 60_000)
