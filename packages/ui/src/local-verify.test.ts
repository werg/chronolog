import { rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { ownedTempDir } from '../../../tools/lib/owned-temp.js'
import { makeApp, type AppModule } from './app.js'
import { CommandGuard, type Reading } from './guard.js'
import { made, madeText } from './made.fixture.js'
import { verifyAlternativeUi } from './local-verify.js'
import { checkers } from './lean.js'
import { appParts, proofLines, screenPart, summarize } from './proofs.js'
import { Trial } from './testing.js'
import { KNOWN } from './translate.js'

it('sends and says nothing that the app without shortcuts doesn\u2019t say too', async () => {
  const text = await madeText('Board.program'), dir = ownedTempDir('twin-')
  try {
    const [lean, twin] = await Promise.all([true, false].map(async quick => {
      await writeFile(join(dir, `${quick}.mjs`), makeApp(text, 'Board', { quick }).device)
      return await import(/* @vite-ignore */ join(dir, `${quick}.mjs`)) as AppModule
    })) as [AppModule, AppModule]
    const of = { state: { tasks: [{ key: 'a', title: 'Ship it', notes: '', lane: 'todo', by_: 'ann' }] }, me: 'ann', lang: 'en' } as unknown as Reading, remove = ['remove', 'a', 'Ship it'] as const
    expect(new CommandGuard(lean, twin).means(of, remove)?.title).toBe('Remove Ship it')
    // A shortcut that is wrong, wherever it is
    const wrong: AppModule = { ...lean, out: (form, x) => { const is = lean.out(form, x); return form === 'sentence' ? { ...is as object, title: 'Keep it' } : is } }
    expect([new CommandGuard(wrong).means(of, remove)?.title, new CommandGuard(wrong, twin).means(of, remove)]).toEqual(['Keep it', null])
    // And for which language it is in, as a screen reader is told
    const spoken: AppModule = { ...lean, now: x => { const is = lean.now(x); return is === 'en' ? 'de' : is } }
    expect([new CommandGuard(spoken).means(of, remove)?.lang, new CommandGuard(spoken, twin).means(of, remove)]).toEqual(['de', null])
    // The same for why something can't be sent
    const hers = { ...of, me: 'bea' }, lies: AppModule = { ...lean, out: (form, x) => (form === 'text' ? 'Pay first' : lean.out(form, x)) }
    expect([new CommandGuard(lean, twin), new CommandGuard(lies), new CommandGuard(lies, twin)].map(g => g.why(hers, remove))).toMatchObject([{ text: 'Only whoever wrote a card can remove it', lang: 'en' }, { text: 'Pay first' }, null])
    // So nothing that somebody does there is sent
    const [usual, held] = [await Trial.of(lean, of, twin), await Trial.of(wrong, of, twin)], moves = (t: Trial) => t.did('DragArea', 'onMove', ['moves', 'a', 'done'])
    expect(await moves(usual)).toMatchObject({ kind: 'send', command: ['move', 'a', 'Ship it', 'done'] }); expect(await moves(held)).toMatchObject({ kind: 'refused' })
    usual.close(); held.close()
  } finally { await rm(dir, { recursive: true }) }
}, 60_000)

it('takes an app only as the very release that the proofs are in', async () => {
  const [release, spec, both] = await Promise.all([made('Board.release'), made('Board.spec.json'), checkers()]), other = new Uint8Array(release)
  other[other.length - 1]! ^= 1
  await expect(verifyAlternativeUi({ module: 'Board', release: other, specs: [spec], checkers: both })).rejects.toThrow()
}, 60_000)

it('says of what runs what is proved and by what, and leaves the rest to be trusted', () => {
  const ids = (parts: Parameters<typeof summarize>[0]) => summarize(parts).trusted.map(t => t.relied.id)
  const board = { module: 'Board', release: 'ab'.repeat(32), theorems: ['Board.keeps'], here: true }, best = [...appParts(board, true), screenPart(true)]
  expect(ids(best)).toEqual(['delivery', 'device', 'checker:lean', 'translator:lean-js', 'guard:numbers', 'checker:antt', 'screen'])
  expect(summarize(best).closed.map(c => [c.relied.id, c.by.name])).toEqual([['guard', 'The guard']])
  // Each thing that is missing is said
  expect(ids([...appParts({ ...board, here: false }, false), screenPart(false)])).toEqual(expect.arrayContaining(['app:word', 'translator:shortcuts', 'components']))
  const unchecked = [...appParts({ ...board, theorems: [] }, true), screenPart(true)], lines = proofLines(summarize(unchecked))
  expect(ids(unchecked)).toContain('app:unchecked'); expect(ids(unchecked)).not.toContain('checker:lean')
  expect(lines.proved).toEqual([expect.stringMatching(/^The guard: .*proved of the very bytes that run, Passes\)$/u)])
  expect(lines.trusted).toContain('The app itself: this device has seen no proof of it')
})

it('knows the functions of Lean that count and look into texts', () => {
  for (const name of ['String.toNat?', 'String.contains', 'String.length', 'String.startsWith', 'String.endsWith']) expect(KNOWN.includes(name), name).toBe(true)
})
