import { openRules } from './log-rules.fixture.js'
import { describe, expect, it } from 'vitest'
import { DomainFoldEngine, ProgramRejectedError, type DomainFoldContext, type DomainProgram, type FoldRow } from './domain-fold.js'
import { TopicTree, type BatchDomainProgram, type TreeState } from './topic-tree.js'
import { entryBy } from './entry.fixture.js'
import type { LogEntry } from './log-entry.js'

const LOG = 'a1'.repeat(32), seed = new Uint8Array(32).fill(7)
type Asked = { readonly arguments: { readonly below: readonly { readonly index: number; readonly topic: string; readonly command: string; readonly result?: unknown }[]; readonly sent?: readonly { readonly from: string; readonly topic: string }[] } }
type Says = Partial<Record<'admit' | 'settle', (state: Record<string, unknown>, asked: Asked['arguments'], ctx: DomainFoldContext) => { readonly state?: unknown; readonly result?: unknown }>>

/** A program above: what it answers to each phase, and a count of its own commands. */
const above = (hash: string, calls: string[], says: Says): DomainProgram => ({
  hash, parallel: true, phases: (['admit', 'settle'] as const).filter(p => says[p] !== undefined),
  reduce(state, command, input, ctx) {
    calls.push(`${ctx.topic}:${command}`)
    const was = state as Record<string, unknown>
    if (command !== 'admit' && command !== 'settle') return { state: { ...was, own: ((was['own'] as number | undefined) ?? 0) + 1 } }
    const { state: next, result } = says[command]!(was, (input as Asked).arguments, ctx)
    return { state: next ?? was, ...(next === undefined ? { keep: true } : {}), ...(result === undefined ? {} : { result }) }
  },
})
const WORK = 'b0'.repeat(32), TOP = 'b1'.repeat(32), MID = 'b2'.repeat(32)
function device(programs: { top?: Says; mid?: Says }, parallel = true) {
  const calls: string[] = [], heard: unknown[] = []
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG })
  e.registerProgram({
    hash: WORK, parallel, takesFrom: ['top/mid/a', 'free'],
    reduce(state, command, _, ctx) {
      calls.push(`${ctx.topic}:${command}`); heard.push(ctx.above)
      if (command === 'fail') throw new ProgramRejectedError('no')
      const n = ((state as { n?: number }).n ?? 0) + 1
      return { state: { n }, result: { n }, ...(command === 'send' ? { applies: [{ topic: 'top/mid/b', commands: [{ command: 'add', arguments: {} }] }] } : command === 'no' ? { applies: [{ topic: 'top', commands: [{ command: 'add', arguments: {} }] }] } : {}) }
    },
  })
  if (programs.top !== undefined) { e.registerProgram(above(TOP, calls, programs.top)); e.bindInitial('top', TOP, {}) }
  if (programs.mid !== undefined) { e.registerProgram(above(MID, calls, programs.mid)); e.bindInitial('top/mid', MID, {}) }
  for (const topic of ['top/mid/a', 'top/mid/b', 'free']) e.bindInitial(topic, WORK, {})
  let at = 1_000
  const says = (...of: [topic: string, command: string][]): LogEntry => entryBy(seed, at++, { log: LOG, commands: of.map(([topic, command]) => ({ topic, command, input: {} })) })
  const fold = async (...entries: LogEntry[]) => (await e.fold(entries.map((entry): FoldRow => ({ entry, rules: openRules() })))).map(o => o.reason ?? o.status)
  return { e, calls, heard, says, fold }
}
const counts: Says = {
  admit: (s, { below }) => ({ state: { ...s, asked: ((s['asked'] as number | undefined) ?? 0) + below.length } }),
  settle: (s, { below }) => ({ state: { ...s, settled: [...(s['settled'] as unknown[] | undefined) ?? [], ...below.map(b => b.result)] } }),
}

describe('what stands above a topic has a say in what is written to it', () => {
  it('admits from the top down, runs, and settles from the bottom up', async () => {
    const d = device({ top: counts, mid: counts })
    expect(await d.fold(d.says(['top/mid/a', 'add']))).toEqual(['accepted'])
    expect(d.calls).toEqual(['top:admit', 'top/mid:admit', 'top/mid/a:add', 'top/mid:settle', 'top:settle'])
    for (const topic of ['top', 'top/mid']) expect(d.e.getTopicState(topic)).toEqual({ asked: 1, settled: [{ n: 1 }] })
  })
  it('tells the work what each of them gave, the highest first', async () => {
    const d = device({ top: { admit: () => ({ result: { given: 'top says' } }) }, mid: { admit: () => ({ result: { given: { limit: 3 } } }) } })
    expect(await d.fold(d.says(['top/mid/a', 'add'], ['free', 'add']))).toEqual(['accepted', 'accepted'])
    expect(d.heard).toEqual([[{ topic: 'top', given: 'top says' }, { topic: 'top/mid', given: { limit: 3 } }], []])
  })
  it('a refused admission stops everything of the entry, and asks nobody further down', async () => {
    const d = device({ top: { admit: s => ({ state: { ...s, tried: 1 }, result: { refuse: 'closed' } }) }, mid: counts })
    expect(await d.fold(d.says(['top/mid/a', 'add'], ['free', 'add']))).toEqual(['NOT_ADMITTED:top: closed', 'NOT_ADMITTED:top: closed'])
    expect(d.calls).toEqual(['top:admit'])
    expect([d.e.getTopicState('top'), d.e.getTopicState('top/mid'), d.e.getTopicState('free')]).toEqual([{ tried: 1 }, {}, {}])
  })
  it('what an admission wrote stays where the work fails or is not settled; the work and the settlement do not', async () => {
    const failing = device({ top: counts })
    expect((await failing.fold(failing.says(['free', 'add'], ['top/mid/a', 'fail']))).some(o => o === 'accepted')).toBe(false)
    expect([failing.e.getTopicState('top'), failing.e.getTopicState('free')]).toEqual([{ asked: 1 }, {}])
    const refusing = device({ top: { ...counts, settle: () => ({ state: { settled: 'never' }, result: { refuse: 'over the limit' } }) } })
    expect(await refusing.fold(refusing.says(['top/mid/a', 'add']))).toEqual(['NOT_SETTLED:top: over the limit'])
    expect([refusing.e.getTopicState('top'), refusing.e.getTopicState('top/mid/a')]).toEqual([{ asked: 1 }, {}])
  })
  it('nobody but the fold asks: neither an entry nor another topic', async () => {
    const d = device({ top: counts })
    expect(await d.fold(d.says(['top', 'admit']), d.says(['top', 'settle']))).toEqual(['PHASE_ONLY_BY_FOLD:top', 'PHASE_ONLY_BY_FOLD:top'])
    expect([d.calls, d.e.getTopicState('top')]).toEqual([[], {}])
    expect(await d.fold(d.says(['top', 'add']))).toEqual(['accepted'])
    expect(d.e.getTopicState('top')).toEqual({ own: 1 })
  })
  it('what one topic sends another is settled above both, and comes from nowhere that was not asked', async () => {
    const seen: unknown[] = [], d = device({ top: { settle: (s, { sent }) => { seen.push(sent?.map(m => [m.from, m.topic])); return { state: s } } } })
    expect(await d.fold(d.says(['top/mid/a', 'send']))).toEqual(['accepted'])
    expect(seen).toEqual([[['top/mid/a', 'top/mid/b']]])
    expect(await d.fold(d.says(['free', 'send']))).toEqual(['APPLY_NOT_ADMITTED:top/mid/b: top was not asked'])
    expect([d.e.getTopicState('top/mid/b'), d.e.getTopicState('free')]).toEqual([{ n: 1 }, {}])
  })
  it('comes out the same one after another and side by side', async () => {
    const { says } = device({}), entries = Array.from({ length: 12 }, (_, i) => says([['top/mid/a', 'top/mid/b', 'free'][i % 3]!, i % 5 === 4 ? 'fail' : 'add']))
    const run = async (parallel: boolean, together: boolean) => {
      const d = device({ top: counts, mid: { admit: (s, _a, { effectiveTimeMs }) => ({ state: { ...s, last: effectiveTimeMs }, result: effectiveTimeMs % 4 === 0 ? { refuse: 'third' } : { given: 1 } }) } }, parallel)
      const out: string[] = []
      if (together) out.push(...await d.fold(...entries)); else for (const entry of entries) out.push(...await d.fold(entry))
      return { out, state: d.e.exportState() }
    }
    const apart = await run(true, false)
    expect(new Set(apart.out.map(o => o.split(':')[0])).size).toBeGreaterThan(2)
    for (const parallel of [true, false]) expect(await run(parallel, true)).toEqual(apart)
  })
  it('rolls back an accepted batch command when settle above refuses the fact', async () => {
    const calls: string[] = []
    const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG })
    const BATCH = 'b3'.repeat(32)
    const mutated: TreeState = { root: new Uint8Array(32).fill(9), top: {} }
    const batchProg: BatchDomainProgram = {
      hash: BATCH,
      bound: () => [{ fuel: 10, uses: [{ name: 'top/batch', how: 'write' }], signers: [] }],
      async run(_commands, _topics, _sinceMs, done) {
        done({ code: 'accepted', stage: '', fuel: 10, answer: new Uint8Array(0), states: [['top/batch', mutated]], adds: [] })
      },
      async merge(_topic, state) { return state },
    }
    e.registerProgram(above(TOP, calls, {
      ...counts,
      settle: () => ({ state: { settled: 'never' }, result: { refuse: 'settle denied' } }),
    }))
    e.bindInitial('top', TOP, {})
    e.registerProgram(batchProg)
    e.bindInitial('top/batch', BATCH, new TopicTree(null))
    const fact = entryBy(seed, 2_000, { log: LOG, commands: [{ topic: 'top/batch', command: 'run', input: new Uint8Array([1, 2, 3]) }] })
    const outcomes = await e.fold([{ entry: fact, rules: openRules() }])
    expect(outcomes.map(o => o.reason ?? o.status)).toEqual(['NOT_SETTLED:top: settle denied'])
    expect(e.getTopicState('top')).toEqual({ asked: 1 })
    expect(e.getTopicState('top/batch')).toEqual(new TopicTree(null))
  })
})
