import { openRules } from './log-rules.fixture.js'
import { describe, expect, it } from 'vitest'
import { ACK_OUTBOX } from './outbox.js'
import { type DomainFoldContext, DomainFoldEngine, type DomainProgram, ProgramRejectedError } from './domain-fold.js'
import { entryBy } from './entry.fixture.js'
import type { LogEntry } from './log-entry.js'
import type { ByPower, LogRules, ProgramWords, Standing, WhoMay } from './log-rules.js'
import { SET_REDUCER, type ReducerAsked } from './own-topics.js'

/** Words that a program declares, which its binding has to say too, and by which power an author goes (docs/POWERS.md §4). */
const LOG = 'c'.repeat(64), WORK = '5'.repeat(64), TAKES = '6'.repeat(64), TOP = '7'.repeat(64), ann = new Uint8Array(32).fill(43)
const SALES: ProgramWords = { 'crm.sales': { label: 'Sales', lend: 'never' } }

let clock = 1_000
const does = (...of: [topic: string, command: string][]): LogEntry => entryBy(ann, ++clock, { log: LOG, commands: of.map(([topic, command]) => ({ topic, command, input: {} })) })
/** What the log is told of each topic's program: of those left out, nothing. */
const told = (bound: Readonly<Record<string, readonly [hash: string, words: ProgramWords]>>, more: Partial<LogRules> = {}): LogRules =>
  openRules({ declares: topic => { const of = bound[topic]; return of === undefined ? null : { programHash: of[0], words: of[1] } }, ...more })

/** `t` and `a` run one program, `b` another that takes what `a` sends, and `top` one that is asked about what stands below it. */
function engine(words: { work?: ProgramWords; takes?: ProgramWords; top?: ProgramWords } = {}, needs: readonly string[] = []) {
  const ran: string[] = [], seen: DomainFoldContext[] = []
  const program = (hash: string, its: ProgramWords | undefined, more: Partial<DomainProgram> = {}): DomainProgram => ({
    hash, needsOf: () => needs, ...(its === undefined ? {} : { wordsOf: () => its }),
    reduce: (state, command, _, ctx) => {
      ran.push(`${ctx.topic}:${command}`); seen.push(ctx)
      return { state, ...(command === 'send' ? { applies: [{ topic: 'b', commands: [{ command: 'add', arguments: {} }] }] } : {}) }
    }, ...more,
  })
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG })
  e.registerProgram(program(WORK, words.work))
  e.registerProgram(program(TAKES, words.takes, { takesFrom: ['a'] }))
  e.registerProgram(program(TOP, words.top, { phases: ['admit'] }))
  for (const t of ['t', 'a', 'top/x']) e.bindInitial(t, WORK, [])
  e.bindInitial('b', TAKES, [])
  e.bindInitial('top', TOP, [])
  return { ran, seen, fold: (entry: LogEntry, rules: LogRules) => e.fold([{ entry, rules }]) }
}

describe('the words that a program declares', () => {
  it.each<[string, ProgramWords]>([
    ['nothing', {}],
    ['another label', { 'crm.sales': { label: 'Selling', lend: 'never' } }],
    ['that it may be lent', { 'crm.sales': { label: 'Sales' } }],
    ['a word more', { ...SALES, 'crm.boss': {} }],
  ])('refuse every command where the binding says %s', async (_, bound) => {
    const { ran, fold } = engine({ work: SALES })
    for (const command of ['add', 'other']) {
      expect(await fold(does(['t', command]), told({ t: [WORK, bound] }))).toMatchObject([{ status: 'rejected', reason: 'COMMAND_WORDS_NOT_AS_BOUND:t', totalFuel: 0 }])
    }
    expect(ran).toEqual([])
    expect(await fold(does(['t', 'add']), told({ t: [WORK, SALES] }))).toMatchObject([{ status: 'accepted' }])
  })

  it('are compared for each topic: one program under two bindings answers in the one that is right', async () => {
    const { ran, fold } = engine({ work: SALES }), rules = told({ t: [WORK, SALES], a: [WORK, {}] })
    expect(await fold(does(['a', 'add']), rules)).toMatchObject([{ reason: 'COMMAND_WORDS_NOT_AS_BOUND:a' }])
    expect(await fold(does(['t', 'add']), rules)).toMatchObject([{ status: 'accepted' }])
    expect(ran).toEqual(['t:add'])
  })

  it('may be fewer than those of a binding that has gone on to another program, and lent no further than it says', async () => {
    const { fold } = engine({ work: SALES }), now = '9'.repeat(64)
    expect(await fold(does(['t', 'add']), told({ t: [now, { 'crm.sales': { label: 'Selling', lend: 'never' }, 'crm.boss': {} }] }))).toMatchObject([{ status: 'accepted' }])
    expect(await fold(does(['t', 'add']), told({ t: [now, { 'crm.sales': { label: 'Sales' } }] }))).toMatchObject([{ reason: 'COMMAND_WORDS_NOT_AS_BOUND:t' }])
    expect(await fold(does(['t', 'add']), told({}))).toMatchObject([{ reason: 'COMMAND_WORDS_NOT_AS_BOUND:t' }])
  })

  it('count where a topic gets what another sends it, and where one is asked about those below it', async () => {
    const sent = engine({ takes: SALES })
    expect(await sent.fold(does(['a', 'send']), told({ b: [TAKES, {}] }))).toMatchObject([{ status: 'rejected', reason: 'COMMAND_WORDS_NOT_AS_BOUND:b' }])
    expect(sent.ran).toEqual(['a:send'])
    const above = engine({ top: SALES })
    const [out] = await above.fold(does(['top/x', 'add']), told({ top: [TOP, {}] }))
    expect(out!.status).toBe('rejected')
    expect(out!.reason).toContain('COMMAND_WORDS_NOT_AS_BOUND:top')
    expect(above.ran).toEqual([])
  })

  it('aren\'t asked for where the fold clears an outbox, nor where nobody has read the rules', async () => {
    const { fold } = engine({ work: SALES })
    const ack = entryBy(ann, ++clock, { log: LOG, commands: [{ topic: 't', command: ACK_OUTBOX, input: { items: [] } }] })
    expect((await fold(ack, told({})))[0]!.reason ?? '').not.toContain('COMMAND_WORDS_NOT_AS_BOUND')
    expect(await fold(does(['t', 'add']), openRules())).toMatchObject([{ status: 'accepted' }])
  })

  it('refuse under their own code where they can\'t be read', async () => {
    const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG })
    e.registerProgram({ hash: WORK, reduce: state => ({ state }), wordsOf: () => { throw new ProgramRejectedError('COMMAND_WORDS_INVALID', 'sales') } })
    e.bindInitial('t', WORK, [])
    expect(await e.fold([{ entry: does(['t', 'add']), rules: told({}) }])).toMatchObject([{ status: 'rejected', reason: 'COMMAND_WORDS_INVALID: sales', totalFuel: 0 }])
  })
})

describe('by which power', () => {
  const LENT: ByPower = { power: 'f'.repeat(64), head: 'acct:ann' }

  it('an author has what a command needs is found once, and the program is told the same', async () => {
    const asked: string[] = [], { seen, fold } = engine({}, ['bind'])
    const rules = openRules({ via: (_, word, at) => { asked.push(`${word}@${at}`); return word === 'bind' ? LENT : null } }), entry = does(['t', 'add'])
    expect(await fold(entry, rules)).toMatchObject([{ status: 'accepted' }])
    const { whoMay, authorHex } = seen[0]!
    expect([whoMay.via(authorHex, 'bind', 'topic:t'), whoMay.via(authorHex, 'write', 'topic:t'), whoMay.via(authorHex, 'write', 'topic:t')]).toEqual([LENT, null, null])
    expect(asked).toEqual(['bind@topic:t', 'write@topic:t'])
  })

  it('goes by the powers that the entry names, and nobody else\'s rights do', async () => {
    const may: Pick<WhoMay, 'can' | 'words' | 'via' | 'only'> = { only: () => [], can: (_, word) => word === 'write', words: () => ['write'], via: (_, word) => (word === 'write' ? LENT : null) }
    const standing: Standing = { may, agent: true, account: 'bot', answers: 'ann' }, other = 'e'.repeat(64)
    const rules = openRules({ admit: () => standing, standsAs: () => standing, via: () => ({ power: '0'.repeat(64), head: null }) })
    // The author may `bind`, and not by what this entry names
    expect(await engine({}, ['bind']).fold(does(['t', 'add']), rules)).toMatchObject([{ reason: 'AUTHORITY_ASK:bind@topic:t', lacks: { word: 'bind', at: 'topic:t' } }])
    const { seen, fold } = engine()
    expect(await fold(does(['t', 'add']), rules)).toMatchObject([{ status: 'accepted' }])
    const { whoMay, authorHex, answers } = seen[0]!
    expect([answers, whoMay.can(authorHex, 'bind', 'topic:t'), whoMay.via(authorHex, 'write', 'topic:t'), whoMay.can(other, 'bind', 'topic:t')]).toEqual(['ann', false, LENT, true])
  })

  it('nobody introduces a topic beyond the powers that the entry names', async () => {
    const asked: boolean[] = []
    const e = new DomainFoldEngine({
      domain: 'app', label: 'public', logId: LOG,
      introducer: {
        decide: ({ rules, author, account, topic }: ReducerAsked) => { const { holds, binds } = rules.introduces!(author, account, topic); asked.push(holds, binds); return { refused: 'NO' } },
        program: () => { throw new Error('unused') },
      },
    })
    const may: Pick<WhoMay, 'can' | 'words' | 'via' | 'only'> = { only: () => [], can: (_, word) => word === 'introduce', words: () => ['introduce'], via: () => null }
    const introduces: NonNullable<LogRules['introduces']> = () => ({ holds: true, binds: true, owner: 'ann' }) as ReturnType<NonNullable<LogRules['introduces']>>
    const entry = (): LogEntry => entryBy(ann, ++clock, { log: LOG, commands: [{ topic: 'duel', command: SET_REDUCER, input: {} }] })
    await e.fold([{ entry: entry(), rules: openRules({ introduces }) }, { entry: entry(), rules: openRules({ introduces, admit: () => ({ may }), standsAs: () => ({ may }) }) }])
    expect(asked).toEqual([true, true, true, false])
  })
})
