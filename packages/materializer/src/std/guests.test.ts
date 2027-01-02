import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import type { WhoMay } from '@chronolog/kernel'
import { mayAll } from '../who-may.fixture.js'
import { oneProgram, type ProgramAnswer } from './one-program.fixture.js'

// The log of these tests lets guests write, and gives this one every word that its programs ask for but `bind`. The programs keep it out all the same,
// where what somebody says counts for others, until their config says `guests: true`.
const BINDER = 'a'.repeat(64), WRITER = 'b'.repeat(64), HOLDER = 'c'.repeat(64), GUEST = 'd'.repeat(64)
const WORD = 'app.keeper'
const may = { [BINDER]: ['bind', 'write'], [WRITER]: ['write'], [HOLDER]: ['write', 'moderate', WORD], [GUEST]: ['write', 'moderate', WORD] }
const as = { guest: true }, open = { guests: true }

/** A program that got as far as its tables has let the author in. */
const letIn = (answer: Promise<ProgramAnswer>) => expect(answer).rejects.toThrow('NO_DATABASE')
const BRANCHES = { defaultBranch: 'main', routes: {}, branches: { main: { name: 'main', revision: 0, current: null, history: [] } } }
/** The same, where the holder and the guest may `bind` at the branch `main`, and nowhere else. */
const all = mayAll(may), atMain: WhoMay = { ...all, can: (who, word, at) => word === 'bind' && (who === HOLDER || who === GUEST) ? at === 'branch:main' : all.can(who, word, at) }

describe('who may, where a program lists them itself', () => {
  it('publications: a branch is for whoever may bind, where the program runs or at the branch', async () => {
    const program = await oneProgram('chronolog/publications', 'signedReleases', atMain)
    const rollback = (who: string, more = {}, branch = 'main') => program.reduce(who, 'rollback', { action: 'rollback', branch, revision: 1 }, { state: BRANCHES, ...more })
    const passed = { ok: false, code: 'publication_not_found' }
    try {
      for (const who of [BINDER, HOLDER]) expect(await rollback(who)).toMatchObject(passed)
      expect(await rollback(WRITER)).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:bind@branch:main', lacks: { word: 'bind', at: 'branch:main' } })
      expect(await rollback(HOLDER, {}, 'next')).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:bind@branch:next' })
      expect(await rollback(GUEST, as)).toMatchObject({ ok: false, code: 'guests' })
      expect(await rollback(GUEST, { ...as, config: open })).toMatchObject(passed)
      // Who writes a branch may change what it is called, and makes none
      const configure = (who: string, more: Record<string, JsonValue>, branch = 'main') => program.reduce(who, 'configureBranch', { action: 'configureBranch', branch, ...more }, { state: BRANCHES })
      expect(await configure(HOLDER, { label: 'Ours' })).toMatchObject({ ok: true, state: { branches: { main: { label: 'Ours' } } } })
      expect(await configure(HOLDER, { label: 'Ours' }, 'next')).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:bind@topic:t' })
      expect(await configure(WRITER, { label: 'Mine' })).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:bind@topic:t' })
      expect(await configure(BINDER, { label: 'Next' }, 'next')).toMatchObject({ ok: true })
      // Who writes or reads it is for the log's powers to say, and no setting of it
      for (const more of [{ policy: { write: { mode: 'bind' } } }, { write: { mode: 'bind' } }, { read: { mode: 'all' } }, { label: 1 }, { description: 'x'.repeat(513) }] as const) {
        for (const who of [BINDER, HOLDER]) expect(await configure(who, more)).toMatchObject({ ok: false, code: 'invalid_branch_settings' })
      }
    } finally { program.dispose() }
  })

  it('source: a push goes by who may bind at its branch, or by the word of it', async () => {
    const program = await oneProgram('chronolog/source', 'sourceRepo', atMain)
    const push = (who: string, ref: string, more = {}) => program.reduce(who, 'push', { action: 'push', ref, newSha: '1'.repeat(40), commits: [] }, more)
    const main = 'refs/heads/main', kept = { protectedBranches: { main: WORD } }
    try {
      // Where nothing says otherwise everybody pushes who writes here
      await letIn(push(WRITER, main))
      await letIn(push(GUEST, main, as))
      await letIn(push(HOLDER, main, { config: kept }))
      await letIn(push(BINDER, main, { config: kept }))
      expect(await push(WRITER, main, { config: kept })).toMatchObject({ ok: false, code: `AUTHORITY_ASK:${WORD}@branch:main` })
      expect(await push(GUEST, main, { ...as, config: kept })).toMatchObject({ ok: false, code: 'branch_protected' })
      await letIn(push(GUEST, main, { ...as, config: { ...kept, ...open } }))
      // `allowPublicPush` takes no word off a branch that the config itself names
      expect(await push(WRITER, main, { config: { ...kept, allowPublicPush: true } })).toMatchObject({ ok: false, code: `AUTHORITY_ASK:${WORD}@branch:main` })
      // One that is released is for whoever may bind there
      const topics = { $publications: BRANCHES }
      await letIn(push(HOLDER, main, { topics }))
      await letIn(push(WRITER, 'refs/heads/next', { topics }))
      expect(await push(WRITER, main, { topics })).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:bind@branch:main', lacks: { word: 'bind', at: 'branch:main' } })
      await letIn(push(WRITER, main, { topics, config: { allowPublicPush: true } }))
      expect(await push(GUEST, main, { ...as, topics })).toMatchObject({ ok: false, code: 'guests' })
      await letIn(push(GUEST, main, { ...as, topics, config: open }))
      // Releases and the mirror are for whoever may bind, unless the config opens the repository
      for (const [who, more] of [[WRITER, {}], [GUEST, as]] as const) {
        expect(await push(who, 'refs/releases/one', more)).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:bind@topic:t' })
        await letIn(push(who, 'refs/releases/one', { ...more, config: { allowPublicPush: true } }))
        expect(await program.reduce(who, 'setMirror', { action: 'setMirror' }, more)).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:bind@topic:t' })
        await letIn(program.reduce(who, 'setMirror', { action: 'setMirror' }, { ...more, config: { allowPublicPush: true } }))
      }
    } finally { program.dispose() }
  })

  it('release-channel: who builds and audits is a member', async () => {
    const program = await oneProgram('chronolog/release-channel', 'releaseChannel', may), commitSha = '1'.repeat(40)
    try {
      const { state } = await program.reduce(BINDER, 'stage', { entries: [{ key: 'std/notes', version: '1.0.0', commitSha }] })
      const { candidateId } = await program.query({ kind: 'candidate', commitSha }, state) as { candidateId: string }
      const audit = (who: string, more = {}) => program.reduce(who, 'recordAudit', { candidateId, commitSha, verdict: 'pass' }, { state: state!, ...more })
      expect(await audit(WRITER)).toMatchObject({ ok: true })
      expect(await audit(GUEST, as)).toMatchObject({ ok: false, code: 'release:guests' })
      expect(await audit(GUEST, { ...as, config: open })).toMatchObject({ ok: true })
      expect(await program.reduce(WRITER, 'configure', { quorumThreshold: 1 })).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:bind@topic:t' })
    } finally { program.dispose() }
  })

  it('private-state and effects: whom the config names by a word', async () => {
    const notes = await oneProgram('chronolog/private-state', 'default', may), effects = await oneProgram('chronolog/effects', 'default', may)
    const add = (who: string, config: JsonValue, more = {}) => notes.reduce(who, 'add', { notes: [] }, { config, ...more })
    const rules = { format: 'chronolog-effect-program/v1', source: { topic: 'outbox', query: 'one' }, word: WORD, destinations: ['mail'] }
    const release = (who: string, config: JsonValue, more = {}) =>
      effects.reduce(who, 'release', { command: 'release', arguments: { effectId: '1'.repeat(64), payloadDigest: '2'.repeat(64), destination: 'elsewhere' } }, { config, ...more })
    try {
      // `input` and `effect_destination_denied` come after the question who it is
      expect(await add(HOLDER, { adds: WORD })).toMatchObject({ ok: false, code: 'private-state:input' })
      expect(await add(WRITER, { adds: WORD })).toMatchObject({ ok: false, code: `AUTHORITY_ASK:${WORD}@topic:t` })
      expect(await add(BINDER, {})).toMatchObject({ ok: false, code: 'private-state:not_allowed' })
      expect(await add(GUEST, { adds: WORD }, as)).toMatchObject({ ok: false, code: 'private-state:not_allowed' })
      expect(await add(GUEST, { adds: WORD, ...open }, as)).toMatchObject({ ok: false, code: 'private-state:input' })
      expect(await release(HOLDER, rules)).toMatchObject({ ok: false, code: 'effect_destination_denied' })
      expect(await release(WRITER, rules)).toMatchObject({ ok: false, code: `AUTHORITY_ASK:${WORD}@topic:t` })
      expect(await release(GUEST, rules, as)).toMatchObject({ ok: false, code: 'effect_word_required' })
      expect(await release(GUEST, { ...rules, ...open }, as)).toMatchObject({ ok: false, code: 'effect_destination_denied' })
    } finally { notes.dispose(); effects.dispose() }
  })

  it('quotas: moderators are those with `moderate`, or with the word that the app names', async () => {
    const program = await oneProgram(`
      import { moderateItem } from 'chronolog/quotas';
      export default { reduce(state, tx, ctx) {
        const out = moderateItem({}, 'post', true, tx, ctx, '', ctx.config ?? {});
        return out.ok ? { ok: true, state: out.hidden } : out;
      } };`, 'default', may)
    const hide = (who: string, config?: JsonValue, more = {}) => program.reduce(who, 'hide', null, { ...(config === undefined ? {} : { config }), ...more })
    try {
      for (const who of [BINDER, HOLDER]) expect(await hide(who)).toMatchObject({ ok: true })
      expect(await hide(WRITER)).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:moderate@topic:t' })
      expect(await hide(HOLDER, { moderator: WORD })).toMatchObject({ ok: true })
      expect(await hide(WRITER, { moderator: WORD })).toMatchObject({ ok: false, code: `AUTHORITY_ASK:${WORD}@topic:t` })
      expect(await hide(HOLDER, { moderator: null })).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:bind@topic:t' })
      expect(await hide(GUEST, undefined, as)).toMatchObject({ ok: false, code: 'moderator_required' })
      expect(await hide(GUEST, open, as)).toMatchObject({ ok: true })
    } finally { program.dispose() }
  })
})

it('a drive that is part of something larger asks for its rights there', async () => {
  // Whoever may bind the whole page, and holds the word there: neither counts at the topic itself
  const table = mayAll({ [BINDER]: ['bind', 'write'], [HOLDER]: ['write', WORD], [WRITER]: ['write'] })
  const onPage: WhoMay = { ...table, can: (who, word, at) => { const held = table.can(who, word, at); return word === 'write' || held === null ? held : held && at === 'page' } }
  const program = await oneProgram('chronolog/vfs', 'default', onPage)
  const make = (who: string, policy: Record<string, JsonValue>) =>
    program.reduce(who, 'mkdir', { command: 'mkdir', arguments: { path: '/system' } }, { config: { policy: { adminPaths: ['/system'], ...policy } } })
  try {
    for (const [who, other, policy] of [[BINDER, HOLDER, {}], [HOLDER, BINDER, { word: WORD }]] as const) {
      expect(await make(who, policy)).toMatchObject({ ok: false, code: 'vfs:admin_only' })
      expect(await make(who, { ...policy, at: '/' })).toMatchObject({ ok: true })
      // The word takes the place of `bind`
      expect(await make(other, { ...policy, at: '/' })).toMatchObject({ ok: false, code: 'vfs:admin_only' })
    }
    expect(await make(WRITER, { word: WORD, at: '/' })).toMatchObject({ ok: false, code: 'vfs:admin_only' })
  } finally { program.dispose() }
})

it('with `policy.word`, that word and not `bind` is what publications, the release channel and source ask for', async () => {
  const config = { policy: { word: WORD } }, refused = { ok: false, code: `AUTHORITY_ASK:${WORD}@topic:t` }
  const publications = await oneProgram('chronolog/publications', 'signedReleases', may)
  const releases = await oneProgram('chronolog/release-channel', 'releaseChannel', may)
  const source = await oneProgram('chronolog/source', 'sourceRepo', may)
  try {
    const make = (who: string) => publications.asked(who, 'configureBranch', { action: 'configureBranch', branch: 'next' }, { state: BRANCHES, config })
    const choose = (who: string) => publications.asked(who, 'setDefaultBranch', { action: 'setDefaultBranch', branch: 'main' }, { state: BRANCHES, config })
    for (const act of [make, choose]) {
      expect(await act(BINDER)).toMatchObject(refused)
      expect(await act(HOLDER)).toMatchObject({ ok: true })
    }

    const stage = (who: string) => releases.asked(who, 'stage', { entries: [{ key: 'std/notes', version: '1.0.0', commitSha: '1'.repeat(40) }] }, { config })
    const configure = (who: string) => releases.asked(who, 'configure', { quorumThreshold: 1 }, { config })
    for (const act of [stage, configure]) {
      expect(await act(BINDER)).toMatchObject(refused)
      expect(await act(HOLDER)).toMatchObject({ ok: true })
    }

    const push = (who: string, ref: string, more: Record<string, JsonValue> = {}) =>
      source.asked(who, 'push', { action: 'push', ref, newSha: '1'.repeat(40), commits: [] }, { config: { ...config, ...more } })
    const mirror = (who: string) => source.asked(who, 'setMirror', { action: 'setMirror' }, { config })
    const choice = (who: string) => source.asked(who, 'setDefaultBranch', { action: 'setDefaultBranch', branch: 'main' }, { config })
    for (const act of [(who: string) => push(who, 'refs/releases/one'), mirror, choice]) {
      expect(await act(BINDER)).toMatchObject(refused)
      await letIn(act(HOLDER))
    }
    // A protected branch is for its own word, and for the one that stands above it
    const kept = { protectedBranches: { main: 'govern' } }
    expect(await push(BINDER, 'refs/heads/main', kept)).toMatchObject({ ok: false, code: 'AUTHORITY_ASK:govern@branch:main' })
    await letIn(push(HOLDER, 'refs/heads/main', kept))
  } finally { publications.dispose(); releases.dispose(); source.dispose() }
})
