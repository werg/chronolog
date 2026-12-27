/** What a law asks of a topic holds as long as the topic runs, and is about all that decides what its program does. */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { casRef } from '@chronolog/records'
import { expect, it, onTestFinished } from 'vitest'
import { admitAs } from './index.js'
import { committeePolicy, createLog, createLogIdentity, lawId, LogApplicationSession, LogService, signLawClaim, signLawRefutation } from './log-service.js'

const digest = (label: string): string => bytesToHex(sha256Sync(utf8(label)))
const law = lawId({ checker: digest('checker'), asks: ['keeps(', ')'], shell: null, of: 'answer' })

/** A log whose one checker is `checker`, with what it takes to show a program and to convict it. */
async function log() {
  const owner = createLogIdentity(), checker = createLogIdentity(), service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(service, { creator: owner, finality: committeePolicy([owner.publicKeyHex], 1, { quietMs: 0, intervalMs: 0 }), initialAuthority: admitAs(checker.id, 'writer') })
  const [mine, theirs] = await Promise.all([owner, checker].map(async identity => {
    const app = await LogApplicationSession.open({ genesis, host: service, identity, store: new MemoryBytesStore(), checkpoints: { trust: 'none', publishEvery: 0 } })
    onTestFinished(() => app.close())
    return app
  })) as [LogApplicationSession, LogApplicationSession]
  const sync = async () => { await mine.sync(); await theirs.sync(); await mine.sync() }
  await mine.session.setLawPolicy({ liars: 0, checkers: [checker.publicKeyHex] }); await sync()
  const put = async (code: string) => { const hash = await mine.cas.put(utf8(code), [], 'public'); await mine.session.publishContent([hash]); return hash }
  let n = 0
  type More = { readonly config?: unknown; readonly imports?: Readonly<Record<string, string>> }
  /** The hash of what a topic runs that is bound to this module, and to nothing but what is named beside it. */
  const programOf = async (module: string, more: More = {}) => {
    const topic = `as-it-is-${++n}`
    await mine.bindTopic({ topic, module: casRef(module), ...more })
    return mine.session.bindings().find(b => b.topics.includes(topic))!.programHash
  }
  const show = async (program: string) => {
    const said = { law, program, proof: digest(`proof ${program}`), marks: digest(`marks ${program}`) }
    expect(await theirs.session.commitLawCheck(said)).toMatchObject({ ok: true }); await sync()
    await mine.session.showLaw({ program, law, by: 'claims', from: said.proof, marks: said.marks, claims: [signLawClaim(genesis.logId, checker, said)] }); await sync()
  }
  const convict = async (program: string) => {
    const said = { law, program, proof: digest(`proof ${program}`), reason: 'it breaks it' }
    await mine.session.convictLaw({ ...said, ...signLawRefutation(genesis.logId, [checker], said) }); await sync()
  }
  const write = async (topic: string) => {
    const done = await (await mine.submit({ updates: [{ topic, command: 'add', input: {} }], operationId: (++n).toString(16).padStart(32, '0') })).materialized()
    await sync()
    return done.outcome === 'rejected' ? done.rejectionCode : done.outcome
  }
  /** What both devices have there. */
  const both = async (topic: string) => [await mine.query(topic, null), await theirs.query(topic, null)]
  return { mine, put, programOf, show, convict, write, both, sync }
}
const COUNTS = 'export default { reduce(s) { return { ok: true, state: (s ?? 0) + 1 } }, query(s) { return s } }'

it('a program that was convicted answers no more, until the topic gets another that keeps the law', async () => {
  const { mine, put, programOf, show, convict, write, both, sync } = await log(), first = await put(COUNTS), second = await put(COUNTS.replace('+ 1', '+ 10'))
  const program = await programOf(first)
  await show(program)
  await mine.bindTopic({ topic: 'held', module: casRef(first), laws: [law] }); await sync()
  expect(await write('held')).toBe('accepted')
  await convict(program)
  expect(await write('held')).toBe(`PROGRAM_NOT_SHOWN:held`)
  // What it held before stays, for everybody, and nobody else is stopped by it
  expect(await both('held')).toEqual([1, 1])
  expect(await write('as-it-is-1')).toBe('accepted')
  await show(await programOf(second))
  await mine.rebindTopic({ topic: 'held', module: casRef(second) }); await sync()
  expect(await write('held')).toBe('accepted')
  expect(await both('held')).toEqual([11, 11])
}, 60_000)

it('a law is shown of a program with all that decides what it does, not of its module alone', async () => {
  const { mine, put, programOf, show } = await log(), by = casRef(await put('export const step = 1')), other = casRef(await put('export const step = 1000'))
  const module = await put("import { step } from 'step'\nexport default { reduce(s, tx, ctx) { return { ok: true, state: (s ?? 0) + step * (ctx.config?.times ?? 1) } }, query(s) { return s } }")
  await show(module); await show(await programOf(module, { imports: { step: by } }))
  const bind = (topic: string, more: { readonly config?: unknown; readonly imports: Readonly<Record<string, string>> }) =>
    mine.bindTopic({ topic, module: casRef(module), laws: [law], ...more }).then(() => 'bound', (e: unknown) => (e as { code?: string }).code ?? String(e))
  expect(await bind('another-import', { imports: { step: other } })).toBe('AUTHORITY_LAW_NOT_SHOWN')
  expect(await bind('another-config', { imports: { step: by }, config: { times: 1000 } })).toBe('AUTHORITY_LAW_NOT_SHOWN')
  expect(await bind('as-shown', { imports: { step: by } })).toBe('bound')
}, 60_000)
