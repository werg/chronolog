/** What a law asks of a topic holds as long as the topic runs, and is about all that decides what its program does. */
import type { Place } from '@chronolog/authority'
import { bytesToHex, HostFaultError, sha256Sync, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { expect, it, onTestFinished, vi } from 'vitest'
import { putHashChecker } from './law-checker.fixture.js'
import { runLawProofCheck } from './law-proof-runner.js'
import { DEFAULT_INTERPRETER } from './program-registry.js'
import { committeePolicy, createLog, createLogIdentity, lawId, LogApplicationSession, LogService, LogSession, signLawClaim, signLawRefutation } from './log-service.js'
import { admitAs } from './authority-page.fixture.js'

const digest = (label: string): string => bytesToHex(sha256Sync(utf8(label)))
const law = lawId({ checker: digest('checker'), asks: ['keeps(', ')'], shell: null, of: 'answer' })

/** A log whose one checker is `checker`, at these places, with what it takes to show a program there and to convict it. */
async function log(first: Place = '/', ...more: readonly Place[]) {
  const owner = createLogIdentity(), checker = createLogIdentity(), service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(service, { creator: owner, finality: committeePolicy([owner.publicKeyHex], 1, { quietMs: 0, intervalMs: 0 }), initialAuthority: admitAs(checker.id, 'writer') })
  const [mine, theirs] = await Promise.all([owner, checker].map(async identity => {
    const app = await LogApplicationSession.open({ genesis, host: service, identity, store: new MemoryBytesStore(), checkpoints: { trust: 'none', publishEvery: 0 } })
    onTestFinished(() => app.close())
    return app
  })) as [LogApplicationSession, LogApplicationSession]
  const sync = async () => { await mine.sync(); await theirs.sync(); await mine.sync() }
  for (const at of [first, ...more]) await mine.session.setLawPolicy({ liars: 0, checkers: [checker.publicKeyHex] }, { at })
  await sync()
  const put = async (code: string) => { const hash = await mine.cas.put(utf8(code), [], 'public'); await mine.session.publishContent([hash]); return hash }
  let n = 0
  type More = { readonly config?: unknown; readonly imports?: Readonly<Record<string, string>> }
  /** The hash of what a topic runs that is bound to this module, and to nothing but what is named beside it. */
  const programOf = async (module: string, more: More = {}) => {
    const topic = `as-it-is-${++n}`
    await mine.bindTopic({ topic, module: casRef(module), ...more })
    return mine.session.bindings().find(b => b.topics.includes(topic))!.programHash
  }
  const show = async (program: string, at = first) => {
    const said = { at, law, program, proof: digest(`proof ${program}`), marks: digest(`marks ${program}`) }
    expect(await theirs.session.commitLawCheck(said)).toMatchObject({ ok: true }); await sync()
    await mine.session.showLaw({ at, program, law, by: 'claims', from: said.proof, marks: said.marks, claims: [signLawClaim(genesis.logId, checker, said)] }); await sync()
  }
  const convict = async (program: string, at = first) => {
    const said = { at, law, program, proof: digest(`proof ${program}`), reason: 'it breaks it' }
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

it('a program that the checkers of a place alone have shown is bound there and runs, and nowhere else', async () => {
  const { mine, put, programOf, show, write, both, sync } = await log('games'), code = await put(COUNTS), program = await programOf(code)
  await show(program)
  expect(['/', 'games', 'games/held', 'shop'].map(at => mine.session.isLawShown(program, law, at))).toEqual([false, true, true, false])
  expect([mine.session.shownLaws().length, mine.session.shownLaws({ at: 'games/held', standingOnly: true }).length, mine.session.lawCommits().length, mine.session.lawCommits({ at: 'games', program, law }).length]).toEqual([0, 1, 0, 1])
  await mine.bindTopic({ topic: 'games/held', module: casRef(code), laws: [law] }); await sync()
  expect([await write('games/held'), await both('games/held')]).toEqual(['accepted', [1, 1]])
  await expect(mine.bindTopic({ topic: 'shop/held', module: casRef(code), laws: [law] })).rejects.toMatchObject({ code: 'AUTHORITY_LAW_NOT_SHOWN' })
}, 60_000)

it('a conviction at a place stops commands there and nowhere else', async () => {
  const { mine, put, programOf, show, convict, write, both, sync } = await log('games', 'shop'), code = await put(COUNTS), program = await programOf(code)
  for (const at of ['games', 'shop']) { await show(program, at); await mine.bindTopic({ topic: `${at}/held`, module: casRef(code), laws: [law] }) }
  await sync()
  expect([await write('games/held'), await write('shop/held')]).toEqual(['accepted', 'accepted'])
  await convict(program, 'games')
  expect([await write('games/held'), await write('shop/held')]).toEqual(['PROGRAM_NOT_SHOWN:games/held', 'accepted'])
  expect([await both('games/held'), await both('shop/held')]).toEqual([[1, 1], [2, 2]])
}, 60_000)

it('a program is told of shown laws by the place of its topic', async () => {
  const { mine, put, programOf, show, convict, write, sync } = await log('games'), program = await programOf(await put(COUNTS))
  const asks = casRef(await put('export default { reduce(s, tx, ctx) { return { ok: true, state: ctx.lawShown(ctx.config.program, ctx.config.law) !== null } }, query(s) { return s } }'))
  await show(program)
  for (const topic of ['games/asks', 'shop/asks']) await mine.bindTopic({ topic, module: asks, config: { program, law } })
  await sync()
  const told = async () => { for (const topic of ['games/asks', 'shop/asks']) expect(await write(topic)).toBe('accepted'); return [await mine.query('games/asks', null), await mine.query('shop/asks', null)] }
  expect(await told()).toEqual([true, false])
  await convict(program)
  expect(await told()).toEqual([false, false])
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

it('what a device lacks is no verdict about a proof: it waits, and has one once all is there', async () => {
  const all = new ContentAddressedStore({ store: new MemoryBytesStore() }), { hash: checker, content } = await putHashChecker(all), { mine } = await log()
  const module = await all.put(utf8(COUNTS), [], 'public'), { program, bound } = mine.session.programToBind({ module: casRef(module) })
  const [proof, wrong, what] = (await Promise.all([utf8(program), utf8('00'.repeat(32)), bound].map(b => putBlobDag(all, b, 'public')))).map(b => b.hash) as [string, string, string]
  const lawSpec = { checker, asks: ['keeps(', ')'], shell: null, of: 'answer' } as const, asked = { program, law: lawId(lawSpec), lawSpec, proof, bound: what }
  expect(await runLawProofCheck(asked, { cas: all })).toEqual({ ok: true, output: null })
  for (const lacks of [checker, content[1]!, proof, what, module]) {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    // The descriptor lies below the checker, and the checker's program below that
    await cas.putManyVerified((await all.collectSubgraph([checker, proof, what, module], { allowedPartition: 'public' })).filter(node => node.hash !== lacks))
    expect([lacks, await runLawProofCheck(asked, { cas })]).toEqual([lacks, 'pending'])
    const fetchMissing = async (hashes: readonly string[]) => { await cas.putManyVerified(await all.collectSubgraph([...hashes], { allowedPartition: 'public' })) }
    expect([lacks, await runLawProofCheck(asked, { cas, fetchMissing })]).toEqual([lacks, { ok: true, output: null }])
  }
  // With all of it there, what doesn't hold is refused
  expect(await runLawProofCheck({ ...asked, proof: wrong }, { cas: all })).toMatchObject({ ok: false })
  expect(await runLawProofCheck({ ...asked, bound: module }, { cas: all })).toMatchObject({ ok: false, reason: 'this is not what the program is the hash of' })
  const { bound: _, ...alone } = asked
  expect(await runLawProofCheck(alone, { cas: all })).toMatchObject({ ok: false })
}, 60_000)

it('refuses a statement with an output that the checker didn\'t give, and takes the same proof without it', async () => {
  const { mine } = await log(), { hash: checker, content } = await putHashChecker(mine.cas), module = await mine.cas.put(utf8(COUNTS), [], 'public')
  const lawSpec = { checker, asks: ['keeps(', ')'], shell: null, of: 'answer' } as const, { program, bound } = mine.session.programToBind({ module: casRef(module) })
  const [proof, what] = (await Promise.all([utf8(program), bound].map(b => putBlobDag(mine.cas, b, 'public')))).map(b => b.hash) as [string, string]
  await mine.session.publishContent([...content, module, proof, what])
  const says = { relation: 'law_show', at: '/', by: 'proof', program, law: lawId(lawSpec), lawSpec, from: proof, bound: what } as const
  expect(await mine.session.submitAuthority([{ ...says, output: digest('another output') }])).toMatchObject({ ok: false, code: 'AUTHORITY_LAW_PROOF_INVALID' })
  expect(await mine.session.submitAuthority([says])).toMatchObject({ ok: true })
  expect(mine.session.isLawShown(program, says.law)).toBe(true)
}, 60_000)

it('holds a topic that runs already to a law that a rebind adds, and lets none go', async () => {
  const { mine, put, programOf, show, convict, write } = await log(), code = await put(COUNTS), program = await programOf(code)
  await mine.bindTopic({ topic: 'held', module: casRef(code) })
  const says = (what: Promise<unknown>) => what.then(() => 'bound', (e: unknown) => (e as { code?: string }).code ?? String(e)), laws = () => mine.session.bindings().find(b => b.topics.includes('held'))?.laws
  expect(await says(mine.rebindTopic({ topic: 'held', module: casRef(code), laws: [law] }))).toBe('AUTHORITY_LAW_NOT_SHOWN')
  await show(program)
  // Another `bind` isn't taken for the one that stands
  const bind = { relation: 'bind', topics: ['held'], module: casRef(code), exportName: 'default', imports: {}, builtins: {}, initialState: null, interpreter: DEFAULT_INTERPRETER, laws: [law] } as const
  expect(await mine.session.submitAuthority([bind])).toMatchObject({ ok: false, code: 'AUTHORITY_BIND_EXISTS' })
  expect([await says(mine.rebindTopic({ topic: 'held', module: casRef(code), laws: [law] })), laws()]).toEqual(['bound', [law]])
  expect([await says(mine.rebindTopic({ topic: 'held', module: casRef(code) })), laws()]).toEqual(['bound', [law]])
  expect(await write('held')).toBe('accepted')
  await convict(program)
  expect(await write('held')).toBe('PROGRAM_NOT_SHOWN:held')
}, 60_000)

it('a program that has a say in what is written below its topic has none once it was convicted, and nothing is admitted there', async () => {
  const { mine, put, programOf, show, convict, write, both, sync } = await log(), config = { phases: ['admit'] }
  const gate = await put("export default { reduce(s) { return { ok: true, state: (s ?? 0) + 1, result: {} } }, query(s) { return s } }"), program = await programOf(gate, { config })
  await show(program)
  await mine.bindTopic({ topic: 'gate', module: casRef(gate), config, laws: [law] })
  await mine.bindTopic({ topic: 'gate/below', module: casRef(await put(COUNTS)) }); await sync()
  expect([await write('gate/below'), await both('gate'), await both('gate/below')]).toEqual(['accepted', [1, 1], [1, 1]])
  await convict(program)
  expect(await write('gate/below')).toBe('NOT_ADMITTED:gate: PROGRAM_NOT_SHOWN:gate')
  expect([await both('gate'), await both('gate/below')]).toEqual([[1, 1], [1, 1]])
}, 60_000)

it('treats disallowed Wasm codegen during relay proof check as sealed without poisoning the cache', async () => {
  const { mine } = await log(), { hash: checker, content } = await putHashChecker(mine.cas), module = await mine.cas.put(utf8(COUNTS), [], 'public')
  const lawSpec = { checker, asks: ['keeps(', ')'], shell: null, of: 'answer' } as const, { program, bound } = mine.session.programToBind({ module: casRef(module) })
  const [proof, what] = (await Promise.all([utf8(program), bound].map(b => putBlobDag(mine.cas, b, 'public')))).map(b => b.hash) as [string, string]
  await mine.session.publishContent([...content, module, proof, what])
  const runner = await import('./law-proof-runner.js')
  const real = runner.runLawProofCheck
  let calls = 0
  const spy = vi.spyOn(runner, 'runLawProofCheck').mockImplementation(async (input, opts) => {
    calls++
    // First call checks locally on the client session; second call runs on the relay (LogService), simulating workerd.
    if (calls === 2) throw new HostFaultError('CompileError: WebAssembly.Module(): Wasm code generation disallowed by embedder')
    return real(input, opts)
  })
  try {
    const says = { relation: 'law_show', at: '/', by: 'proof', program, law: lawId(lawSpec), lawSpec, from: proof, bound: what } as const
    expect(await mine.session.submitAuthority([says])).toMatchObject({ ok: true })
    expect(mine.session.isLawShown(program, says.law)).toBe(true)
    expect(calls).toBeGreaterThanOrEqual(2)
  } finally {
    spy.mockRestore()
  }
}, 60_000)

it('an authority-only LogSession without modules (e.g. a host keyring) folds law_show entries as sealed instead of stalling on LAW_PROOF_PENDING', async () => {
  const owner = createLogIdentity(), keyring = createLogIdentity(), service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(service, { creator: owner, finality: committeePolicy([owner.publicKeyHex], 1, { quietMs: 0, intervalMs: 0 }), initialAuthority: admitAs(keyring.id, 'reader') })
  const app = await LogApplicationSession.open({ genesis, host: service, identity: owner, store: new MemoryBytesStore(), checkpoints: { trust: 'none', publishEvery: 0 } })
  onTestFinished(() => app.close())
  const { hash: checker, content } = await putHashChecker(app.cas), module = await app.cas.put(utf8(COUNTS), [], 'public')
  const lawSpec = { checker, asks: ['keeps(', ')'], shell: null, of: 'answer' } as const, { program, bound } = app.session.programToBind({ module: casRef(module) })
  const [proof, what] = (await Promise.all([utf8(program), bound].map(b => putBlobDag(app.cas, b, 'public')))).map(b => b.hash) as [string, string]
  await app.session.publishContent([...content, module, proof, what])
  const says = { relation: 'law_show', at: '/', by: 'proof', program, law: lawId(lawSpec), lawSpec, from: proof, bound: what } as const
  expect(await app.session.submitAuthority([says])).toMatchObject({ ok: true })
  const bare = new LogSession({ logId: genesis.logId, identity: keyring, host: service, genesis })
  onTestFinished(() => bare.close())
  await bare.bootFromHost()
  expect(bare.authority).not.toBeNull()
  expect(bare.isLawShown(program, says.law)).toBe(true)
}, 60_000)
