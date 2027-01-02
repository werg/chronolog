/** Which program a log runs, for somebody outside of it (docs/SHOWN.md §8). */
import { readFileSync } from 'node:fs'
import { bytesToHex, type Path, utf8 } from '@chronolog/canonical'
import type { GivenRow } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { Tree } from '@chronolog/state-tree'
import { afterEach, describe, expect, it } from 'vitest'
import { registerRowPath } from './authority-index.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { bindingRows, checkBinding, decodeShownBinding, encodeShownBinding, type ExpectedBinding, readBinding, type ShownBinding } from './shown-binding.js'

const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })
const PROGRAM = (n: number) => `export default { reduce(state) { return { ok: true, state: { ...state, by: ${n} } } } }`

async function page() {
  const owner = createLogIdentity(), service = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore() })
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: 100, intervalMs: 0 }), creator: owner, trustedIssuers: [service.publicKeyHex],
  })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  open.push(app)
  await app.sync()
  const module = async (n: number) => 'cas:sha256-' + await app.cas.put(utf8(PROGRAM(n)), [], 'public')
  /** Shown again until it is what was awaited: a change is final only after a while. */
  const shows = async (topic: string, ready: (then: ReturnType<typeof checkBinding>) => boolean = () => true): Promise<ShownBinding> => {
    for (let i = 0; i < 100; i++) {
      await app.sync()
      const said = await app.showBinding(topic)
      if (said !== null && ready(checkBinding(said, { log: genesis.logId, topic }))) return said
      await new Promise(resolve => setTimeout(resolve, 50))
    }
    throw new Error('it was not shown in time')
  }
  return { log: genesis.logId, app, module, shows }
}
const refusal = (said: ShownBinding, expect: ExpectedBinding): string => { try { checkBinding(said, expect); return 'ok' } catch (error) { return (error as { code: string }).code } }

describe('a binding shown outside its log', () => {
  it('names the program with its configuration, for each topic that was bound with it', async () => {
    const { log, app, module, shows } = await page(), one = await module(1)
    expect(await app.session.bindTopic({ topic: ['notes', 'tasks'], module: one, initialState: { secret: 'what it starts with' }, config: { most: 3 } })).toMatchObject({ ok: true })
    for (const topic of ['notes', 'tasks']) {
      const said = await shows(topic), then = checkBinding(said, { log, topic, module: one })
      expect(then).toMatchObject({ domain: '/', revision: 0, sealed: false, weight: 1, program: { module: one, exportName: 'default', config: { most: 3 } } })
      expect(then.programHash).toBe(app.session.authority!.latest().registers.bindingOf(topic)!.programHash)
      expect(new TextDecoder().decode(said.program) + JSON.stringify(said.shown, (_, v: unknown) => (v instanceof Uint8Array ? new TextDecoder().decode(v) : v))).not.toContain('what it starts with')
    }
    await expect(app.showBinding('other')).rejects.toMatchObject({ code: 'UNKNOWN_TOPIC' })
  }, 30_000)

  it('is refused for another log, topic or program, and with anything in it changed', async () => {
    const { log, app, module, shows } = await page(), one = await module(1), two = await module(2)
    await app.session.bindTopic({ topic: 'notes', module: one, initialState: {} })
    await app.session.bindTopic({ topic: 'tasks', module: two, initialState: {} })
    const notes = await shows('notes'), tasks = await shows('tasks'), part = notes.shown.rows[0]!, want = { log, topic: 'notes' }
    expect(refusal(notes, { ...want, module: one })).toBe('ok')
    const bytes = encodeShownBinding(notes)
    expect(checkBinding(decodeShownBinding(bytes), want)).toEqual(checkBinding(notes, want))
    for (const wrong of [bytes.slice(1), bytes.slice(0, -1), new Uint8Array(), utf8('{}')]) expect(() => decodeShownBinding(wrong)).toThrow('BINDING_FORMAT')
    expect(refusal(notes, { ...want, module: two })).toBe('BINDING_PROGRAM')
    expect(refusal(notes, { ...want, log: 'ab'.repeat(32) })).toBe('BINDING_LOG')
    expect(refusal(tasks, want)).toBe('BINDING_TOPIC')
    // Another topic's proof under this topic's name, and another program's bytes beside this one's proof
    expect(refusal({ ...tasks, topic: 'notes' }, want)).toBe('BINDING_TOPIC')
    expect(refusal({ ...notes, program: tasks.program }, want)).toBe('BINDING_PROGRAM')
    expect(refusal({ ...notes, shown: { ...notes.shown, rows: [{ ...part, rows: part.rows.slice(0, 2) }] } }, want)).toBe('BINDING_FORMAT')
    expect(refusal({ ...notes, shown: { ...notes.shown, rows: [{ ...part, root: part.root.map(b => b ^ 1) }] } }, want)).toBe('BINDING_PROOF')
    expect(refusal({ ...notes, shown: { ...notes.shown, keys: [] } }, want)).toBe('BINDING_PROOF')
    // The rows of a domain that anybody may write do not speak for the authority
    expect(refusal({ ...notes, shown: { ...notes.shown, rows: [{ ...part, of: [(part.of as readonly [Uint8Array, string])[0], '/'] }] } }, want)).toBe('BINDING_LOG')
    expect(bytesToHex((part.of as readonly [Uint8Array, string])[0])).toBe(log)
    expect((part.of as readonly [Uint8Array, string])[1]).toBe(AUTHORITY_DOMAIN)
    // No row on the way from `/` to the topic can be left out, and none be taken from another log, under its own root or this one's
    expect(part.rows.length).toBeGreaterThanOrEqual(8)
    for (let gone = 5; gone < part.rows.length; gone++) {
      expect(refusal({ ...notes, shown: { ...notes.shown, rows: [{ ...part, rows: part.rows.filter((_, i) => i !== gone) }] } }, want)).toBe('BINDING_FORMAT')
    }
    const other = await page()
    await other.app.session.bindTopic({ topic: 'notes', module: await other.module(1), initialState: {} })
    const theirs = await other.shows('notes'), [their] = theirs.shown.rows
    expect(refusal(theirs, want)).toBe('BINDING_LOG')
    for (const taken of [{ proof: their!.proof }, { proof: their!.proof, root: their!.root }]) {
      expect(refusal({ ...notes, shown: { ...notes.shown, rows: [{ ...part, ...taken }] } }, want)).toBe('BINDING_PROOF')
    }
  }, 30_000)

  it('says since when the program is the same, and that a seal keeps it so', async () => {
    const { log, app, module, shows } = await page(), want = { log, topic: 'notes' }
    await app.session.bindTopic({ topic: 'notes', module: await module(1), initialState: {} })
    const first = checkBinding(await shows('notes'), want)
    await app.rebindTopic({ topic: 'notes', module: await module(2) })
    const second = await shows('notes', then => then.revision === 1), then = checkBinding(second, want)
    expect(then.sinceMs).toBeGreaterThan(first.sinceMs)
    expect(refusal(second, { ...want, unchangedSinceMs: then.sinceMs })).toBe('ok')
    expect(refusal(second, { ...want, unchangedSinceMs: first.sinceMs })).toBe('BINDING_CHANGED')
    expect(refusal(second, { ...want, throughMs: then.throughMs + 1 })).toBe('BINDING_OLD')
    expect(refusal(second, { ...want, sealed: true })).toBe('BINDING_OPEN')
    expect(await app.session.submitAuthority([{ relation: 'rule', at: 'notes', may: ['bind'], ways: [] }])).toMatchObject({ ok: true })
    const last = await shows('notes', then => then.sealed)
    expect(refusal(last, { ...want, sealed: true, unchangedSinceMs: then.sinceMs })).toBe('ok')
  }, 30_000)

  it.each(['/', '*', 'money', 'money/*', 'money/*/*'])('sees a seal at %s', async at => {
    const { log, app, module, shows } = await page(), want = { log, topic: 'money/a/b' }
    expect(await app.session.bindTopic({ topic: 'money/a/b', module: await module(1), initialState: {} })).toMatchObject({ ok: true })
    expect(refusal(await shows('money/a/b'), { ...want, sealed: true })).toBe('BINDING_OPEN')
    expect(await app.session.submitAuthority([{ relation: 'rule', at, may: ['bind'], ways: [] }])).toMatchObject({ ok: true })
    expect(refusal(await shows('money/a/b', then => then.sealed), { ...want, sealed: true })).toBe('ok')
  }, 30_000)
})

type Found = null | string | { readonly list: number }
interface Case {
  readonly name: string
  readonly topic: string
  readonly domain: string
  readonly rules?: readonly { readonly id: string; readonly at: string }[]
  readonly rows: readonly (readonly [Path, Found])[]
  readonly sealed: boolean | null
}
/** `bound-code` runs the same (rust/core/bound-code/src/tests.rs). */
const { cases } = JSON.parse(readFileSync(new URL('../../../rust/core/bound-code/tests/sealed.json', import.meta.url), 'utf8')) as { readonly cases: readonly Case[] }

describe('what the rules on the way say of a binding', () => {
  const given = (path: Path, found: Found | number): GivenRow =>
    ({ path: ['registers', ...path], taken: null, ...(found === null ? { found: false, value: null } : typeof found === 'object' ? { found: 'list', value: found.list } : { found: 'value', value: found }) })

  it.each(cases)('$name', ({ topic, domain, rules, rows, sealed }) => {
    const of = registerRowPath({ kind: 'm', field: 'bindings', key: topic })
    const all = [given([of, 'topics', 0], topic), given([of, 'programHash'], 'ab'), given([of, 'domain'], domain), given([of, 'revision'], 0), given([of, 'sinceMs'], 5), ...rows.map(([path, found]) => given(path, found))]
    if (sealed === null) {
      expect(rules).toBeUndefined()
      expect(() => readBinding(all, topic)).toThrow('BINDING_FORMAT')
      return
    }
    expect(readBinding(all, topic)).toEqual({ programHash: 'ab', domain, revision: 0, sinceMs: 5, sealed })
    // These are the rows that a log with these rules shows, and its tree has just that at them
    const bound = { topics: [topic], domain, module: 'm', exportName: 'default', imports: {}, builtins: {}, interpreterRef: 'i', programHash: 'ab', revision: 0, sinceMs: 5 }
    const ruleAt = new Map<string, string[]>()
    for (const { id, at } of rules!) ruleAt.set(at, [...ruleAt.get(at) ?? [], id])
    const registers = { bindings: new Map([[topic, bound]]), rules: new Map(rules!.map(rule => [rule.id, rule])), ruleAt }
    expect(bindingRows(registers as unknown as Parameters<typeof bindingRows>[0], topic)!.rows).toEqual(all.map(({ path }) => ({ path, taker: null })))
    const tree = Tree.of({ registers: Object.fromEntries(Object.entries(registers).flatMap(([field, some]) => [...some].map(([key, value]) => [registerRowPath({ kind: 'm', field, key }), value]))) })
    for (const { path, found, value } of all) expect(tree.get(path)).toMatchObject(found === false ? { found } : found === 'value' ? { found, value } : { found, count: value })
    tree.release()
  })
})
