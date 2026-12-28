/** A program's run in a private domain comes to the same under every key of the group, and whoever ran it can say so to the others. */
import { expect, it } from 'vitest'
import type { LogApplicationSession } from './log-application.js'
import type { LogPrincipalIdentity } from './log-session.js'
import { caught, copies, KEYS, page, push, randomOf, writes } from './runs.fixture.js'

/** What the repository says of its last commit: its hash, and the content of its directory. */
async function lastCommit(app: LogApplicationSession): Promise<unknown> {
  const { head } = await app.query<{ head: string }>('source', { kind: 'summary' })
  return (await app.query<{ commits: unknown[] }>('source', { kind: 'commits', shas: [head] })).commits[0]
}

const EXECUTE = { policy: { mode: 'execute' } } as const, trusting = (...signers: LogPrincipalIdentity[]) => ({ policy: { mode: 'trust', trustedSigners: signers.length === 0 ? '*' : new Set(signers.map(s => s.id)), threshold: 1 } }) as const

it('can be tried before it is written, with the files it writes', async () => {
  const p = await page(EXECUTE)
  const tried = await p.a.simulate({ updates: [{ topic: 'tool', command: 'run', input: {} }] })
  expect(tried.outcomes[0]).toMatchObject({ outcome: 'accepted' })
  expect(await p.a.query('tool', null)).toBeNull()
})

it('is the same under the next key: a device that kept a run and one that never made it have the same state', async () => {
  const p = await page(EXECUTE)
  await p.run(p.a, { commit: false })
  await p.settle(p.a)
  expect(await p.a.publishCheckpoint('/')).toHaveLength(1)
  await p.rotate(2)
  // Past the time in which the key before still does
  p.clock.t += 3_600_000
  await p.a.sync()
  const other = await p.open(p.member, 2)
  await other.caughtUp()
  await p.run(p.a)
  await other.sync()
  expect(await other.query('tool', null)).toEqual({ runs: 2 })
  expect(other.session.costs()).toMatchObject({ executedSteps: 1 })
  expect(await lastCommit(other)).toEqual(await lastCommit(p.a))
})

it('is taken from whoever claims it, also when they had tried it before', async () => {
  const p = await page(trusting())
  await p.a.simulate({ updates: [{ topic: 'tool', command: 'run', input: {} }] })
  await p.run(p.a)
  const other = await p.open(p.member)
  expect(await other.query('tool', null)).toEqual({ runs: 1 })
  expect(other.session.costs()).toMatchObject({ trustedSteps: 1, executedSteps: 0 })
  expect(await lastCommit(other)).toEqual(await lastCommit(p.a))
})

it('is claimed later where the write did not wait for it', async () => {
  const p = await page(trusting())
  await p.run(p.a)
  await p.a.sync()
  await p.a.sync()
  const other = await p.open(p.member)
  expect(await other.query('tool', null)).toEqual({ runs: 1 })
  expect(other.session.costs()).toMatchObject({ trustedSteps: 1, executedSteps: 0 })
})

it('waits a while for the claim of an author who is there, and is then made here', async () => {
  const p = await page(EXECUTE), other = await p.open(p.member, 1, trusting())
  other.session.claimPeers = { online: () => new Set([p.owner.id]), ask: () => undefined }
  p.clock.t += 1_000
  expect(await (await p.a.submit({ updates: [{ topic: 'tool', command: 'run', input: {} }] })).materialized()).toMatchObject({ outcome: 'accepted' })
  await p.a.sync()
  await other.sync()
  expect(other.session.pendingDerivations()).toHaveLength(1)
  p.clock.t += 1_999
  await other.sync()
  expect(other.session.costs()).toMatchObject({ trustedSteps: 0, executedSteps: 0 })
  p.clock.t += 1
  await other.sync()
  await caught(other)
  expect(other.session.costs()).toMatchObject({ trustedSteps: 0, executedSteps: 1 })
  expect(await lastCommit(other)).toEqual(await lastCommit(p.a))
})

/** The root that somebody would sign for all that is final, and that of what is shown. */
async function roots(app: LogApplicationSession) {
  const final = (await app.session.exportCheckpoint('/'))?.base, shown = app.session.captureSnapshot()
  return { final: final?.stateRoot, throughMs: final?.throughMs, shown: shown.domains.get('/')!.stateRoot }
}

it.each([1, 2, 3, 4, 5, 6])('comes to the same root on every device, whatever it kept or claimed and however often the key changes (%i)', async seed => {
  const random = randomOf(seed), pick = (n: number) => Math.floor(random() * n)
  const programs = [writes('/src/a', 'one'), writes('/src/a', 'two'), writes('/src/b', 'three'), writes('/mnt/c', 'four'), copies('/src/a', '/mnt/a'), copies('/mnt/c', '/src/c'), copies('/src/hand', '/src/hand-again')]
  const p = await page(trusting(), programs, true)
  // It never starts from a checkpoint, and runs all by itself. The third one starts from the newest one again and again
  const never = await p.open(p.member, 1, EXECUTE, { trust: 'none' })
  let epoch = 1, always = await p.open(p.member), started = false
  const did: Record<string, number> = {}, count = (what: string) => { did[what] = (did[what] ?? 0) + 1 }
  const same = async () => {
    // Something new is final then for each, also for one that just began from a checkpoint
    await p.run(p.a, { commit: false })
    const all = [p.a, never, always]
    await p.settle(...all)
    const [first, ...others] = await Promise.all(all.map(roots))
    expect(first!.final).toBeDefined()
    for (const other of others) expect(other, JSON.stringify(did)).toEqual(first)
  }
  for (let i = 0; i < 30; i++) {
    const app = [p.a, never, always][pick(3)]!
    if (pick(2) === 0) await app.sync()
    await caught(app)
    p.clock.t += 1 + pick(1_000)
    const step = pick(12)
    if (step < 5) {
      const op = await app.submit({ updates: [{ topic: 'tool', command: 'run', input: { program: pick(programs.length), commit: pick(3) > 0 } }] })
      count(`run ${(await op.materialized()).outcome}`)
    } else if (step === 5) {
      await app.simulate({ updates: [{ topic: 'tool', command: 'run', input: { program: pick(programs.length) } }] })
      count('tried')
    } else if (step < 8) {
      const [command, input] = started ? ['deliver', { data: ['1', '2', 'x', '?', '3?'][pick(5)], step: true }] as const : ['spawn', { step: true, capabilities: { topicWrites: ['source'] } }] as const
      const op = await app.submit({ updates: [{ topic: 'proc', command, input: { command, arguments: { pid: 'editor', ...input } } }] }), { outcome } = await op.materialized()
      if (command === 'spawn' && outcome === 'accepted') started = true
      count(`${command} ${outcome}`)
    } else if (step === 8) {
      const { head } = await app.query<{ head: string | null }>('source', { kind: 'summary' })
      count(`push ${(await push(app, 'hand', `by hand ${pick(3)}`, head)).outcome}`)
    } else if (step === 9 && epoch < KEYS.length) {
      await p.rotate(++epoch, p.a, never, always)
      count('key')
    } else if (step === 10) await same()
    else {
      await same()
      if ((await p.a.publishCheckpoint('/')).length > 0) count('checkpoint')
      await always.close()
      always = await p.open(p.member, epoch)
    }
  }
  await same()
  // One that comes last and folds it all by itself
  const last = await p.open(p.member, epoch, EXECUTE, { trust: 'none' })
  await last.caughtUp()
  expect(await roots(last)).toEqual(await roots(p.a))
  expect(did['run accepted']).toBeGreaterThan(3)
}, 60_000)
