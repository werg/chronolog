/**
 * A pool worker's jet registry, driven in process (docs/KERNEL_WORKER.md "Jets on workers"). The
 * same `WorkerJetRegistry` runs inside each reducer worker. It must resolve, sample and audit as the session's
 * registry does, report what its runs did, and never use a jet the session would not.
 */
import { describe, expect, it, vi } from 'vitest'
import { JetRegistry, type ChronologJet, type ExecutionProfileId } from './contracts.js'
import { applyWorkerJetReport, jetsForWorker, WorkerJetRegistry } from './worker-jets.js'

const FIXTURE = new URL('./worker-jets.fixture.ts', import.meta.url).href
const PROGRAM = 'a'.repeat(64)
const PROFILE = 'wasm-pure' as ExecutionProfileId

/** A session-side jet a worker builds from the fixture (`registerAnswerJet`). */
function sessionJet(jetId: string, profileId: ExecutionProfileId | null, answer: unknown, workerSafe = true): ChronologJet {
  return {
    jetId, version: '1', programHash: PROGRAM,
    ...(profileId === null ? {} : { profileId }),
    worker: { module: FIXTURE, export: 'registerAnswerJet', args: [jetId, PROGRAM, profileId, answer], workerSafe },
    invoke: () => ({ value: answer, usage: { fuel: 0 }, maxCallDepth: 0 }) as never,
  }
}

const answerOf = async (jet: ChronologJet | null): Promise<unknown> => jet === null ? null : (await jet.invoke(undefined, undefined)).value

describe('a pool worker\'s jet registry', () => {
  it('runs the jets it was sent with the session\'s audit rate, and reports its hits and audits', async () => {
    const session = new JetRegistry({ auditSampleRate: 1 })
    session.register(sessionJet('exact', PROFILE, 'from-exact'))
    const worker = new WorkerJetRegistry()
    await worker.prepare(jetsForWorker(session))
    const jet = worker.resolve(PROGRAM, { profileId: PROFILE })
    expect(await answerOf(jet)).toBe('from-exact')
    // Rate 1: every run is audited, on the worker as at the session
    expect([worker.auditSampleRate, worker.shouldAudit('fact-1'), session.shouldAudit('fact-1')]).toEqual([1, true, true])
    worker.recordAudit()
    expect(worker.take()).toEqual({ hits: 1, audits: 1, quarantined: [], unavailable: [] })
    // The next run starts from nothing: no hits carried over, and an unsent jet is gone
    await worker.prepare(undefined)
    expect([worker.take(), worker.resolve(PROGRAM, { profileId: PROFILE }), worker.shouldAudit('fact-1')]).toEqual([undefined, null, false])
  })

  it('a divergence nobody listens for is an error on the console, once, from the session', async () => {
    const said = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const session = new JetRegistry()
      session.register(sessionJet('exact', PROFILE, 'from-exact'))
      const worker = new WorkerJetRegistry()
      await worker.prepare(jetsForWorker(session))
      worker.recordDivergence(worker.resolve(PROGRAM, { profileId: PROFILE })!, 'audit-mismatch')
      expect(said).not.toHaveBeenCalled()
      applyWorkerJetReport(session, worker.take()!)
      expect(said).toHaveBeenCalledTimes(1)
      expect(String(said.mock.calls[0])).toMatch(/^JET_DIVERGENCE: the native engine exact /u)
      // Turning a jet off for another reason is no divergence
      session.quarantine('exact', 'operator')
      expect(said).toHaveBeenCalledTimes(1)
    } finally { said.mockRestore() }
  })

  it('reports a divergence its audit found; the session quarantines the jet and records the divergence', async () => {
    const divergences: unknown[] = []
    const session = new JetRegistry({ auditSampleRate: 1, onDivergence: d => { divergences.push(d) } })
    session.register(sessionJet('exact', PROFILE, 'from-exact'))
    const worker = new WorkerJetRegistry()
    await worker.prepare(jetsForWorker(session))
    const jet = worker.resolve(PROGRAM, { profileId: PROFILE })!
    worker.recordDivergence(jet, 'audit-mismatch')
    // Quarantined on the worker at once: the rest of the run never takes it again
    expect(worker.resolve(PROGRAM, { profileId: PROFILE })).toBeNull()
    const report = worker.take()
    expect(report?.quarantined).toEqual([{ jetId: 'exact', reason: 'audit-mismatch', divergence: { programHash: PROGRAM, profileId: PROFILE } }])
    applyWorkerJetReport(session, report!)
    expect(session.isQuarantined('exact')).toBe(true)
    expect(divergences).toMatchObject([{ jetId: 'exact', programHash: PROGRAM, profileId: PROFILE, reason: 'audit-mismatch' }])
    // Never sent again: the next run has no jet for it, on either side
    expect(jetsForWorker(session)?.jets ?? []).toEqual([])
  })

  it('never falls back to the profile-free jet where the session\'s profile jet is quarantined, not worker-safe or not built', async () => {
    for (const leftOut of ['quarantined', 'not worker-safe', 'not built'] as const) {
      const session = new JetRegistry()
      const exact = leftOut === 'not built'
        ? { ...sessionJet('exact', PROFILE, 'from-exact'), worker: { module: FIXTURE, export: 'noSuchExport', workerSafe: true } }
        : sessionJet('exact', PROFILE, 'from-exact', leftOut !== 'not worker-safe')
      session.register(exact)
      session.register(sessionJet('any-profile', null, 'from-any-profile'))
      if (leftOut === 'quarantined') session.quarantine('exact', 'test')
      const worker = new WorkerJetRegistry()
      await worker.prepare(jetsForWorker(session))
      // The profile-free jet still answers runs without a profile, on both
      expect([leftOut, await answerOf(worker.resolve(PROGRAM)), await answerOf(session.resolve(PROGRAM))]).toEqual([leftOut, 'from-any-profile', 'from-any-profile'])
      // For the profile, the worker resolves no jet (canonical); the session its exact one or none
      expect([leftOut, worker.resolve(PROGRAM, { profileId: PROFILE })]).toEqual([leftOut, null])
      expect([leftOut, await answerOf(session.resolve(PROGRAM, { profileId: PROFILE }))]).toEqual([leftOut, leftOut === 'quarantined' ? null : 'from-exact'])
    }
  })
})
