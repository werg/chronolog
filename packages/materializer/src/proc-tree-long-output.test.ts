import { createHash } from 'node:crypto'
import { canonicalJson, DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it, type TestContext } from 'vitest'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'

// What `chronolog/proc-tree` keeps of a step whose output is only the end of what it wrote
// (docs/WASI_PROCESSES.md): the whole lengths, the blob of the bytes, and what a child passes on.

const ROOT = (n: number) => casRef(n.toString(16).padStart(64, '0'))
const LOG = 'a'.repeat(64), OWNER = 'b'.repeat(64)
type Row = Record<string, JsonValue>

async function harness(context: TestContext) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const sandbox = new QuickJsSandbox()
  context.onTestFinished(() => sandbox.dispose())
  let state: JsonValue = null, time = 0, asked = 0
  const inputs: Row[] = []
  const answers: Row[] = []
  const run = async (command: string, args: Row, ...outputs: Row[]) => {
    time++
    answers.push(...outputs)
    const opId = time.toString(16).padStart(64, '0')
    const out = await sandbox.invoke({
      imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'chronolog/proc-tree', exportName: 'default',
      method: 'reduce', state, logId: LOG, publicOnly: false, executionState: null, topics: {}, cas, casPartition: 'public',
      config: { derive: { descriptors: [ROOT(500)] } },
      tx: { logId: LOG, author: OWNER, authorTimestampMs: time, opId, operationId: opId }, authorityGrants: { [OWNER]: ['writer'] },
      payload: { command, arguments: args }, maxFuel: 1_000_000, maxMemoryBytes: 16 * 1024 * 1024, readOnly: false,
      derive: {
        answer(request) {
          asked++
          // What the derivation table hashes: over 64 KiB it throws
          inputs.push(JSON.parse(canonicalJson(request.inputs)) as Row)
          return { output: { status: 'suspended', checkpointRoot: ROOT(1000 + asked), memoryRoot: ROOT(2000 + asked), commands: [],
            cumulativeFuelUsed: String(asked), quantumFuelUsed: 1, frame: null, waitReason: 'quantum', ...answers.shift() } }
        },
        resolve: () => Promise.reject(new Error('unexpected pending derivation')),
      },
    })
    if (!out.ok) throw new Error(out.detail ?? out.code)
    const result = out.value as { ok: boolean; code?: string; state: JsonValue }
    if (!result.ok) throw new Error(result.code)
    state = result.state
  }
  const proc = (pid: string) => (state as unknown as { procs: Record<string, Row> }).procs[pid]!
  /** What the last step was given. */
  const delivered = () => (inputs.at(-1)!.quantum as Row).deliveries as Row[]
  const edit = (change: (row: Row, state: Row) => void) => {
    const next = structuredClone(state) as unknown as { procs: { p: Row } }
    change(next.procs.p, next)
    state = next
  }
  return { run, proc, delivered, edit, inputs }
}
const FIELDS = ['stdoutBytes', 'stderrBytes', 'stdoutDeltaBytes', 'stdoutDeltaRef'] as const
const lengths = (row: Row) => Object.fromEntries(FIELDS.filter(field => Object.hasOwn(row, field)).map(field => [field, row[field]]))

it('a process shows the lengths and the blob of a step that was cut, and none of them otherwise', async context => {
  const { run, proc } = await harness(context)
  await run('spawn', { pid: 'p' }, { stdout: 'ready', stdoutDelta: 'ready', stderr: '' })
  expect(lengths(proc('p'))).toEqual({})
  await run('step', { pid: 'p' }, { stdout: 'tail', stdoutBytes: 100_005, stdoutDelta: 'tail', stdoutDeltaBytes: 100_000, stdoutDeltaRef: ROOT(7), stderr: 'e', stderrBytes: 70_000 })
  expect(proc('p')).toMatchObject({ stdout: 'tail', stdoutDelta: 'tail', stderr: 'e' })
  expect(lengths(proc('p'))).toEqual({ stdoutBytes: 100_005, stdoutDeltaBytes: 100_000, stdoutDeltaRef: ROOT(7), stderrBytes: 70_000 })
  // A write that runs nothing leaves them; a fork of the step before the cut has none of its stdout.
  await run('fork', { pid: 'p', childPid: 'same' })
  expect(lengths(proc('same'))).toEqual(lengths(proc('p')))
  await run('fork', { pid: 'p', childPid: 'past', fromStep: 1 })
  expect(proc('past')).toMatchObject({ stdout: 'ready', stdoutDelta: '' })
  expect(lengths(proc('past'))).toEqual({ stderrBytes: 70_000 })
  // A step given up changes neither stream; the next one that fits has no lengths.
  await run('step', { pid: 'p' }, { rewound: true, waitReason: 'pipe', checkpointRoot: proc('p').checkpointRoot!, stdout: '', stdoutDelta: '', stderr: '' })
  expect(proc('p')).toMatchObject({ stdout: 'tail', stdoutDelta: '', stderr: 'e' })
  expect(lengths(proc('p'))).toEqual({ stdoutBytes: 100_005, stderrBytes: 70_000 })
  await run('deliver', { pid: 'p', kind: 'message', data: 'x', step: true }, { stdout: 'all', stdoutDelta: 'l', stderr: '' })
  expect(proc('p')).toMatchObject({ stdout: 'all', stdoutDelta: 'l' })
  expect(lengths(proc('p'))).toEqual({})
})

const child = { spawned: [{ pid: 2, command: 'x', argv: ['x'], cwd: '/', env: {}, descriptorRef: ROOT(500) }], waitReason: 'child', waitPid: 2 }

it('a child whose output was cut passes on its end, its blob, and what it added to stderr', async context => {
  const { run, proc } = await harness(context)
  await run('spawn', { pid: 'p', wasi: true, argv: ['p'] }, { ...child, stdout: '> ', stdoutDelta: '> ' },
    { stdout: 'end', stdoutBytes: 90_000, stdoutDelta: 'end', stdoutDeltaBytes: 90_000, stdoutDeltaRef: ROOT(9), stderr: 'aé', stderrBytes: 50_000 })
  expect(proc('p')).toMatchObject({ stdoutDelta: '> end', stdoutDeltaBytes: 90_002, stdoutDeltaRef: ROOT(9) })
  expect(proc('p').inbox).toEqual([{ kind: 'output', fd: 1, data: 'end' }, { kind: 'output', fd: 2, data: 'aé' }])
  // Five bytes more, the same letters as before them: they are new all the same.
  await run('step', { pid: 'p.2' }, { stdout: 'end', stdoutBytes: 90_000, stdoutDelta: '', stderr: 'éaaaé', stderrBytes: 50_005 })
  expect((proc('p').inbox as Row[])[1]).toEqual({ kind: 'output', fd: 2, data: 'aéaaaé' })
  await run('step', { pid: 'p.2' }, { stdout: 'end', stdoutBytes: 90_000, stdoutDelta: '', stderr: 'éaaaé', stderrBytes: 50_005 })
  expect((proc('p').inbox as Row[])[1]).toEqual({ kind: 'output', fd: 2, data: 'aéaaaé' })
})

it('a fork of an earlier step says how long the stdout was that it shows the end of', async context => {
  const { run, proc } = await harness(context)
  const forked = async (step: number) => {
    await run('fork', { pid: 'p', childPid: `f${step}`, fromStep: step })
    return proc(`f${step}`)
  }
  await run('spawn', { pid: 'p' }, { stdout: 'ready', stdoutDelta: 'ready', stderr: '' })
  // Cut by the runtime, and not cut there but longer than the history keeps.
  await run('step', { pid: 'p' }, { stdout: 'tail', stdoutBytes: 100_005, stdoutDelta: 'tail', stdoutDeltaBytes: 100_000, stdoutDeltaRef: ROOT(7), stderr: '' })
  const long = 'a\u{1f600}\u00e9\u20ac\ufffd'.repeat(2_000) + 'bbbb'
  await run('step', { pid: 'p' }, { stdout: long, stdoutDelta: '', stderr: '' })
  await run('step', { pid: 'p' }, { stdout: 'end', stdoutDelta: '', stderr: '' })
  const first = await forked(1)
  expect(first.stdout).toBe('ready')
  expect(lengths(first)).toEqual({})
  const cut = await forked(2)
  expect(cut.stdout).toBe('tail')
  expect(lengths(cut)).toEqual({ stdoutBytes: 100_005 })
  const kept = await forked(3)
  expect(kept.stdout).toBe(long.slice(-8_191)) // 8,192 would begin with half a character
  expect(lengths(kept)).toEqual({ stdoutBytes: Buffer.byteLength(long) })
})

it('what a child adds to stderr in the step that first cuts it reaches its parent, also where bytes before were no text', async context => {
  const { run, proc } = await harness(context)
  await run('spawn', { pid: 'p', wasi: true, argv: ['p'] }, { ...child, stdout: '', stdoutDelta: '' }, { stdout: '', stdoutDelta: '', stderr: '' })
  const added = async (stderr: string, stderrBytes?: number) => {
    const before = (proc('p').inbox as Row[]).map(d => d.data as string).join('')
    await run('step', { pid: 'p.2' }, { stdout: '', stdoutDelta: '', stderr, ...(stderrBytes === undefined ? {} : { stderrBytes }) })
    return (proc('p').inbox as Row[]).map(d => d.data as string).join('').slice(before.length)
  }
  // 1,000 bytes that are no text, one U+FFFD each: 3,000 bytes as text.
  const start = 'x'.repeat(5_000) + '\ufffd'.repeat(1_000)
  expect(await added(start)).toBe(start)
  expect(await added('x'.repeat(100) + '\ufffd'.repeat(1_000) + 'new'.repeat(500), 7_500)).toBe('new'.repeat(500))
  // Cut before and after; bytes that are no text among the new ones.
  expect(await added('w'.repeat(500) + '\ufffd!', 7_502)).toBe('\ufffd!')
  // The rest of a character of which the step before had three bytes: it is there whole.
  expect(await added('w'.repeat(500) + '\ufffd!\ufffd', 7_505)).toMatch(/\ufffd$/u)
  expect(await added('w'.repeat(500) + '\ufffd!\u{1f600}', 7_506)).toBe('\u{1f600}')
  expect(await added('w'.repeat(500) + '\ufffd!\u{1f600}', 7_506)).toBe('')
})

it('a parent takes what its children wrote over as many steps as it needs, in order, and counts what is not kept', async context => {
  const { run, proc, delivered } = await harness(context)
  await run('spawn', { pid: 'p', wasi: true, argv: ['p'] }, { ...child, spawned: [{ ...child.spawned[0]!, maxFuel: 500_000 }], stdout: '', stdoutDelta: '' }, { stdout: '', stdoutDelta: '', stderr: '' })
  const prints = (text: string, err = '') => run('step', { pid: 'p.2' }, { stdout: '', stdoutDelta: text, stderr: err })
  const goesOn = () => run('step', { pid: 'p' }, { waitReason: 'child', waitPid: 2 })
  /** What the steps are given until nothing waits. */
  const drain = async () => {
    const steps: Row[][] = []
    while ((proc('p').inbox as Row[]).length > 0) {
      await goesOn()
      steps.push(delivered())
      expect(steps.length).toBeLessThan(20)
    }
    return steps
  }
  const text = (steps: Row[][], fd = 1) => steps.flat().filter(d => d.kind === 'output' && d.fd === fd).map(d => d.data as string).join('')
  // What fits goes to it whole.
  for (const digit of '0123') await prints(digit.repeat(15_000))
  expect(await drain()).toEqual([[{ kind: 'output', fd: 1, data: [...'0123'].map(digit => digit.repeat(15_000)).join('') }]])
  // 64 KiB do not, beside the rest of the step's inputs: two steps. The signal goes first.
  await run('signal', { pid: 'p', signal: 'SIGUSR1' })
  for (const digit of '4567') await prints(digit.repeat(16_300))
  const two = await drain()
  expect([two.length, two[0]![0]!.kind]).toEqual([2, 'signal'])
  expect(text(two)).toBe([...'4567'].map(digit => digit.repeat(16_300)).join(''))
  // Characters of two units and four bytes, and ones JSON writes as six: none halved, none lost.
  await prints('9' + '\u{1f600}'.repeat(12_000))
  for (let i = 0; i < 4; i++) await prints('\u0001'.repeat(5_000))
  const wide = await drain()
  expect(text(wide)).toBe('9' + '\u{1f600}'.repeat(12_000) + '\u0001'.repeat(20_000))
  for (const step of wide) for (const d of step) expect(Buffer.from(d.data as string).toString()).toBe(d.data)
  // Both streams in turn keep their order.
  const turns = Array.from({ length: 10 }, (_, i) => (i % 2 === 0 ? 'o' : 'e').repeat(6_500))
  for (const [i, data] of turns.entries()) await prints(i % 2 === 0 ? data : '', i % 2 === 0 ? '' : data)
  const both = await drain()
  expect(both.length).toBeGreaterThan(1)
  expect(both.flat().map(d => d.data as string).join('')).toBe(turns.join(''))
  expect(proc('p').childBytesSkipped).toBeUndefined()
  // Of more than 64 KiB that nothing took yet the last stays, and what went is counted; so is what a cut child's step lacks.
  for (const digit of '01234') await prints(digit.repeat(15_000))
  expect(proc('p').childBytesSkipped).toBe(75_000 - 65_504)
  expect(text(await drain())).toBe('0'.repeat(5_504) + [...'1234'].map(digit => digit.repeat(15_000)).join(''))
  await run('step', { pid: 'p.2' }, { stdout: '', stdoutDelta: 'end', stdoutDeltaBytes: 100_003, stdoutDeltaRef: ROOT(9), stderr: 'tail', stderrBytes: 50_004 })
  expect(proc('p').childBytesSkipped).toBe(75_000 - 65_504 + 100_000 + 50_000)
})

it('input that no longer fits a step beside what waits is refused, and what was let in fits whatever pipes the process gets', async context => {
  const { run, proc, delivered, edit, inputs } = await harness(context)
  await run('spawn', { pid: 'p', wasi: true, argv: ['p'] }, { waitReason: 'stdin', stdout: '', stdoutDelta: '' })
  const type = (data: string, more: Row = {}) => run('deliver', { pid: 'p', kind: 'stdin', data, ...more }, { waitReason: 'stdin' })
  const waiting = () => (proc('p').inbox as Row[]).map(d => (d.data as string).length)
  const step = async () => { await run('step', { pid: 'p' }, { waitReason: 'stdin' }); return delivered().map(d => d.data as string) }
  await type('a'.repeat(40_000))
  await expect(type('b'.repeat(40_000))).rejects.toThrow('proc:inbox_full')
  await expect(type('b'.repeat(40_000), { step: true })).rejects.toThrow('proc:inbox_full')
  // Bytes count, not characters: each of these takes six.
  await expect(type('\u0001'.repeat(5_000))).rejects.toThrow('proc:inbox_full')
  await type('b'.repeat(8_000))
  expect(await step()).toEqual(['a'.repeat(40_000), 'b'.repeat(8_000)])
  await type('c'.repeat(40_000), { step: true })
  expect([delivered().length, waiting()]).toEqual([1, []])
  await expect(type('d'.repeat(70_000))).rejects.toThrow('proc:inbox_full')
  await expect(run('deliver', { pid: 'p', kind: 'message', data: 'd'.repeat(70_000), step: true })).rejects.toThrow('proc:inbox_full')

  // As much as is let in, and every pipe a tree has: one step takes it, whole.
  let most = 40_000
  for (let more = 16_384; more >= 1; more >>= 1) {
    await type('e'.repeat(most + more)).then(async () => { most += more; await step() }, () => {})
  }
  await type('e'.repeat(most))
  await expect(type('f')).rejects.toThrow('proc:inbox_full')
  expect(most).toBeGreaterThan(48_000)
  edit((_, state) => {
    state.pipes = Object.fromEntries(Array.from({ length: 64 }, (_, i) => [`${'p'.repeat(64)}:${100_000 + i}`, { data: ROOT(i), bytes: 1, readers: ['p'], writers: ['p'] }]))
  })
  expect(await step()).toEqual(['e'.repeat(most)])
  expect((inputs.at(-1)!.quantum as Row).pipes).toHaveLength(64)
})

it('a signal or a new window size drops no input that waits, however many entries wait', async context => {
  const { run, proc, delivered } = await harness(context)
  await run('spawn', { pid: 'p' })
  for (let i = 0; i < 128; i++) await run('deliver', { pid: 'p', data: `${i};` })
  await expect(run('deliver', { pid: 'p', data: 'one more' })).rejects.toThrow('proc:inbox_full')
  await run('resize', { pid: 'p', cols: 100, rows: 40 })
  await run('signal', { pid: 'p', signal: 'SIGINT' })
  // A signal that is still pending stays pending once, as on Linux: keys held down pile up nothing
  await run('resize', { pid: 'p', cols: 101, rows: 41 })
  for (let i = 0; i < 5; i++) await run('signal', { pid: 'p', signal: 'SIGINT' })
  expect(proc('p').inbox).toHaveLength(130)
  await run('step', { pid: 'p' })
  const got = delivered()
  expect(got.filter(d => d.kind === 'signal').map(d => d.signal)).toEqual(['SIGINT', 'SIGWINCH'])
  expect(got.filter(d => d.kind === 'stdin').map(d => d.data)).toEqual(Array.from({ length: 128 }, (_, i) => `${i};`))
  expect(proc('p')).toMatchObject({ inbox: [], tty: { cols: 101, rows: 41 } })
  // Taken, it can come again
  await run('signal', { pid: 'p', signal: 'SIGINT', step: true })
  expect(delivered().map(d => d.signal)).toEqual(['SIGINT'])
})

it('a receipt that no step could take is refused, and the request still waits for one', async context => {
  const { run, proc, delivered } = await harness(context)
  const request = { id: 'r1', method: 'GET', url: 'https://example.com/' }
  const waiting = { status: 'suspended', waitReason: 'http:r1', httpRequest: request }
  for (const [pid, length] of [['big', 64_000], ['small', 100]] as const) {
    await run('spawn', { pid, wasi: true, argv: ['p'], env: { A: 'a'.repeat(length) } }, waiting)
    expect(proc(pid).httpRequest).toEqual(request)
    const { checkpointRoot, incarnation, pendingContinuation } = proc(pid)
    const answer = run('deliver', {
      pid, kind: 'http', requestId: 'r1', step: true,
      fence: { incarnation: incarnation!, expectedCheckpointRoot: checkpointRoot!, consumedStepId: (pendingContinuation as Row).stepId! },
      data: { format: 'chronolog-http-response/v2', id: 'r1', requestDigest: createHash('sha256').update('chronolog/http/request/v2:' + canonicalJson(request)).digest('hex'),
        origin: 'https://example.com', approval: 'once', via: 'direct', fetchedAtMs: 1, signer: OWNER, logId: LOG, status: 200, sha256: 'c'.repeat(64), base64: 'A'.repeat(5_000) },
    })
    if (pid === 'big') {
      await expect(answer).rejects.toThrow('proc:inbox_full')
      expect(proc(pid)).toMatchObject({ httpRequest: request, inbox: [] })
    } else {
      await answer
      expect(delivered().map(d => d.kind)).toEqual(['http'])
    }
  }
})

it('a signal without a name of its own keeps its number', async context => {
  const { run, proc, delivered } = await harness(context)
  await run('spawn', { pid: 'p', wasi: true, argv: ['p'] }, { ...child, spawned: [{ ...child.spawned[0]!, maxFuel: 500_000 }] },
    { ttySignals: [2, 35], waitReason: 'stdin' })
  expect(proc('p').inbox).toMatchObject([{ kind: 'signal', signal: 'SIG35', signo: 35 }, { kind: 'signal', signal: 'SIGINT', signo: 2 }])
  await run('step', { pid: 'p' })
  expect(delivered()).toHaveLength(2)
})
