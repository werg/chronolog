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
  /** As a state that another program left. */
  const edit = (change: (row: Row) => void) => {
    const next = structuredClone(state) as unknown as { procs: { p: Row } }
    change(next.procs.p)
    state = next
  }
  return { run, proc, delivered, edit, digest: () => createHash('sha256').update(canonicalJson(state, { maxDepth: 64, maxBytes: 1 << 24, maxNodes: 1 << 20 })).digest('hex') }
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

it('of steps whose output was not cut it keeps what it kept before', async context => {
  const { run, digest } = await harness(context)
  let out = '', err = ''
  await run('spawn', { pid: 'p', wasi: true, argv: ['p'] }, { ...child, stdout: '> ', stdoutDelta: '> ', stderr: 'é' }, { stdout: 'a', stdoutDelta: 'a', stderr: 'b' })
  for (let i = 0; i < 6; i++) {
    const text = `${i} \u{1f600}é\n`.repeat(i === 5 ? 1_000 : i)
    out += text
    err += text
    await run('step', { pid: 'p.2' }, { stdout: out, stdoutDelta: text, stderr: i === 3 ? 'other' : err })
  }
  await run('fork', { pid: 'p.2', childPid: 'past', fromStep: 3 })
  await run('fork', { pid: 'p.2', childPid: 'same' })
  await run('step', { pid: 'p.2' }, { rewound: true, waitReason: 'pipe', checkpointRoot: ROOT(1008), stdout: '', stdoutDelta: '', stderr: '' })
  await run('deliver', { pid: 'p.2', kind: 'message', data: 'x', step: true }, { status: 'exited', exitCode: 0, stdout: out + '!', stdoutDelta: '!', stderr: err + '!' }, { stdout: '> done', stdoutDelta: 'done' })
  await run('signal', { pid: 'past', signal: 'SIGKILL' })
  // The digest of the state the program of Chronolog 0.3.5 makes of the same commands.
  expect(digest()).toBe('b6927598f289e432f8170a27c3b735fe0033a3474655030dc92931580e974374')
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

it('input that no longer fits a step beside what waits is refused, and what an earlier program let in goes over several', async context => {
  const { run, proc, delivered, edit } = await harness(context)
  await run('spawn', { pid: 'p', wasi: true, argv: ['p'] }, { waitReason: 'stdin', stdout: '', stdoutDelta: '' })
  const type = (data: string, more: Row = {}) => run('deliver', { pid: 'p', kind: 'stdin', data, ...more }, { waitReason: 'stdin' })
  const waiting = () => (proc('p').inbox as Row[]).map(d => (d.data as string).length)
  const step = async () => { await run('step', { pid: 'p' }, { waitReason: 'stdin' }); return delivered().map(d => d.data as string) }
  await type('a'.repeat(40_000))
  await expect(type('b'.repeat(40_000))).rejects.toThrow('proc:inbox_full')
  await expect(type('b'.repeat(40_000), { step: true })).rejects.toThrow('proc:inbox_full')
  // Bytes count, not characters: each of these takes six.
  await expect(type('\u0001'.repeat(5_000))).rejects.toThrow('proc:inbox_full')
  await type('b'.repeat(20_000))
  expect(await step()).toEqual(['a'.repeat(40_000), 'b'.repeat(20_000)])
  await type('c'.repeat(40_000), { step: true })
  expect([delivered().length, waiting()]).toEqual([1, []])
  await expect(type('d'.repeat(70_000))).rejects.toThrow('proc:inbox_full')
  await expect(run('deliver', { pid: 'p', kind: 'message', data: 'd'.repeat(70_000), step: true })).rejects.toThrow('proc:inbox_full')

  // What the program before this one let in: whole pieces, as many as fit; one that fits no step in
  // parts; a message like that, which nothing can take, is left out and named.
  const piece = (letter: string, length: number, kind = 'stdin') => ({ kind, data: letter.repeat(length), author: OWNER, opId: letter.repeat(64), timestampMs: 1 })
  edit(p => { p.inbox = [piece('a', 40_000), piece('b', 40_000), piece('c', 10_000), piece('d', 150_000), piece('e', 70_000, 'message'), piece('f', 5)] })
  await expect(type('x')).rejects.toThrow('proc:inbox_full')
  expect(await step()).toEqual(['a'.repeat(40_000)])
  const [b, c, ...parts] = await step()
  expect([b, c]).toEqual(['b'.repeat(40_000), 'c'.repeat(10_000)])
  while ((proc('p').inbox as Row[]).length > 0) parts.push(...await step())
  expect(parts.join('')).toBe('d'.repeat(150_000) + 'f'.repeat(5))
  await type('x', { step: true })
  expect(delivered()).toHaveLength(1)
})
