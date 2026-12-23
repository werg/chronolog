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
  return { run, proc, delivered, digest: () => createHash('sha256').update(canonicalJson(state, { maxDepth: 64, maxBytes: 1 << 24, maxNodes: 1 << 20 })).digest('hex') }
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

it('a parent whose children wrote more than a step takes goes on, with the end of it', async context => {
  const { run, proc, delivered } = await harness(context)
  await run('spawn', { pid: 'p', wasi: true, argv: ['p'] }, { ...child, spawned: [{ ...child.spawned[0]!, maxFuel: 500_000 }], stdout: '', stdoutDelta: '' }, { stdout: '', stdoutDelta: '', stderr: '' })
  const prints = (text: string, err = '') => run('step', { pid: 'p.2' }, { stdout: '', stdoutDelta: text, stderr: err })
  const goesOn = () => run('step', { pid: 'p' }, { waitReason: 'child', waitPid: 2 })
  const output = (data: string, fd = 1) => ({ kind: 'output', fd, data })
  // What fits goes to it whole.
  for (const digit of '0123') await prints(digit.repeat(15_000))
  await goesOn()
  expect(delivered()).toEqual([output([...'0123'].map(digit => digit.repeat(15_000)).join(''))])
  // Of more, the last 32,768 units, 32 of them for the delivery. The signal stays.
  await run('signal', { pid: 'p', signal: 'SIGUSR1' })
  for (const digit of '45678') await prints(digit.repeat(15_000))
  // No step could be given more than this.
  expect((proc('p').inbox as Row[]).map(d => (d.data as string | undefined)?.length)).toEqual([undefined, 65_504])
  await goesOn()
  expect(delivered()).toEqual([expect.objectContaining({ kind: 'signal' }), output('6'.repeat(2_736) + '7'.repeat(15_000) + '8'.repeat(15_000))])
  expect(proc('p').inbox).toEqual([])
  // Characters of two units and four bytes: none is halved.
  for (let i = 0; i < 3; i++) await prints('\u{1f600}'.repeat(8_000))
  await prints('9')
  await goesOn()
  expect(delivered()).toEqual([output('\u{1f600}'.repeat(8_175) + '9')])
  // Characters JSON writes as six.
  for (let i = 0; i < 4; i++) await prints('\u0001'.repeat(5_000))
  await goesOn()
  expect(delivered()).toEqual([output('\u0001'.repeat(8_160))])
  // Both streams in turn: the oldest goes first.
  for (let i = 0; i < 12; i++) await prints(i % 2 === 0 ? 'o'.repeat(6_000) : '', i % 2 === 0 ? '' : 'e'.repeat(6_000))
  await goesOn()
  expect(delivered()).toEqual([output('o'.repeat(2_576)), ...[2, 1, 2, 1, 2].map(fd => output((fd === 1 ? 'o' : 'e').repeat(6_000), fd))])
})
