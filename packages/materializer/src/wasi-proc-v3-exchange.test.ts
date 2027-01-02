// `/dev/http` (docs/PROC_HTTP.md): what a program sees of its exchanges with the outside is the same in one step and in many, and on a device
// that has only the checkpoint, whatever way the parts of an answer come.
import { afterEach, describe, expect, it } from 'vitest'
import { bytesToBase64, bytesToHex, decodeUtf8, sha256Sync, utf8 } from '@chronolog/canonical'
import { casRef, computeBlobDagHash, parseCasRef, putBlobDag, readBlobDag, readCasClosure } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { requestDigest, type AnswerPart } from './wasi-exchange.js'
import { clearWarmContinuationInstances, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import { $, drop, fork, job, num, oneShot, program, proves, type Step } from './wasi-job-test-fixture.js'

afterEach(() => { clearWarmContinuationInstances() })

const m = '(local.get $m)', other = '(local.get $s)'
const open = (local = '$m', flags = 0) => `(local.set ${local} (call $open '/dev/http' (i32.const ${flags})))`
const put = (fd: string, text: string) => num(`(call $put ${fd} '${text}')`)
const URL = 'https://a.example/x', GET = `{"method":"GET","url":"${URL}"}\n`
/** The same with how many bytes it took, which `$put` leaves at 8. */
const count = (fd: string, text: string) => `(local.set $n (call $put ${fd} '${text}')) ${num('(i32.load (i32.const 8))')} ${num('(local.get $n)')}`
/** Polls `fds` for reading, with a time limit in milliseconds if there is one: the errno, and how many there are. */
const poll = (fds: string[], ms?: number) => `(memory.fill (i32.const 700) (i32.const 0) (i32.const 192))
  ${fds.map((fd, i) => `(i32.store8 (i32.const ${708 + 48 * i}) (i32.const 1)) (i32.store (i32.const ${716 + 48 * i}) ${fd})`).join('\n')}
  ${ms === undefined ? '' : `(i32.store (i32.const ${716 + 48 * fds.length}) (i32.const 1)) (i64.store (i32.const ${724 + 48 * fds.length}) (i64.const ${ms * 1_000_000}))`}
  ${num($('poll', 700, 900, fds.length + (ms === undefined ? 0 : 1), 1000))} ${num('(i32.load (i32.const 1000))')}`

const head = (status = 200): AnswerPart => ({ head: { status, headers: [['content-type', 'text/plain']], url: URL } })
const HEAD = `{"headers":[["content-type","text/plain"]],"status":200,"url":"${URL}"}\n`
const data = (text: string): AnswerPart => ({ data: bytesToBase64(utf8(text)), size: utf8(text).byteLength })
const END: AnswerPart = { end: true }
type Answers = [id: number, n: number, ...parts: AnswerPart[]][]
const http = (answers: Answers) => ({ kind: 'http', data: JSON.stringify(answers.map(([id, n, ...parts]) => ({ id, n, parts }))) })

interface Told { readonly outputs: WasiProcV3QuantumOutput[]; readonly waits: WasiProcV3QuantumOutput[]; readonly end: WasiProcV3QuantumOutput }
/** A job that gets the next of `deliveries` each time that it waits. */
async function talk(step: Step, deliveries: readonly Answers[], quantumFuel: number, cold: boolean): Promise<Told> {
  const outputs = [await step({ quantumFuel }, cold)], waits: WasiProcV3QuantumOutput[] = [], left = [...deliveries]
  for (;;) {
    const last = outputs.at(-1)!
    if (last.status === 'exited' || outputs.length > 5000) return { outputs, waits, end: last }
    const waiting = last.waitReason !== 'quantum'
    if (waiting) waits.push(last)
    if (waiting && left.length === 0) return { outputs, waits, end: last }
    outputs.push(await step({ quantumFuel, checkpointRoot: last.checkpointRoot!, ...(waiting ? { deliveries: [http(left.shift()!)] } : {}) }, cold))
  }
}
/** The same in one step after each delivery, in many, and on devices that have only the checkpoints. */
async function talks(body: string, deliveries: readonly Answers[], quantumFuel = 50): Promise<Told> {
  const step = await job(program(body)), whole = await talk(step, deliveries, 100_000_000, false)
  const cut = await talk(step, deliveries, quantumFuel, false), loaded = await talk(step, deliveries, quantumFuel, true)
  const seen = ({ outputs: _, waits, end }: Told) => [...waits, end].map(({ status, waitReason, stdout, exitCode, exchanges, cumulativeFuelUsed }) => ({ status, waitReason, stdout, exitCode, exchanges, cumulativeFuelUsed }))
  expect(seen(cut)).toEqual(seen(whole))
  expect(cut.outputs.length).toBeGreaterThan(whole.outputs.length)
  expect(loaded).toEqual(cut)
  return whole
}

describe('an exchange', () => {
  it('goes out with the last byte of its request, and its answer is read as it comes', async () => {
    const text = `{"method":"post","url":"HTTPS://A.Example/x?q=1#top","headers":[["Accept"," text/plain "],["Host","b"],["Cookie","a=b"],["Sec-Fetch-Mode","cors"]],"length":5}\nhe`
    const { waits, end } = await talks(`${open()} ${put(m, text)} ${count(m, 'llomore')} ${put(m, 'more')} ${$('all', m)}`,
      [[[1, 0, head(), data('one ')]], [[1, 2, data('two ')], [2, 0, END]], [[1, 3, data('three'), END]]])
    const body = { sha256: bytesToHex(sha256Sync(utf8('hello'))), size: 5 }, headers = [['accept', 'text/plain']] as const
    const asks = { method: 'POST', url: 'https://a.example/x?q=1', headers }
    expect(waits.map(({ exchanges }) => exchanges)).toEqual([[0, 0, 0], [2, 4, 4], [3, 8, 8]].map(([n, got, taken]) =>
      [{ id: 1, digest: requestDigest(asks, body), ...asks, body: { refs: [casRef(computeBlobDagHash(utf8('hello')))], bytes: 5 }, n, got, taken }]))
    expect(waits.map(({ waitReason }) => waitReason)).toEqual(['input', 'input', 'input'])
    expect(waits[1]!.stdout).toBe(`0 3 0 64 ${HEAD}one `)
    expect(end).toMatchObject({ status: 'exited', exitCode: 0, stdout: `0 3 0 64 ${HEAD}one two threeEOF ` })
    expect(end.exchanges).toBeUndefined()
  })

  it('has its large headers and its body in the store', async () => {
    const step = await job(program(`${open()} ${put(m, `{"method":"PUT","url":"${URL}","headers":[["a","${'v'.repeat(3000)}"]],"length":2}\nab`)} ${$('all', m)}`))
    const [asked] = (await step({ quantumFuel: 100_000 })).exchanges!
    const read = async (ref: string) => decodeUtf8((await readBlobDag(step.cas, parseCasRef(ref), 'public'))!), { headers, body } = asked!
    if (!('ref' in headers)) throw new Error('the headers are in the record')
    expect(body).toMatchObject({ refs: [expect.any(String)], bytes: 2 })
    expect(await read(body!.refs[0]!)).toBe('ab')
    const text = await read(headers.ref)
    expect(JSON.parse(text)).toEqual([['a', 'v'.repeat(3000)]])
    expect(headers.size).toBe(text.length)
  })

  it('takes each part once and in order, however often it is delivered', async () => {
    const { end } = await talks(`${open()} ${put(m, GET)} ${$('all', m)}`, [[[1, 0, head(), data('a')]], [[1, 0, head(), data('a')]], [[1, 5, data('z')]], [[1, 1, data('a'), data('b'), END]], ])
    expect(end).toMatchObject({ status: 'exited', stdout: `0 ${HEAD}abEOF ` })
  })

  it('waits for two at once with poll, and for a time limit beside', async () => {
    const twice = `${open()} ${open('$s')} ${put(m, GET)} ${put(other, GET)}`
    const { waits, end } = await talks(`${twice} ${poll([m, other])} ${num('(i32.load (i32.const 916))')} ${$('show', other)} ${poll([m, other], 5000)} ${poll([m], 5000)} ${$('show', m)}`,
      [[[2, 0, { error: 'blocked', detail: 'why' }]], [[1, 0, { error: 'network' }]]])
    expect(waits.map(({ waitTimeoutMs, exchanges }) => [waitTimeoutMs, exchanges!.map(({ id }) => id)])).toEqual([[null, [1, 2]], [5000, [1]]])
    expect(end.stdout).toBe('0 0 0 1 35 {"detail":"why","error":"blocked"}\n0 1 0 1 {"error":"network"}\n')
  })

  it('answers a time limit that is over, and nothing where it does not wait', async () => {
    const step = await job(program(`${open('$m', 4)} ${$('show', m)} ${put(m, GET)} ${$('show', m)} ${poll([m], 20)} ${$('show', m)}`))
    const waits = await step({ quantumFuel: 100_000 })
    expect(waits).toMatchObject({ stdout: 'E6 0 E6 ', waitReason: 'input', waitTimeoutMs: 20 })
  })

  it('fails once an answer that has begun breaks off', async () => {
    const { end } = await talks(`${open()} ${put(m, GET)} ${$('show', m)} ${$('show', m)} ${$('show', m)} ${$('show', m)} ${poll([m])}`, [[[1, 0, head(), data('part'), { error: 'network' }]]])
    expect(end.stdout).toBe(`0 ${HEAD}partE15 E15 E15 0 1 `)
  })

  it('is over with its last descriptor, wherever that is, and what comes later changes nothing', async () => {
    const { waits, end } = await talks(`${open()} ${put(m, GET)} ${drop($('dup2', m, 9, 0))} ${fork(`${drop($('close', 9))} ${$('show', m)}`)} ${drop($('close', m))} ${$('wait', '(local.get $pid)', 0)}
      ${drop($('close', 9))} ${open()} ${put(m, GET)} ${$('all', m)}`, [[[1, 0, head()]], [[1, 1, data('late'), END]], [[2, 0, { error: 'denied' }]]])
    expect(waits.map(({ exchanges }) => exchanges!.map(({ id, n }) => [id, n]))).toEqual([[[1, 0]], [[2, 0]], [[2, 0]]])
    expect(end.stdout).toBe(`0 ${HEAD}0 0 {"error":"denied"}\nEOF `)
  })

  it('goes on for a process in the background after the first has ended', async () => {
    const { waits, end } = await talks(`${fork(`${open()} ${put(m, GET)} ${$('all', m)}`)} ${drop($('yield'))}`, [[[1, 0, { error: 'timeout' }]]])
    expect(waits[0]).toMatchObject({ leader: { exitCode: 0 }, exchanges: [{ id: 1 }] })
    expect(end).toMatchObject({ status: 'exited', exitCode: 0, stdout: '0 {"error":"timeout"}\nEOF ' })
  })

  it('reads 5 MB that came as one blob, of which no checkpoint has a copy', async () => {
    const body = Uint8Array.from({ length: 5_000_000 }, (_, i) => (i * 7 + (i >> 9)) & 0xff), step = await job(program(`${open()} ${put(m, GET)} ${$('show', m)}
      (loop $l (local.set $s (call $get ${m})) (if (i32.gt_s (local.get $s) (i32.const 0)) (then
        (local.set $n (i32.add (i32.mul (local.get $n) (i32.const 31)) (i32.add (local.get $s) (i32.load8_u (i32.const 1500))))) (br $l)))) ${num('(local.get $n)')} ${num(`(i32.sub (i32.const 0) ${other})`)}`))
    let hash = 0
    for (let at = 0, room = new Uint8Array(1024); at < body.byteLength; at += 1024) {
      const part = body.subarray(at, at + 1024)
      room.set(part)
      hash = (Math.imul(hash, 31) + part.byteLength + room[476]!) >>> 0
    }
    const { hash: blob } = await putBlobDag(step.cas, body, 'public')
    const deliveries: Answers[] = [[[1, 0, head()]], [[1, 1, { data: { bodyRef: casRef(blob) }, size: body.byteLength }, END]]]
    const whole = await talk(step, deliveries, 100_000_000, false), cut = await talk(step, deliveries, 50_000, true)
    expect(cut.outputs.length).toBeGreaterThan(5)
    for (const { end } of [whole, cut]) expect(end).toMatchObject({ status: 'exited', stdout: `0 ${HEAD}${hash} 0 ` })
    expect(cut.end.cumulativeFuelUsed).toBe(whole.end.cumulativeFuelUsed)
    const { nodes } = await readCasClosure(step.cas, [parseCasRef(cut.outputs[4]!.checkpointRoot!)])
    expect(nodes.map(({ hash }) => hash)).toContain(blob)
  })

  it('says how much of an answer is unread', async () => {
    const { waits } = await talks(`${open()} ${open('$s')} ${put(m, GET)} ${put(other, GET)} ${$('show', m)} ${$('show', other)}`, [[[1, 0, head(), data('x')]], [[1, 2, data('y'.repeat(2000))]]])
    expect(waits.map(({ exchanges }) => exchanges!.map(({ n, got, taken }) => [n, got, taken]))).toEqual([[[0, 0, 0], [0, 0, 0]], [[2, 1, 1], [0, 0, 0]], [[3, 2001, 1], [0, 0, 0]]])
  })
})

describe('a request', () => {
  it('is refused with a reason where nothing could send it, and the rest of it is dropped', async () => {
    const bad = async (line: string): Promise<string> => {
      const { end, waits } = await talks(`${open()} ${put(m, line)} ${count(m, 'body')} ${$('all', m)}`, [])
      expect(waits).toEqual([])
      return /^0 4 0 (.*)\nEOF $/u.exec(end.stdout!)![1]!
    }
    const refused: [string, object][] = [
      ['GET /\n', { error: 'invalid', detail: 'the first line is not JSON' }],
      [`{"method":"CONNECT","url":"${URL}"}\n`, { error: 'invalid', detail: 'method: CONNECT cannot be sent' }],
      ['{"method":"GET","url":"ftp://a/"}\n', { error: 'invalid', detail: 'url: an http or https address of ASCII characters, without a user' }],
      ['{"method":"GET","url":"https://me@a.example/"}\n', { error: 'invalid', detail: 'url: an http or https address of ASCII characters, without a user' }],
      [`{"method":"GET","url":"${URL}","length":1}\n`, { error: 'invalid', detail: 'GET has no body' }],
      [`{"method":"GET","url":"${URL}","headers":[["a","b\\nc"]]}\n`, { error: 'invalid', detail: 'headers: the value of a' }],
      [`{"method":"GET","url":"${URL}","mode":"cors"}\n`, { error: 'invalid', detail: 'unknown field: mode' }],
      [`{"method":"POST","url":"${URL}","length":67108865}\n`, { error: 'too_large', detail: 'the body is longer than 64 MiB' }],
      [`{"method":"POST","url":"${URL}","length":2000000}\n`, { error: 'too_large', detail: 'the bodies of the open exchanges are larger than the memory of a process' }],
    ]
    for (const [line, answer] of refused) expect(JSON.parse(await bad(line))).toEqual(answer)
  })

  it('keeps a cookie that is a placeholder', async () => {
    const cookie = `a=chronolog-secret-${'0f'.repeat(16)}`
    const { waits } = await talks(`${open()} ${put(m, `{"method":"GET","url":"${URL}","headers":[["Cookie","${cookie}"]]}\n`)} ${$('all', m)}`, [])
    expect(waits[0]!.exchanges![0]!.headers).toEqual([['cookie', cookie]])
  })

  it('can be one of 256', async () => {
    const { end } = await talks(`(loop $l ${open()} (if (i32.gt_s ${m} (i32.const 0)) (then (local.set $n (i32.add (local.get $n) (i32.const 1))) (br $l)))) ${num('(local.get $n)')} ${$('tell', m)}`, [], 1000)
    expect(end.stdout).toBe('256 E33 ')
  })
})

describe('where nobody answers', () => {
  const body = `${open()} ${put(m, `{"method":"POST","url":"${URL}","length":9}\nb`)} ${put(m, 'body')} ${$('all', m)}`
  it('a one-shot run hears that at once', async () => {
    expect(await oneShot(program(body))).toMatchObject({ exitCode: 0, stdout: '0 0 {"error":"offline"}\nEOF ' })
  })
  it('a one-shot run ends at its first request without an answer, and goes on past it when it is made again with one', async () => {
    const asks = (url: string, body: { sha256: string; size: number } | null = null, method = 'GET') => ({ digest: requestDigest({ method, url, headers: [] }, body), method, url, headers: [], body: null })
    const bytes = program(`${open()} ${put(m, GET)} ${$('all', m)} ${open('$s')} ${put(other, `{"method":"POST","url":"${URL}/2","length":2}\nhi`)} ${$('all', other)}`)
    const given = (request: { digest: string; method: string; url: string }, ...parts: AnswerPart[]) => ({ digest: request.digest, method: request.method, url: request.url, parts })
    const run = (...answers: ReturnType<typeof given>[]) => oneShot(bytes, undefined, undefined, { answers: answers as unknown as JsonValue })
    const first = asks(URL), second = { ...asks(`${URL}/2`, { sha256: bytesToHex(sha256Sync(utf8('hi'))), size: 2 }, 'POST'), body: { refs: [casRef(computeBlobDagHash(utf8('hi')))], bytes: 2 } }
    // Nothing else of a run that asks is said
    expect(await run()).toEqual({ asks: first })
    const one = given(first, head(), data('one'), END)
    expect(await run(one)).toEqual({ asks: second })
    expect(await run(one, given(second, { error: 'denied', detail: 'no' }))).toMatchObject({ exitCode: 0, stdout: `0 ${HEAD}oneEOF 0 {"detail":"no","error":"denied"}\nEOF ` })
    // An answer is for the request that it was given to: one that says another time by now is the same, and another address is not
    expect(await run({ ...one, digest: 'f'.repeat(64) })).toEqual({ asks: second })
    expect(await run({ ...one, digest: 'f'.repeat(64), url: `${URL}/3` })).toEqual({ rejected: 'wasi:asked_otherwise' })
    for (const parts of [[], [END], [head()], [head(), { data: '!', size: 1 }, END], [head(), { data: 'aGk=', size: 3 }, END], [{ error: 'denied' }, END], [head(), { ...END, data: null } as never], [{ ...head(), end: true } as never, END]]) {
      expect(await run(given(first, ...parts))).toEqual({ rejected: 'wasi:invalid_input' })
    }
  })
  it('a one-shot run is refused an answer whose head is more than a line may hold', async () => {
    const digest = requestDigest({ method: 'GET', url: URL, headers: [] }, null)
    const run = (headers: [string, string][]) => oneShot(program(`${open()} ${put(m, GET)} ${$('tell', m)}`), undefined, undefined,
      { answers: [{ digest, method: 'GET', url: URL, parts: [{ head: { status: 200, headers, url: URL } }, END] }] as unknown as JsonValue })
    expect(await run([['a', 'b']])).toMatchObject({ exitCode: 0 })
    for (const headers of [Array.from({ length: 2000 }, (): [string, string] => ['a', 'b']), [['a', 'b'.repeat(1 << 20)]] as [string, string][]]) {
      expect(await run(headers)).toEqual({ rejected: 'wasi:invalid_input' })
    }
  })
  it('a one-shot run may be given 64 MiB of answers by reference', async () => {
    const bytes = new Uint8Array(5 * 1024 * 1024).fill(7), bodyRef = casRef(computeBlobDagHash(bytes)), digest = requestDigest({ method: 'GET', url: URL, headers: [] }, null)
    const run = (parts: number) => oneShot(program(`${open()} ${put(m, GET)}`), undefined, async cas => { await putBlobDag(cas, bytes, 'public'); return {} },
      { answers: [{ digest, method: 'GET', url: URL, parts: [head(), ...Array.from({ length: parts }, () => ({ data: { bodyRef }, size: bytes.length })), END] }] as unknown as JsonValue })
    expect(await run(12)).toMatchObject({ exitCode: 0 })
    expect(await run(13)).toEqual({ rejected: 'wasi:invalid_input' })
  })
  it('a proof is refused', async () => {
    await expect(proves(body)).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:/dev/http')
  })
  it('the copy of a job hears of what the job had asked that nobody knows', async () => {
    const step = await job(program(`${open()} ${open('$s')} ${put(m, GET)} ${put(other, GET)} ${$('show', m)} ${$('all', m)} ${$('all', other)}`))
    const asked = await step({ quantumFuel: 100_000 }), begun = await step({ quantumFuel: 100_000, checkpointRoot: asked.checkpointRoot!, deliveries: [http([[1, 0, head()]])] })
    expect(await step({ quantumFuel: 100_000, checkpointRoot: begun.checkpointRoot!, forked: true })).toMatchObject({ status: 'exited', stdout: `0 0 ${HEAD}E15 {"error":"uncertain"}\nEOF ` })
    // The job itself goes on
    expect(await step({ quantumFuel: 100_000, checkpointRoot: begun.checkpointRoot!, deliveries: [http([[1, 1, END], [2, 0, { error: 'denied' }]])] })).toMatchObject({ status: 'exited', stdout: `0 0 ${HEAD}EOF {"error":"denied"}\nEOF ` })
  })
})
