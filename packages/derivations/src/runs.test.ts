/* eslint-disable @typescript-eslint/no-explicit-any -- the vectors, and a reader that takes nothing from runs.ts, types included */
import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { generateMlKemKeyPair, mlkemDecapsulate, mlkemSealBase } from '@chronolog/crypto'
import {
  encodeRunWork, makeOpening, MAX_RUN_CONTENT_BYTES, openOutput, openWork, openWorkWith, readOpening, readRunRequest, readRunWork, RUN_BOX_OVERHEAD,
  runCommitment, runDraftId, runRequest, runRequestId, runSalt, saidOf, saidUndelivered, sealOutput, sealWork, unitsOf,
  type RunOutput, type RunRequest, type RunWork,
} from './runs.js'

// ---------------------------------------------------------------------------
// A second reader of §3, written from the document on node:crypto. It shares nothing with runs.ts; only
// ML-KEM itself is the same code.
// ---------------------------------------------------------------------------

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex')
const raw = (digits: string) => Buffer.from(digits, 'hex')
const sha = (...parts: (string | Uint8Array)[]) => createHash('sha256').update(Buffer.concat(parts.map(part => Buffer.from(part as Uint8Array)))).digest()

/** JSON with its keys in order. */
const inOrder = (value: any): string =>
  Array.isArray(value) ? `[${value.map(inOrder).join(',')}]`
    : value !== null && typeof value === 'object' ? `{${Object.keys(value).sort().map(name => `${JSON.stringify(name)}:${inOrder(value[name])}`).join(',')}}`
      : JSON.stringify(value)

const without = (value: Record<string, unknown>, ...names: string[]) => Object.fromEntries(Object.entries(value).filter(([name]) => !names.includes(name)))

/** RFC 9180 §5.1, base mode: the key and nonce of ML-KEM-768 (0x0041), HKDF-SHA256 (1) and AES-256-GCM (2). */
function hpke(shared: Uint8Array, info: string) {
  const suite = Buffer.concat([Buffer.from('HPKE'), Buffer.from([0, 0x41, 0, 1, 0, 2])]), version = Buffer.from('HPKE-v1')
  const mac = (key: Uint8Array, ...parts: Uint8Array[]) => createHmac('sha256', key).update(Buffer.concat(parts)).digest()
  const extract = (salt: Uint8Array, label: string, ikm: Uint8Array) => mac(salt, version, suite, Buffer.from(label), ikm)
  const none = Buffer.alloc(0)
  const context = Buffer.concat([Buffer.from([0]), extract(none, 'psk_id_hash', none), extract(none, 'info_hash', Buffer.from(info))])
  const secret = extract(shared, 'secret', none)
  const expand = (label: string, length: number) => mac(secret, Buffer.from([0, length]), version, suite, Buffer.from(label), context, Buffer.from([1])).subarray(0, length)
  return { key: expand('key', 32), nonce: expand('base_nonce', 12) }
}
function gcmOpen(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, sealed: Uint8Array) {
  const cipher = createDecipheriv('aes-256-gcm', key, nonce).setAAD(aad).setAuthTag(sealed.subarray(-16))
  return Buffer.concat([cipher.update(sealed.subarray(0, -16)), cipher.final()])
}
function gcmSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, text: Uint8Array) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad)
  return Buffer.concat([cipher.update(text), cipher.final(), cipher.getAuthTag()])
}
const keyFor = (key: Uint8Array, purpose: string) => Buffer.from(hkdfSync('sha256', key, '', purpose, 32))

const second = {
  runId: ({ fn, inputs, context, answers }: any) => hex(sha(`chronolog-run-record/v1\0${inOrder({ fn, inputs, context, answers })}`)),
  requestId: (request: any) => hex(sha(`chronolog-run-request/v1\0${inOrder(without(request, 'format'))}`)),
  draftId: (request: any) => hex(sha(`chronolog-run-draft/v1\0${inOrder(without(request, 'format', 'work'))}`)),
  salt: (key: Uint8Array | null) => key === null ? Buffer.alloc(32) : keyFor(key, 'chronolog-run-salt/v1'),
  commitment: (salt: Uint8Array, runId: string) => hex(sha('chronolog-run-commit/v1\0', salt, raw(runId))),
  said(salt: Uint8Array, result: Uint8Array, units: number) {
    const count = Buffer.alloc(8)
    count.writeBigUInt64BE(BigInt(units))
    return hex(Buffer.concat([sha('chronolog-run-result/v1\0', salt, result), count]))
  },
  unwrap(seed: Uint8Array, enc: Uint8Array, wrap: Uint8Array, purpose: string, aad: Uint8Array) {
    const { key, nonce } = hpke(mlkemDecapsulate(Uint8Array.from(seed), Uint8Array.from(enc)), purpose)
    return gcmOpen(key, nonce, aad, wrap)
  },
  box(box: Uint8Array, seed: Uint8Array, draftId: string) {
    const at = Buffer.from(box), tag = 'chronolog-run-box/v1\0'
    expect(at.subarray(0, tag.length).toString()).toBe(tag)
    const [enc, wrap, nonce, sealed] = [[0, 1088], [1088, 1136], [1136, 1148], [1148]].map(([from, to]) => at.subarray(tag.length + from!, to === undefined ? undefined : tag.length + to))
    const key = this.unwrap(seed, enc!, wrap!, 'chronolog-run-box/v1', raw(draftId))
    return { key, text: gcmOpen(keyFor(key, 'chronolog-run-input/v1'), nonce!, raw(draftId), sealed!).toString() }
  },
  output(content: Uint8Array, key: Uint8Array, requestId: string) {
    const at = Buffer.from(content), tag = 'chronolog-run-output/v1\0'
    expect(at.subarray(0, tag.length).toString()).toBe(tag)
    const body = at.subarray(tag.length)
    return gcmOpen(keyFor(key, 'chronolog-run-output/v1'), body.subarray(0, 12), raw(requestId), body.subarray(12)).toString()
  },
}

// ---------------------------------------------------------------------------
// Vectors
// ---------------------------------------------------------------------------

const file = fileURLToPath(new URL('./runs.vectors.json', import.meta.url))
const vectors = JSON.parse(readFileSync(file, 'utf8')) as { about: string; given: any; gives: any }
const { given } = vectors
const work = given.work as RunWork
const output = given.output as Pick<RunOutput, 'output' | 'nodes'>
const terms = { maxFuel: given.maxFuel as number, runs: { mode: 'trusted', executor: given.executor as string } } as const
const executor = generateMlKemKeyPair(Uint8Array.from(raw(given.executorSeed)))
const checker = generateMlKemKeyPair(Uint8Array.from(raw(given.checkerSeed)))
const result = Uint8Array.from(raw(given.resultOfRun))
const runIdOf = (record: unknown) => second.runId(record)
const runId = second.runId(work.record)

afterEach(() => { vi.restoreAllMocks() })

/** Random bytes that everybody can make again. The code has no way in for them, so they take the place of the platform's. */
function fixedDraws() {
  let draw = 0
  vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(((view: Uint8Array) => {
    const counter = Buffer.alloc(4)
    for (let at = 0; at < view.length; at += 32) {
      counter.writeUInt32BE(draw++)
      view.set(sha(given.draws, counter).subarray(0, view.length - at), at)
    }
    return view
  }) as never)
}

async function compute() {
  fixedDraws()
  const openRequest = runRequest({ run: runId, sealed: false, ...terms }, given.workRef)
  const sealed = await sealWork(work, runId, terms, executor.publicKey)
  const request = runRequest(sealed.draft, given.workRef), requestId = runRequestId(request)
  return {
    runId,
    public: {
      work: new TextDecoder().decode(encodeRunWork(work)), request: openRequest, draftId: runDraftId(openRequest), requestId: runRequestId(openRequest),
      output: new TextDecoder().decode(await sealOutput(null, runRequestId(openRequest), output)),
      said: hex(saidOf(runSalt(null), result, unitsOf(output.output, given.maxFuel))),
    },
    sealed: {
      key: hex(sealed.key), salt: hex(sealed.salt), request, draftId: runDraftId(request), requestId,
      box: Buffer.from(sealed.box).toString('base64'),
      output: Buffer.from(await sealOutput(sealed.key, requestId, output)).toString('base64'),
      opening: new TextDecoder().decode(await makeOpening(requestId, sealed.key, [{ to: given.checker, key: checker.publicKey }])),
      said: hex(saidOf(sealed.salt, result, unitsOf(output.output, given.maxFuel))),
    },
  }
}

describe('the vectors of run requests', () => {
  beforeAll(async () => {
    if (process.env.WRITE_RUN_VECTORS !== '1') return
    vectors.gives = JSON.parse(JSON.stringify(await compute()))
    vi.restoreAllMocks()
    writeFileSync(file, `${JSON.stringify(vectors, null, 2)}\n`)
  })

  it('are what the code gives', async () => {
    expect(vectors.gives, 'run this file once with WRITE_RUN_VECTORS=1').not.toBeNull()
    expect(JSON.parse(JSON.stringify(await compute()))).toEqual(vectors.gives)
  })

  it('say the same to a reader that shares no code with it', () => {
    const { public: open, sealed } = vectors.gives
    expect(vectors.gives.runId).toBe(runId)

    expect(open.work).toBe(inOrder(given.work))
    expect(open.output).toBe(inOrder({ format: 'chronolog-run-output/v1', ...given.output }))
    expect(open.request).toEqual({ format: 'chronolog-run-request/v1', run: runId, work: given.workRef, sealed: false, ...terms })
    expect([open.draftId, open.requestId]).toEqual([second.draftId(open.request), second.requestId(open.request)])
    expect(open.said).toBe(second.said(Buffer.alloc(32), result, 123456))

    const { key, text } = second.box(Buffer.from(sealed.box, 'base64'), raw(given.executorSeed), sealed.draftId)
    expect([hex(key), text]).toEqual([sealed.key, inOrder(given.work)])
    expect(hex(second.salt(key))).toBe(sealed.salt)
    expect(sealed.request).toEqual({
      format: 'chronolog-run-request/v1', run: second.commitment(second.salt(key), runId), work: given.workRef, sealed: true, ...terms,
    })
    expect([sealed.draftId, sealed.requestId]).toEqual([second.draftId(sealed.request), second.requestId(sealed.request)])
    expect(second.output(Buffer.from(sealed.output, 'base64'), key, sealed.requestId)).toBe(open.output)
    expect(sealed.said).toBe(second.said(second.salt(key), result, 123456))

    const opening = JSON.parse(sealed.opening)
    expect(inOrder(opening)).toBe(sealed.opening)
    expect(opening).toMatchObject({ format: 'chronolog-run-opening/v1', request: sealed.requestId, wraps: [{ to: given.checker }] })
    const { enc, wrap } = opening.wraps[0]
    expect(hex(second.unwrap(raw(given.checkerSeed), Buffer.from(enc, 'base64'), Buffer.from(wrap, 'base64'), 'chronolog-run-opening/v1', raw(sealed.requestId + given.checker)))).toBe(sealed.key)
  })
})

// ---------------------------------------------------------------------------
// Behaviour
// ---------------------------------------------------------------------------

const ask = async (of: RunWork = work, by = terms) => {
  const sealed = await sealWork(of, second.runId(of.record), by, executor.publicKey)
  const request = runRequest(sealed.draft, given.workRef)
  return { ...sealed, request, id: runRequestId(request) }
}
/** What a promise was refused with. */
const refusal = async (pending: Promise<unknown>) => pending.then(() => 'none', (error: Error & { code?: string }) => error.code ?? error.message)
const flipped = (bytes: Uint8Array, at: number) => { const other = bytes.slice(); other[at]! ^= 1 << (at % 8); return other }

describe('a sealed request', () => {
  it('opens for the executor and, with an opening, for a checker: the same key, work and salt', async () => {
    const { key, salt, request, box, id } = await ask()
    const mine = await openWork(request, box, executor.secretKey, runIdOf)
    expect(mine).toEqual({ key, salt, work })
    const shown = await readOpening(await makeOpening(id, mine.key!, [{ to: given.checker, key: checker.publicKey }]), id, given.checker, checker.secretKey)
    expect(await openWorkWith(shown, request, box, runIdOf)).toEqual(mine)
    expect(await openOutput(shown, id, await sealOutput(mine.key, id, output))).toEqual({ format: 'chronolog-run-output/v1', ...output })
  })

  it('refuses a box with any byte changed, one cut short and one grown', async () => {
    const { request, box, key } = await ask()
    const body = RUN_BOX_OVERHEAD - 28
    // The tag, the encapsulation and the wrap are the executor's to open; what comes after opens with the key as well, and much faster
    for (let at = 0; at < body; at++) expect(await refusal(openWork(request, flipped(box, at), executor.secretKey, runIdOf)), `byte ${at}`).toBe('unreadable')
    for (let at = body; at < box.length; at++) expect(await refusal(openWorkWith(key, request, flipped(box, at), runIdOf)), `byte ${at}`).toBe('unreadable')
    for (const other of [new Uint8Array(0), box.subarray(0, RUN_BOX_OVERHEAD - 1), box.subarray(0, -1), new Uint8Array([...box, 0])]) {
      expect(await refusal(openWork(request, other, executor.secretKey, runIdOf))).toBe('unreadable')
    }
  }, 180_000)

  it('opens under its own request alone, and for its executor alone', async () => {
    const { request, box, key } = await ask()
    const others: RunRequest[] = [
      { ...request, maxFuel: request.maxFuel + 1 }, { ...request, run: '0'.repeat(64) }, { ...request, runs: { mode: 'trusted', executor: given.checker } },
    ]
    for (const other of others) {
      expect(await refusal(openWork(other, box, executor.secretKey, runIdOf))).toBe('unreadable')
      expect(await refusal(openWorkWith(key, other, box, runIdOf))).toBe('unreadable')
    }
    expect(await refusal(openWork(request, box, checker.secretKey, runIdOf))).toBe('unreadable')
    expect(await refusal(openWork(request, (await ask()).box, executor.secretKey, runIdOf))).toBe('unreadable')
  })

  /** A box as a liar makes it: whatever the request commits to. */
  const liar = async (run: string, key: Uint8Array, text: string) => {
    const draft = { run, sealed: true, ...terms }, aad = Uint8Array.from(raw(second.draftId(draft)))
    const { encapsulatedKey, ciphertext } = await mlkemSealBase(executor.publicKey, key, new TextEncoder().encode('chronolog-run-box/v1'), aad)
    const nonce = Buffer.alloc(12, 7)
    const box = Uint8Array.from(Buffer.concat([
      Buffer.from('chronolog-run-box/v1\0'), encapsulatedKey, ciphertext, nonce, gcmSeal(keyFor(key, 'chronolog-run-input/v1'), nonce, aad, Buffer.from(text)),
    ]))
    return openWork(runRequest(draft, given.workRef), box, executor.secretKey, runIdOf)
  }

  it('refuses a key or a run that the request was not made with', async () => {
    const one = new Uint8Array(32).fill(1), two = new Uint8Array(32).fill(2), text = inOrder(given.work)
    expect((await liar(second.commitment(second.salt(one), runId), one, text)).work).toEqual(work)
    // Two keys for one box: one of its two readers stands here, with a key that isn't the one committed to
    expect(await refusal(liar(second.commitment(second.salt(two), runId), one, text))).toBe('other_run')
    expect(await refusal(liar(runId, one, text))).toBe('other_run')
    const other = inOrder({ ...given.work, record: { ...given.work.record, inputs: { argv: [] } } })
    expect(await refusal(liar(second.commitment(second.salt(one), runId), one, other))).toBe('other_run')
  })

  it('refuses what is no work', async () => {
    const key = new Uint8Array(32).fill(1), run = second.commitment(second.salt(key), runId), { nodes, record } = given.work
    for (const text of [
      '', 'null', `${inOrder(given.work)} `, `\uFEFF${inOrder(given.work)}`, JSON.stringify(given.work), inOrder({ ...given.work, more: 1 }), inOrder({ ...given.work, format: 'chronolog-run-work/v2' }),
      inOrder({ ...given.work, record: without(record, 'context') }), inOrder({ ...given.work, nodes: [...nodes].reverse() }), inOrder({ ...given.work, nodes: [nodes[0], nodes[0]] }),
      inOrder({ ...given.work, nodes: [{ ...nodes[0], base64: 'eyJmIjoxfQ' }] }), inOrder({ ...given.work, nodes: [{ ...nodes[0], links: ['7'] }] }),
    ]) expect(await refusal(liar(run, key, text)), text.slice(0, 80)).toBe('unreadable')
  })

  it('shows two inputs of one length alike in all but ids and ciphertext', async () => {
    const shape = async (stdin: string) => {
      const { draft, box } = await ask({ ...work, record: { ...work.record, inputs: { stdin } } })
      const sealed = await sealOutput(new Uint8Array(32), given.executor, { output: { stdout: stdin }, nodes: [] })
      expect(draft.run).not.toBe(second.runId({ ...work.record, inputs: { stdin } }))
      for (const bytes of [box, sealed, Buffer.from(JSON.stringify(draft))]) expect(Buffer.from(bytes).includes(stdin)).toBe(false)
      return { draft: { ...draft, run: draft.run.length }, box: box.length, tag: hex(box.subarray(0, 21)), output: sealed.length }
    }
    expect(await shape('yes, I do')).toEqual(await shape('no, never'))
    // The same ask twice doesn't look like the same ask
    expect((await ask()).draft.run).not.toBe((await ask()).draft.run)
  })

  it('takes no work that would be too long in its box', async () => {
    const long = (bytes: number) => ({ ...work, record: { ...work.record, inputs: 'a'.repeat(bytes) } })
    const room = MAX_RUN_CONTENT_BYTES - RUN_BOX_OVERHEAD - encodeRunWork(long(0)).length
    expect((await sealWork(long(room), runId, terms, executor.publicKey)).box).toHaveLength(MAX_RUN_CONTENT_BYTES)
    expect(await refusal(sealWork(long(room + 1), runId, terms, executor.publicKey))).toBe('invalid_work')
    expect(encodeRunWork(long(room + 1)).length).toBeLessThan(MAX_RUN_CONTENT_BYTES)
  }, 120_000)
})

describe('a public request', () => {
  it('opens without a key and holds the run to its id', async () => {
    const request = runRequest({ run: runId, sealed: false, ...terms }, given.workRef), content = encodeRunWork(work)
    expect(await openWork(request, content, executor.secretKey, runIdOf)).toEqual({ key: null, salt: new Uint8Array(32), work })
    expect(await refusal(openWork({ ...request, run: given.checker }, content, executor.secretKey, runIdOf))).toBe('other_run')
    expect(await refusal(openWork(request, content.subarray(1), executor.secretKey, runIdOf))).toBe('unreadable')
    await expect(openWorkWith(new Uint8Array(32), request, content, runIdOf)).rejects.toThrow(TypeError)
    const id = runRequestId(request)
    expect(await openOutput(null, id, await sealOutput(null, id, output))).toMatchObject(output)
  })
})

describe('a request', () => {
  const request: RunRequest = { format: 'chronolog-run-request/v1', run: runId, work: given.workRef, sealed: false, ...terms }

  it('has one id in whatever order its keys stand, and another for any other value', () => {
    const turned = { runs: { executor: given.executor, mode: 'trusted' }, maxFuel: given.maxFuel, sealed: false, work: given.workRef, run: runId, format: 'chronolog-run-request/v1' } as const
    expect([runRequestId(turned), runDraftId(turned)]).toEqual([runRequestId(request), runDraftId(request)])
    const others: RunRequest[] = [
      request, { ...request, run: given.checker }, { ...request, work: `cas:sha256-${given.checker}` }, { ...request, sealed: true }, { ...request, maxFuel: 1 },
      { ...request, runs: { mode: 'trusted', executor: given.checker } },
    ]
    expect(new Set(others.map(runRequestId)).size).toBe(others.length)
    expect(runDraftId(others[2]!)).toBe(runDraftId(request))
  })

  it('is refused with any other field or form', () => {
    for (const other of [
      null, [], 'text', { ...request, more: 1 }, without({ ...request }, 'sealed'), { ...request, format: 'chronolog-run-request/v2' }, { ...request, run: runId.toUpperCase() },
      { ...request, run: `${runId}\n` }, { ...request, work: runId }, { ...request, sealed: 1 }, { ...request, maxFuel: 0 }, { ...request, maxFuel: 1.5 }, { ...request, maxFuel: 2 ** 53 }, { ...request, maxFuel: '5' },
      { ...request, runs: { mode: 'split', executor: given.executor } }, { ...request, runs: { mode: 'trusted' } }, { ...request, runs: { ...request.runs, leak: [] } },
    ]) expect(() => readRunRequest(other), JSON.stringify(other)).toThrow(expect.objectContaining({ code: 'invalid_request' }))
  })
})

describe('an output and an opening', () => {
  it('are refused under another request, another key and with a byte changed', async () => {
    const { key, id } = await ask(), other = '0'.repeat(64), sealed = await sealOutput(key, id, output)
    expect(await refusal(openOutput(key, other, sealed))).toBe('invalid_output')
    expect(await refusal(openOutput(new Uint8Array(32), id, sealed))).toBe('invalid_output')
    expect(await refusal(openOutput(key, id, new Uint8Array(0)))).toBe('invalid_output')
    for (let at = 0; at < sealed.length; at++) expect(await refusal(openOutput(key, id, flipped(sealed, at))), `byte ${at}`).toBe('invalid_output')
  })

  it('an opening gives its key to those it names, for its request', async () => {
    const { key, id } = await ask(), opening = await makeOpening(id, key, [{ to: given.checker, key: checker.publicKey }])
    const read = (bytes: Uint8Array, of = id, to = given.checker as string, secret = checker.secretKey) => readOpening(bytes, of, to, secret)
    expect(await read(opening)).toEqual(key)
    expect(await read(opening, '0'.repeat(64))).toBeNull()
    expect(await read(opening, id, given.executor, executor.secretKey)).toBeNull()
    expect(await read(opening, id, given.checker, executor.secretKey)).toBeNull()
    // Renamed, or said to be of another request: the wrap itself is bound to both
    const text = new TextDecoder().decode(opening), renamed = new TextEncoder().encode(text.replace(given.checker, given.executor))
    expect(await read(renamed, id, given.executor)).toBeNull()
    expect(await read(new TextEncoder().encode(text.replace(id, '0'.repeat(64))), '0'.repeat(64))).toBeNull()
    for (const bytes of [new Uint8Array(0), opening.subarray(1), new TextEncoder().encode(`${text} `), new TextEncoder().encode(text.replace('"wraps":[', '"wraps":[{},'))]) {
      expect(await read(bytes)).toBeNull()
    }
    const many = Array.from({ length: 17 }, (_, i) => ({ to: i.toString(16).padStart(64, '0'), key: checker.publicKey }))
    for (const wrong of [[], many, [many[0]!, many[0]!]]) expect(await refusal(makeOpening(id, key, wrong))).toBe('invalid_opening')
  })

  it('a false opening shows itself', async () => {
    const { request, box, id } = await ask()
    const shown = await readOpening(await makeOpening(id, new Uint8Array(32).fill(9), [{ to: given.checker, key: checker.publicKey }]), id, given.checker, checker.secretKey)
    expect(shown).not.toBeNull()
    expect(await refusal(openWorkWith(shown, request, box, runIdOf))).toBe('unreadable')
  })
})

describe('what is claimed', () => {
  it('is another for another salt, result or number of units', () => {
    const salt = new Uint8Array(32).fill(1), said = saidOf(salt, result, 7)
    expect(said).toHaveLength(40)
    expect(hex(said)).toBe(second.said(salt, result, 7))
    expect(new Set([said, saidOf(new Uint8Array(32), result, 7), saidOf(salt, flipped(result, 3), 7), saidOf(salt, result, 8n)].map(hex)).size).toBe(4)
    expect(hex(saidUndelivered())).toBe('ff'.repeat(40))
    for (const units of [-1, 1n << 64n, 1.5]) expect(() => saidOf(salt, result, units)).toThrow(RangeError)
    expect(runCommitment(salt, runId)).toBe(second.commitment(salt, runId))
  })

  it('counts the fuel of an output, and all that was allowed where it names none', () => {
    expect(unitsOf({ usage: { wasmOps: 12 } }, 50)).toBe(12)
    expect(unitsOf({ usage: { wasmOps: 0 } }, 50)).toBe(0)
    for (const other of [{ rejected: 'x' }, null, 'text', [], { usage: null }, { usage: { wasmOps: -1 } }, { usage: { wasmOps: 1.5 } }]) expect(unitsOf(other, 50)).toBe(50)
  })
})

it('a work has one form, whatever order its nodes were found in', () => {
  const turned = encodeRunWork({ ...work, nodes: [...work.nodes].reverse() })
  expect(turned).toEqual(encodeRunWork(work))
  expect(readRunWork(turned)).toEqual(work)
})

it('loads nothing of Node where it is imported', async () => {
  const bundle = await build({
    entryPoints: [fileURLToPath(new URL('./runs.ts', import.meta.url))], bundle: true, format: 'esm', platform: 'browser', write: false, metafile: true, external: ['node:*'],
  })
  const eager = Object.values(bundle.metafile.inputs).flatMap(({ imports }) => imports).filter(({ path, kind }) => path.startsWith('node:') && kind !== 'dynamic-import')
  expect(eager).toEqual([])
})
