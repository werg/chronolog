import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import {
  executeWasiProcV3, fitsWasiProcV3Output, putWasiProcV3Descriptor, validateWasiProcV3Reads,
  WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_INLINE_WRITE_BYTES, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor,
} from './wasi-proc-v3.js'
import { DRIVE_INLINE_WRITE_FILES } from './wasi-proc-v3-vfs.js'
import { wasiProcessFields, wasiProcessOutput } from './wasi-process-statement.js'
import { runWasiProcessForProof } from './wasi-process-proof.js'
import { seedDrive, type Scenario } from './wasi-process-proof-fixture.js'

const tool = new Uint8Array(readFileSync(new URL('../../../proofs/system/fixtures/tool.wasm', import.meta.url)))

/** Deterministic printable text of exactly `n` bytes. */
function text(n: number, seed = 1): string {
  let x = seed >>> 0
  let out = ''
  while (out.length < n) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0
    out += String.fromCharCode(x % 64 === 0 ? 10 : 32 + (x >>> 8) % 95)
  }
  return out
}

interface Command { readonly command: string; readonly arguments: Record<string, JsonValue> }
interface Output { readonly exitCode: number; readonly stdout: string; readonly stderr: string; readonly stdoutRef?: string; readonly stderrRef?: string; readonly commands: readonly Command[]; readonly rejected?: string }

async function machine(drive: NonNullable<Scenario['drive']>, maxMemoryBytes = 16 * 1024 * 1024) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = casRef((await putBlobDag(cas, tool, 'public')).hash)
  const raw = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes, maxFuel: 4_000_000_000 } as const
  await putWasiProcV3Descriptor(cas, raw, 'public')
  const descriptor = raw as unknown as WasiProcV3Descriptor
  const context = { drive: { format: 'chronolog-vfs/v2', treeRoot: await seedDrive(cas, drive) } }
  const run = async (...args: string[]) => {
    const r = await executeWasiProcV3({ cas, descriptor, inputs: { args: ['tool', ...args] }, context, partition: 'public' })
    return { output: r.output as unknown as Output, reads: r.reads, raw: r.output }
  }
  return { cas, descriptor, context, run }
}

describe('large drive files in wasi-proc-v3 runs', () => {
  it('records a large write by reference, a small one inline, and stores the blob with the answer', async () => {
    const size = 300 * 1024
    const big = text(size - 1) + '!'
    const m = await machine({ files: { '/big.txt': big.slice(0, -1) } })
    const { output, raw } = await m.run('append', '/mnt/big.txt', '!', ';;', 'write', '/mnt/note.txt', 'hello')
    expect(output.exitCode).toBe(0)
    const ref = casRef(computeBlobDagHash(utf8(big)))
    expect(output.commands).toEqual([
      { command: 'writeFile', arguments: { path: '/big.txt', casRef: ref, mode: 0o644 } },
      { command: 'writeFile', arguments: { path: '/note.txt', base64: 'aGVsbG8=', mode: 0o644 } },
    ])
    const stored = await readBlobDag(m.cas, parseCasRef(ref), 'public')
    expect(stored, 'the blob is stored with the answer').not.toBeNull()
    expect(decodeUtf8(stored!)).toBe(big)
    expect(utf8(canonicalJson(raw)).byteLength).toBeLessThan(4096)
  }, 120_000)

  it('a file whose entry records another size than its blob is an I/O error to its reader', async () => {
    const m = await machine({ files: {}, refs: { '/ref.txt': { text: 'twelve bytes', size: 11 } } })
    expect((await m.run('cat', '/mnt/ref.txt')).output).toMatchObject({ exitCode: 1, stdout: '', stderr: expect.stringContaining('I/O error') as string })
  })

  it('keeps files inline while they fit the inline budget, in path order', async () => {
    const half = text(WASI_PROC_V3_INLINE_WRITE_BYTES / 2 - 1)
    const m = await machine({ files: { '/a.txt': half, '/b.txt': half, '/c.txt': half } })
    const { output } = await m.run('append', '/mnt/a.txt', '!', ';;', 'append', '/mnt/b.txt', '!', ';;', 'append', '/mnt/c.txt', '!')
    const writes = output.commands.filter(c => c.command === 'writeFile').map(c => [c.arguments.path, 'base64' in c.arguments ? 'inline' : 'ref'])
    expect(writes).toEqual([['/a.txt', 'inline'], ['/b.txt', 'inline'], ['/c.txt', 'ref']])
  })

  it('records up to 64 small files inline, and more as one tree', async () => {
    const m = await machine({ files: {} })
    const write = (n: number) => m.run(...Array.from({ length: n }, (_, i) => [...(i ? [';;'] : []), 'write', `/mnt/f${String(i).padStart(3, '0')}`, `v${i}`]).flat())
    const few = await write(DRIVE_INLINE_WRITE_FILES)
    expect(few.output.commands.filter(c => c.command === 'writeFile' && 'base64' in c.arguments)).toHaveLength(DRIVE_INLINE_WRITE_FILES)
    const many = await write(DRIVE_INLINE_WRITE_FILES + 1)
    expect(many.output.commands).toEqual([{ command: 'writeTree', arguments: { path: '/', tree: expect.stringMatching(/^cas:sha256-/) as string } }])
  })

  it('reads a file stored by reference, and binds its blob in the read set', async () => {
    const body = text(20_000, 7)
    const m = await machine({ files: {}, refs: { '/ref.txt': body } })
    const { output, reads } = await m.run('cat', '/mnt/ref.txt', ';;', 'append', '/mnt/ref.txt', '!')
    expect(output.exitCode).toBe(0)
    expect(output.stdout).toBe(body)
    const write = output.commands.find(c => c.command === 'writeFile')!
    expect(write.arguments.casRef).toBe(casRef(computeBlobDagHash(utf8(body + '!'))))
    const stored = await readBlobDag(m.cas, parseCasRef(write.arguments.casRef as string), 'public')
    expect(stored, 'the appended blob is stored with the answer').not.toBeNull()
    expect(decodeUtf8(stored!)).toBe(body + '!')
    // A trusting replica accepts these reads on this drive, and refuses them where the same path
    // and size name another blob.
    expect(await validateWasiProcV3Reads(m.cas, 'public', m.context, reads as unknown as JsonValue)).toBe(true)
    const other = await machine({ files: {}, refs: { '/ref.txt': text(20_000, 8) } })
    expect(await validateWasiProcV3Reads(other.cas, 'public', other.context, reads as unknown as JsonValue)).toBe(false)
  })

  it('records a large stdout as a blob, keeps a small one inline, and stores it with the answer', async () => {
    const big = text(300 * 1024)
    const m = await machine({ files: { '/big.txt': big, '/small.txt': 'hello' } })
    const { output, raw } = await m.run('cat', '/mnt/big.txt')
    expect(output).toMatchObject({ exitCode: 0, stdout: '', stderr: '', stdoutRef: casRef(computeBlobDagHash(utf8(big))) })
    expect(output).not.toHaveProperty('stderrRef')
    const stored = await readBlobDag(m.cas, parseCasRef(output.stdoutRef!), 'public')
    expect(stored, 'the stdout blob is stored with the answer').not.toBeNull()
    expect(decodeUtf8(stored!)).toBe(big)
    expect(fitsWasiProcV3Output(raw)).toBe(true)
    const small = await m.run('cat', '/mnt/small.txt')
    expect(small.output).toMatchObject({ exitCode: 0, stdout: 'hello' })
    expect(small.output).not.toHaveProperty('stdoutRef')
  })

  it('refuses a run whose output is over the limit once its streams go by reference', async () => {
    // Long directory names: the commands alone outgrow the output limit, with almost no stdout.
    const mkdirs = (n: number) => Array.from({ length: n }, (_, i) => ['mkdir', `/mnt/${'d'.repeat(200)}${i}`, ';;']).flat()
    const m = await machine({ files: {} })
    const few = await m.run(...mkdirs(8), 'write', '/mnt/note.txt', 'hi')
    expect(few.output.exitCode).toBe(0)
    expect(few.output.commands.filter(c => c.command === 'mkdir')).toHaveLength(8)
    const many = await m.run(...mkdirs(400), 'write', '/mnt/note.txt', 'hi')
    expect(many.output, 'commands over the output limit refuse the run').toEqual({ rejected: 'wasi:output_too_large' })
  }, 120_000)

  it('refuses a write over the memory ceiling', async () => {
    const ceiling = await machine({ files: { '/full.txt': text(4 * 1024 * 1024) } }, 4 * 1024 * 1024)
    const grown = await ceiling.run('append', '/mnt/full.txt', 'x')
    expect(grown.output.exitCode).not.toBe(0)
    expect(grown.output.stderr).toMatch(/too large/iu)
    expect(grown.output.commands).toEqual([])
  })

  it('states the bytes that the output names by reference, and an output that is too large for that is not provable', async () => {
    const big = text(100 * 1024), m = await machine({ files: { '/big.txt': big } })
    const prove = (...args: string[]) => runWasiProcessForProof({ cas: m.cas, descriptor: m.descriptor, inputs: { args: ['tool', ...args] }, context: m.context, partition: 'public' })
    const run = await prove('cat', '/mnt/big.txt')
    expect(run.output).toMatchObject({ stdout: '', stdoutRef: casRef(computeBlobDagHash(utf8(big))) })
    expect(decodeUtf8(run.fields.stdout)).toBe(big)
    expect(wasiProcessOutput(run.fields)).toEqual(run.output)
    const stated = { ...run, reads: run.observed }
    expect(wasiProcessFields(stated)).toEqual(run.fields)
    for (const streams of [{}, { stdout: utf8(big + '!') }]) expect(() => wasiProcessFields({ ...stated, streams })).toThrow('WASI_PROCESS_OUTPUT_INVALID')
    const mkdirs = Array.from({ length: 400 }, (_, i) => ['mkdir', `/mnt/${'d'.repeat(200)}${i}`, ';;']).flat()
    await expect(prove(...mkdirs, 'write', '/mnt/note.txt', 'hi')).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:large_output')
  }, 120_000)
})
