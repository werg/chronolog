import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { base64ToBytes, decodeUtf8, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import {
  executeWasiProcV3, fitsWasiProcV3Output, isInlineWasiProcV3Output, putWasiProcV3Descriptor, validateWasiProcV3Reads,
  WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_INLINE_WRITE_BYTES, WASI_PROC_V3_MAX_STDIO_BYTES, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor,
} from './wasi-proc-v3.js'
import { DRIVE_INLINE_WRITE_FILES } from './wasi-proc-v3-vfs.js'
import { runWasiProcessForProof } from './wasi-process-proof.js'
import { seedDrive, type Scenario } from './wasi-process-proof-fixture.js'

const tool = new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/tool.wasm', import.meta.url)))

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
  for (const size of [300 * 1024, 5 * 1024 * 1024]) {
    it(`records a ${size} byte write by reference, a small one inline, and stores the blob with the answer`, async () => {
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
      expect(isInlineWasiProcV3Output(raw)).toBe(false)
    }, 120_000)
  }

  it('keeps files inline while they fit the inline budget, in path order', async () => {
    const half = text(WASI_PROC_V3_INLINE_WRITE_BYTES / 2 - 1)
    const m = await machine({ files: { '/a.txt': half, '/b.txt': half, '/c.txt': half } })
    const { output, raw } = await m.run('append', '/mnt/a.txt', '!', ';;', 'append', '/mnt/b.txt', '!', ';;', 'append', '/mnt/c.txt', '!')
    const writes = output.commands.filter(c => c.command === 'writeFile').map(c => [c.arguments.path, 'base64' in c.arguments ? 'inline' : 'ref'])
    expect(writes).toEqual([['/a.txt', 'inline'], ['/b.txt', 'inline'], ['/c.txt', 'ref']])
    expect(isInlineWasiProcV3Output(raw)).toBe(false)
    const two = await m.run('append', '/mnt/a.txt', '!', ';;', 'append', '/mnt/b.txt', '!')
    expect(isInlineWasiProcV3Output(two.raw)).toBe(true)
  })

  it('records up to 64 small files inline, and more as one tree', async () => {
    const m = await machine({ files: {} })
    const write = (n: number) => m.run(...Array.from({ length: n }, (_, i) => [...(i ? [';;'] : []), 'write', `/mnt/f${String(i).padStart(3, '0')}`, `v${i}`]).flat())
    const few = await write(DRIVE_INLINE_WRITE_FILES)
    expect(few.output.commands.filter(c => c.command === 'writeFile' && 'base64' in c.arguments)).toHaveLength(DRIVE_INLINE_WRITE_FILES)
    expect(isInlineWasiProcV3Output(few.raw)).toBe(true)
    const many = await write(DRIVE_INLINE_WRITE_FILES + 1)
    expect(many.output.commands).toEqual([{ command: 'writeTree', arguments: { path: '/', tree: expect.stringMatching(/^cas:sha256-/) as string } }])
    expect(isInlineWasiProcV3Output(many.raw)).toBe(false)
    // An output that holds them inline all the same is not what this runtime records
    expect(isInlineWasiProcV3Output({ ...(few.raw as object), commands: [...few.output.commands, ...few.output.commands] } as unknown as JsonValue)).toBe(false)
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

  it('a file whose entry records another size than its blob is an I/O error to its reader', async () => {
    const m = await machine({ files: {}, refs: { '/ref.txt': { text: 'twelve bytes', size: 11 } } })
    expect((await m.run('cat', '/mnt/ref.txt')).output).toMatchObject({ exitCode: 1, stdout: '', stderr: expect.stringContaining('I/O error') as string })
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
    expect(isInlineWasiProcV3Output(raw)).toBe(false)
    const small = await m.run('cat', '/mnt/small.txt')
    expect(small.output).toMatchObject({ exitCode: 0, stdout: 'hello' })
    expect(small.output).not.toHaveProperty('stdoutRef')
  })

  it('refuses a run whose stdout is over the capture ceiling', async () => {
    const m = await machine({ files: { '/huge.txt': text(WASI_PROC_V3_MAX_STDIO_BYTES + 1) } })
    const { output, reads } = await m.run('cat', '/mnt/huge.txt')
    expect(output).toEqual({ rejected: 'wasi:output_too_large' })
    expect(Object.keys(reads.entries)).toContain('/huge.txt')
    expect(fitsWasiProcV3Output({ stdout: text(70_000) })).toBe(false)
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

  it('is not provable under posix/v1 when stdout goes by reference', async () => {
    const m = await machine({ files: { '/big.txt': text(100 * 1024) } })
    await expect(runWasiProcessForProof({ cas: m.cas, descriptor: m.descriptor, inputs: { args: ['tool', 'cat', '/mnt/big.txt'] }, context: m.context, partition: 'public' }))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:large_output')
    expect(isInlineWasiProcV3Output({ exitCode: 0, stdout: '', stderr: '', stderrRef: casRef('0'.repeat(64)), commands: [] })).toBe(false)
  })

  it('is not provable under posix/v1 when a write goes by reference', async () => {
    const m = await machine({ files: { '/big.txt': text(WASI_PROC_V3_INLINE_WRITE_BYTES + 1) } })
    await expect(runWasiProcessForProof({ cas: m.cas, descriptor: m.descriptor, inputs: { args: ['tool', 'append', '/mnt/big.txt', '!'] }, context: m.context, partition: 'public' }))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:large_output')
    const inline = { exitCode: 0, commands: [{ command: 'writeFile', arguments: { path: '/a', base64: 'aGk=' } }] }
    expect(isInlineWasiProcV3Output(inline)).toBe(true)
    expect(isInlineWasiProcV3Output({ ...inline, commands: [{ command: 'writeFile', arguments: { path: '/a', casRef: casRef('0'.repeat(64)) } }] })).toBe(false)
    // Inline files totalling more than the budget are not what the runtime records either.
    const nine = Buffer.from(text(9000)).toString('base64')
    expect(base64ToBytes(nine).byteLength).toBe(9000)
    expect(isInlineWasiProcV3Output({ exitCode: 0, commands: ['/a', '/b'].map(path => ({ command: 'writeFile', arguments: { path, base64: nine } })) })).toBe(false)
  })
})
