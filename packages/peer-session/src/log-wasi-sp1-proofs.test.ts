import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  computeMerkleRamRoot4KiB, createSp1ProverClient,
  parseWasiProcessChainJournal, proveQuantumChainViaClient,

  QuickJsSandbox, runWasiProcessForProof, verifyWasiProcessChainProof,

  WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
  WASI_SP1_AGGREGATOR_VK, WASI_SP1_QUANTUM_VK,
} from '@chronolog/materializer'
import { scenarioStore, type Case } from '../../materializer/src/wasi-process-proof-fixture.js'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { createLogIdentity } from './log-session-identity.js'
import { createLog, LogService, LogSession } from './log-session.js'

const FIXTURES = new URL('../../../proofs/wasi/fixtures/', import.meta.url)
const CASES = JSON.parse(readFileSync(new URL('cases.json', FIXTURES), 'utf8')) as Case[]

const NOTES_REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({
      fn: ctx.config.derive.descriptors[0],
      inputs: tx.payload.inputs,
      context: tx.payload.context,
    });
    if (out.rejected) return { ok: false, code: out.rejected };
    return { ok: true, state: { count: (state?.count ?? 0) + 1, out } };
  },
  query(state) { return state; },
};
`

function readSp1Fixture(name: string) {
  const dir = new URL(`proofs-sp1/${name}/`, FIXTURES)
  return {
    receipt: new Uint8Array(readFileSync(new URL('receipt.bin', dir))),
    vkHex: bytesToHex(new Uint8Array(readFileSync(new URL('vk.bin', dir)))),
    /** What the proof of a run shows, and what one of several proofs or of a build says. */
    get shows() { return bytesToHex(new Uint8Array(readFileSync(new URL('journal.bin', dir)))) },
    get journal() { return readFileSync(new URL('journal.json', dir), 'utf8') },
  }
}

describe('DerivationClaimIndex automatic SP1 VK attestation & batch proof ingestion for LogSession', () => {

  it('computeMerkleRamRoot4KiB matches chain-3 startRamRoot and proveQuantumChainViaClient drives step -> chain -> CAS', async () => {
    const chainFx = readSp1Fixture('chain-3')
    const chainStmt = parseWasiProcessChainJournal(chainFx.journal)

    // `wat/float.wasm` declares 1 Wasm memory page (64 KiB) with `(data (i32.const 32) "0123456789abcdef")`.
    const floatInitRam = new Uint8Array(65_536)
    floatInitRam.set(utf8('0123456789abcdef'), 32)
    expect(computeMerkleRamRoot4KiB(floatInitRam)).toBe(chainStmt.startRamRoot)

    // Empty and 1-page zero RAM hash identically; mutating any byte changes the root.
    expect(computeMerkleRamRoot4KiB(new Uint8Array(0))).toBe(computeMerkleRamRoot4KiB(new Uint8Array(4096)))
    const flipped = floatInitRam.slice()
    flipped[50_000] = 1
    expect(computeMerkleRamRoot4KiB(flipped)).not.toBe(chainStmt.startRamRoot)

    // Drive proveQuantumChainViaClient through 3 steps into a verified WasiProcessChainProof.
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const seenSteps: number[] = []
    const seenPrevRam: (string | undefined)[] = []
    const seenPrevCkpts: (string | undefined)[] = []
    const seenStdin: (string | undefined)[] = []
    // Type-check compatibility with Sp1ProverClient directly.
    const _typeCheck: Parameters<typeof proveQuantumChainViaClient>[0] = createSp1ProverClient('http://127.0.0.1:1')
    expect(_typeCheck).toBeDefined()
    const res = await proveQuantumChainViaClient({
      proveQuantumStep: async stepIn => {
        seenSteps.push(stepIn.stepIndex)
        seenPrevRam.push(stepIn.prevRamBase64)
        seenPrevCkpts.push(stepIn.prevCheckpointBase64)
        seenStdin.push(stepIn.stdinBase64)
        return {
          receipt: new Uint8Array([stepIn.stepIndex, 1, 2, 3]),
          vkFullHex: 'aa'.repeat(4),
          journal: `{"step":${stepIn.stepIndex}}`,
          nextRamBase64: `ram-${stepIn.stepIndex}`,
          nextCheckpointBase64: `ckpt-${stepIn.stepIndex}`,
          halted: stepIn.stepIndex === 2,
        }
      },
      proveChain: async items => {
        expect(items).toHaveLength(3)
        expect(items.map(i => i.receiptHex)).toEqual(['00010203', '01010203', '02010203'])
        return {
          aggregatorVk: WASI_SP1_AGGREGATOR_VK,
          journal: chainFx.journal,
          receipt: chainFx.receipt,
        }
      },
    }, cas, {
      module: new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]),
      maxMemoryBytes: 16 * 1024 * 1024,
      maxStepFuel: 500,
      maxSteps: 10,
      stdinChunks: [utf8('a'), utf8('b')],
    })
    expect(res.steps).toBe(3)
    expect(res.halted).toBe(true)
    expect(seenSteps).toEqual([0, 1, 2])
    expect(seenPrevRam).toEqual([undefined, 'ram-0', 'ram-1'])
    expect(seenPrevCkpts).toEqual([undefined, 'ckpt-0', 'ckpt-1'])
    expect(seenStdin).toEqual(['YQ==', 'Yg==', undefined])
    const verified = await verifyWasiProcessChainProof(cas, res.certificate, {
      trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      expect: { startRamRoot: chainStmt.startRamRoot, endRamRoot: chainStmt.endRamRoot },
    })
    expect(verified).toEqual(chainStmt)
  }, 120_000)

  it('runWasiProcessForProof refuses cas_get, by whichever guest the proof would be', async () => {
    // Minimal Wasm module importing `chronolog_proc.cas_get(i32,i32,i32,i32)->i32` and calling it
    // on the 64-byte hex hash placed at memory offset 0 via stdin/data, reading into offset 128.
    // Built with raw Wasm binary encoding (zero external dependencies):
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const rootHash = await cas.put(utf8('a node'), [], 'public')
    const hashAscii = utf8(rootHash) // 64 bytes
    const encU32 = (n: number): number[] => {
      const out: number[] = []
      let v = n >>> 0
      do { let b = v & 0x7f; v >>>= 7; if (v !== 0) b |= 0x80; out.push(b) } while (v !== 0)
      return out
    }
    const sec = (id: number, body: number[]): number[] => [id, ...encU32(body.length), ...body]
    const str = (s: string): number[] => { const b = [...utf8(s)]; return [...encU32(b.length), ...b] }
    // Type 0: (i32, i32, i32, i32) -> i32; Type 1: () -> ()
    const typeSec = sec(1, [2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0])
    const importSec = sec(2, [1, ...str('chronolog_proc'), ...str('cas_get'), 0x00, 0])
    const funcSec = sec(3, [1, 1])
    const memSec = sec(5, [1, 0x00, 1])
    const exportSec = sec(7, [2, ...str('memory'), 0x02, 0, ...str('_start'), 0x00, 1])
    // _start: drop(cas_get(0, 64, 128, 256))
    const codeBody = [0, 0x41, 0, 0x41, 0x40, 0x41, 0x80, 0x01, 0x41, 0x80, 0x02, 0x10, 0, 0x1a, 0x0b]
    const codeSec = sec(10, [1, ...encU32(codeBody.length), ...codeBody])
    const dataSeg = [0, 0x41, 0, 0x0b, ...encU32(hashAscii.length), ...hashAscii]
    const dataSec = sec(11, [1, ...dataSeg])
    const wasm = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...importSec, ...funcSec, ...memSec, ...exportSec, ...codeSec, ...dataSec])

    const program = casRef((await putBlobDag(cas, wasm, 'public')).hash)
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 1_000_000, maxMemoryBytes: 1024 * 1024 }
    const inputs = { args: ['cas-test', casRef(rootHash)], cwd: '/mnt', timeMs: 0, intentId: '0'.repeat(64) }

    // What the store has isn't in the statement, so no proof can say what the program was told
    for (const guest of [{}, { allowSp1HostImports: true }]) {
      await expect(runWasiProcessForProof({ cas, descriptor, inputs, context: {}, partition: 'public', ...guest }))
        .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.cas_get')
    }
  })

  it('opt-in modules.derive.sp1Prover forwards prover errors cleanly and cancels in-flight requests on close()', async () => {
    const sandbox = new QuickJsSandbox()
    try {
      const notesCase = CASES.find(x => x.name === 'notes')!
      const writerCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const st = await scenarioStore(notesCase.scenario, writerCas)
      const reducerPkg = await putPackageDag(writerCas, {
        name: 'test/notes-sp1-err-reducer', version: '1.0.0', runtime: 'esm-quickjs',
        files: { 'index.mjs': NOTES_REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'],
      }, 'public')

      let proveCalls = 0
      let mode: 'error' | 'hang' = 'error'
      const hang: { release?: () => void } = {}
      const server = createServer((httpReq, httpRes) => {
        const chunks: Buffer[] = []
        httpReq.on('data', chunk => chunks.push(chunk as Buffer))
        httpReq.on('end', () => {
          if (httpReq.method === 'POST' && httpReq.url === '/prove') {
            proveCalls++
            if (mode === 'error') {
              httpRes.statusCode = 503
              httpRes.setHeader('content-type', 'application/json')
              httpRes.end(JSON.stringify({ error: 'prover busy' }))
              return
            }
            // Keep response open until aborted or released
            hang.release = () => { try { httpRes.end() } catch { /* ignore */ } }
            return
          }
          httpRes.statusCode = 404
          httpRes.end()
        })
      })
      await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
      try {
        const addr = server.address() as { port: number }
        const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
        const owner = createLogIdentity()
        const genesis = await createLog(host, {
          creator: owner, creatorAccountId: 'owner',
          domains: [{ domain: 'os', isDefaultDomain: true, topics: ['process'] }],
        })
        let resolveErr!: (e: unknown) => void
        const errPromise = new Promise<unknown>(resolve => { resolveErr = resolve })
        const writer = new LogSession({
          logId: genesis.logId, identity: owner, host, domains: genesis.domains,
          modules: {
            cas: writerCas,
            sandbox,
            derive: {
              policy: { mode: 'execute' },
              sp1Prover: {
                url: `http://127.0.0.1:${addr.port}`,
                onError: e => resolveErr(e),
              },
            },
          },
        })
        await writer.bootFromHost()
        expect((await writer.bindTopic({
          domain: 'os', topic: 'process', module: reducerPkg.ref, imports: {},
          config: { derive: { descriptors: [st.fn] } },
        })).ok).toBe(true)
        const driveRoot = (st.context.drive as { readonly treeRoot: string }).treeRoot
        await writer.publishContent([parseCasRef(st.fn), parseCasRef(reducerPkg.ref), parseCasRef(driveRoot)])

        await writer.authorCommand({
          domain: 'os', topic: 'process', command: 'run',
          input: { inputs: st.inputs, context: st.context },
          attest: false,
        })
        const err = await errPromise
        expect(err).toBeInstanceOf(Error)
        expect((err as Error).message).toContain('SP1_PROVER_HTTP_503')
        expect(proveCalls).toBe(1)
        await writer.close()

        // Now verify close() aborts an in-flight prover HTTP request cleanly without firing onError.
        mode = 'hang'
        const closeErrors: unknown[] = []
        const writer2 = new LogSession({
          logId: genesis.logId, identity: owner, host, domains: genesis.domains,
          modules: {
            cas: writerCas,
            sandbox,
            derive: {
              policy: { mode: 'execute' },
              sp1Prover: {
                url: `http://127.0.0.1:${addr.port}`,
                onError: e => closeErrors.push(e),
              },
            },
          },
        })
        await writer2.bootFromHost()
        await writer2.authorCommand({
          domain: 'os', topic: 'process', command: 'run',
          input: { inputs: st.inputs, context: st.context },
          attest: false,
        })
        // Wait briefly for /prove request to hit the mock server, then close() immediately.
        for (let i = 0; i < 40 && proveCalls < 2; i++) await new Promise(r => setTimeout(r, 25))
        await writer2.close()
        expect(closeErrors).toEqual([])
      } finally {
        hang.release?.()
        await new Promise<void>(resolve => server.close(() => resolve()))
      }
    } finally {
      sandbox.dispose()
    }
  }, 30_000)
})
