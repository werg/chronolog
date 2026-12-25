import { readFile } from 'node:fs/promises'
import { gunzipSync, gzipSync } from 'node:zlib'
import { evaluateDerivation, putWasiProcV3Derivation, QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, putTreeDag, readBlobDag } from '@chronolog/records'
import { beforeAll, describe, expect, it } from 'vitest'
import { loadLeanProgramBytes, putLeanSpec } from './lean-program.js'

const PROGRAM = 'Chronolog.Verified.ledger.reduce', THEOREM = 'Chronolog.Verified.ledger.noOverdraft'
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Row = Record<string, any>
let exported: Uint8Array, checker: Uint8Array, spec: Uint8Array

/** As a log runs it. */
async function run(args: readonly string[], input: Uint8Array, held: Uint8Array = new Uint8Array()): Promise<Uint8Array> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = new QuickJsSandbox()
  try {
    const { ref } = await putTreeDag(cas, { 'export.gz': input }, 'public')
    const drv = await putWasiProcV3Derivation(cas, { fn: await putLeanSpec(cas, checker, held), inputs: { args: ['lean-program', '--in', '/pkg/in/export.gz', ...args], env: {}, packages: { in: ref } } })
    const { outputRef } = await evaluateDerivation({ drvRefOrHash: drv.ref, cas, sandbox })
    const said = JSON.parse(new TextDecoder().decode((await readBlobDag(cas, parseCasRef(outputRef), 'public'))!)) as { exitCode: number; stdout: string; stdoutRef?: string; stderr: string }
    if (said.exitCode !== 0) throw new Error(said.stderr.trim())
    return said.stdoutRef === undefined ? new TextEncoder().encode(said.stdout) : (await readBlobDag(cas, parseCasRef(said.stdoutRef), 'public'))!
  } finally { sandbox.dispose() }
}
const check = (input: Uint8Array) => run(['check', '/pkg/spec/spec.json'], input, spec)
/** The same export with something else in it. */
function forged(change: (of: (kind: string, name: string) => Row, rows: Row[]) => void): Uint8Array {
  const rows = gunzipSync(exported).toString().split('\n').filter(Boolean).map(l => JSON.parse(l) as Row), names = ['']
  for (const r of rows) if (r['in'] !== undefined) { const n = r['str'] ?? r['num']; names[r['in']] = (n.pre === 0 ? '' : `${names[n.pre]}.`) + (n.str ?? n.i) }
  change((kind, name) => rows.find(r => r[kind] !== undefined && names[r[kind].name] === name)!, rows)
  return new Uint8Array(gzipSync(`${rows.map(r => JSON.stringify(r)).join('\n')}\n`))
}
beforeAll(async () => {
  checker = await loadLeanProgramBytes()
  exported = new Uint8Array(gzipSync(await readFile(new URL('../../../specs/lean/ledger-v1.export', import.meta.url))))
  spec = await run(['spec', THEOREM, PROGRAM, '--', 'Nat.add', 'Not.There'], exported)
}, 60_000)

describe('a program with its proof', () => {
  it('comes out as the kernel read it, however its export was written', async () => {
    const program = new TextDecoder().decode(await check(exported)), rows = program.trim().split('\n').map(l => JSON.parse(l) as Row)
    expect(rows[0]).toEqual({ meta: { format: 'chronolog-lean-program/v1' } })
    expect(rows.filter(r => r['def']).length).toBeGreaterThan(0)
    expect(program).toBe(new TextDecoder().decode(await run(['take', PROGRAM], exported)))
    // In place of a proof that was checked with the spec anything may stand
    const pins = (JSON.parse(new TextDecoder().decode(spec)) as { pins: Record<string, string | null> }).pins
    expect(pins['Not.There']).toBeNull()
    expect(pins[PROGRAM]).toBeUndefined()
    const known = forged((_, all) => { const n = names(all); for (const r of all) if (r['thm'] && pins[n[r['thm'].name]!]) r['thm'].value = r['thm'].type })
    expect(new TextDecoder().decode(await check(known))).toBe(program)
  }, 60_000)
  it('is refused without a proof of just that', async () => {
    const swap = (kind: string, name: string) => forged(of => { const d = of(kind, name)[kind]; d.value = d.type })
    await expect(check(swap('thm', THEOREM))).rejects.toThrow('not_proved:')
    await expect(check(swap('def', PROGRAM))).rejects.toThrow('not_proved:')
    await expect(check(swap('def', 'Nat.add'))).rejects.toThrow('not_as_pinned:Nat.add')
    await expect(check(forged((of, rows) => { const r = of('thm', THEOREM); rows.splice(rows.indexOf(r), 1) }))).rejects.toThrow(`missing:${THEOREM}`)
    await expect(check(forged((of, rows) => { const r = of('thm', THEOREM), { name, type, levelParams } = r['thm']; rows[rows.indexOf(r)] = { axiom: { name, type, levelParams, isUnsafe: false } } }))).rejects.toThrow(`disallowed_axiom:${THEOREM}`)
  }, 60_000)
})
function names(rows: readonly Row[]): string[] {
  const out = ['']
  for (const r of rows) if (r['in'] !== undefined) { const n = r['str'] ?? r['num']; out[r['in']] = (n.pre === 0 ? '' : `${out[n.pre]}.`) + (n.str ?? n.i) }
  return out
}
