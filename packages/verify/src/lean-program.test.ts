import { readFile } from 'node:fs/promises'
import { gunzipSync, gzipSync } from 'node:zlib'
import { evaluateDerivation, putWasiProcV3Derivation, QuickJsSandbox } from '@chronolog/materializer'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, putTreeDag, readBlobDag } from '@chronolog/records'
import { beforeAll, describe, expect, it } from 'vitest'
import { loadLeanProgramBytes, loadLeanSecondBytes, putLeanSpec } from './lean-program.js'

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

describe('a theorem outside the module of the program', () => {
  it('is none that a spec can ask for, as it would be pinned and nobody would prove it again', async () => {
    // The same theorem under a name of another module
    const other = forged((_, rows) => { const n = names(rows), r = rows.find(r => r['str'] && n[r['in']] === THEOREM)!; r['str'] = { pre: 0, str: 'Elsewhere' } })
    await expect(run(['spec', 'Elsewhere', PROGRAM], other)).rejects.toThrow('theorem_of_another_module:Elsewhere')
    const { pins, ...rest } = JSON.parse(new TextDecoder().decode(spec)) as { pins: Record<string, string | null> }
    await expect(run(['check', '/pkg/spec/spec.json'], exported, new TextEncoder().encode(JSON.stringify({ ...rest, pins: { ...pins, [THEOREM]: 'x' } })))).rejects.toThrow(`theorem_of_another_module:${THEOREM}`)
  }, 60_000)
})

describe('another kernel', () => {
  let second: Uint8Array
  const looks = async (input: Uint8Array, held: Uint8Array = spec): Promise<string> => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = new QuickJsSandbox()
    try {
      const stdinRef = casRef((await putBlobDag(cas, input, 'public')).hash)
      const drv = await putWasiProcV3Derivation(cas, { fn: await putLeanSpec(cas, second, held), inputs: { args: ['lean-second', '/pkg/spec/spec.json'], env: {}, stdinRef } })
      const { outputRef } = await evaluateDerivation({ drvRefOrHash: drv.ref, cas, sandbox })
      const said = JSON.parse(new TextDecoder().decode((await readBlobDag(cas, parseCasRef(outputRef), 'public'))!)) as { exitCode: number; stdout: string; stderr: string }
      if (said.exitCode !== 0) throw new Error(said.stderr.trim())
      return said.stdout.trim()
    } finally { sandbox.dispose() }
  }
  beforeAll(async () => { second = await loadLeanSecondBytes() })
  it('takes the same proofs', async () => {
    expect(Number(await looks(exported))).toBeGreaterThan(100)
  }, 60_000)
  it('refuses what is no proof, and what is taken for granted', async () => {
    const swap = (kind: string, name: string) => forged(of => { const d = of(kind, name)[kind]; d.value = d.type })
    await expect(looks(swap('thm', THEOREM))).rejects.toThrow('not_proved:')
    await expect(looks(swap('def', PROGRAM))).rejects.toThrow('not_proved:')
    const granted = (called: string) => forged((of, rows) => { const r = of('thm', called), { name, type, levelParams } = r['thm']; rows[rows.indexOf(r)] = { axiom: { name, type, levelParams, isUnsafe: false } } })
    await expect(looks(granted(THEOREM))).rejects.toThrow(`axiom:${THEOREM}`)
    // A spec that pins its own theorem would have nobody prove it
    const own = JSON.parse(new TextDecoder().decode(spec)) as { pins: Record<string, string | null> }
    own.pins[THEOREM] = 'x'
    await expect(looks(exported, new TextEncoder().encode(JSON.stringify(own)))).rejects.toThrow(`theorem_of_another_module:${THEOREM}`)
  }, 60_000)
  it('tells a name from how it is written: one part with a dot in it is no axiom of the library', async () => {
    // `«Classical.choice»`, a name of one part, is granted at the theorem's statement and proves it
    const spoofed = forged((of, rows) => {
      const theorem = of('thm', THEOREM), { type, levelParams } = theorem['thm'], name = names(rows).length
      const ie = rows.reduce((most, r) => Math.max(most, (r['ie'] as number | undefined) ?? 0), 0) + 1
      expect(levelParams).toEqual([])
      rows.splice(rows.indexOf(theorem), 0, { in: name, str: { pre: 0, str: 'Classical.choice' } }, { axiom: { name, type, levelParams, isUnsafe: false } }, { const: { name, us: [] }, ie })
      theorem['thm'].value = ie
    })
    await expect(looks(spoofed)).rejects.toThrow('axiom:«Classical.choice»')
    await expect(check(spoofed)).rejects.toThrow('axiom:Classical.choice')
  }, 60_000)
  it('takes for granted only what is pinned and left out', async () => {
    const { pins } = JSON.parse(new TextDecoder().decode(spec)) as { pins: Record<string, string | null> }
    const left = (which: (name: string) => boolean) => forged((_, all) => { const n = names(all); for (const r of all) if (r['thm'] && which(n[r['thm'].name]!)) r['thm'].value = r['thm'].type })
    await expect(looks(left(n => !pins[n]))).rejects.toThrow('not_proved:')
    const pinned = left(n => Boolean(pins[n]))
    // What Nat.div rests on is among those, and that has to be there
    await expect(looks(pinned)).rejects.toThrow('not_known:')
    await expect(check(pinned)).resolves.toBeDefined()
  }, 60_000)
})
