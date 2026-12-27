/**
 * What a batch program and the signature check do in any JavaScript engine, for `tools/test-batch-programs.mjs` (Node, Chromium, Firefox, WebKit).
 * Everything that `probeOutcomes` returns has to be the same in each.
 */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { HostFaultError, mldsa65PublicKeyFromSeedSync, signMLDSA65Sync, verifyMLDSA65Sync, clearMLDSA65Memo } from '@chronolog/protocol'
import { atTheEndOfTheStack } from '../../canonical/src/stack-end.test-support.js'
import {
  bad, begin, chase, del, facts, get, inCuts, key, load, pay, people, PUBLIC, random, recorded, rows, run, set, signed, type Store, type World, topicOf, over, read, give,
} from './batch-program.test-support.js'
import { BatchProgramError, type BatchProgram, type BatchAdopted } from './batch-program.js'

const digest = (value: unknown): string => bytesToHex(sha256Sync(utf8(JSON.stringify(value)))).slice(0, 16)
const attempt = (call: () => unknown): string => {
  try { return String(call()) } catch (error) {
    return error instanceof BatchProgramError ? `stops: ${error.fault}` : error instanceof HostFaultError ? 'fault' : `${(error as Error).name}: ${(error as Error).message}`
  }
}

export function mixture(count: number, over: number, seed: number): Uint8Array[] {
  const next = random(seed)
  const one = (): string => `p${next(over)}`
  return Array.from({ length: count }, () => {
    switch (next(8)) {
      case 0: return set(key(`note${next(20)}`), key(one()))
      case 1: return del(key(`note${next(20)}`))
      case 2: return chase(key(`note${next(20)}`))
      case 3: return get(key(one()))
      default: return pay(one(), one(), next(1_500))
    }
  })
}

const signer = new Uint8Array(32).fill(9)
function signatures(): { readonly publicKey: Uint8Array; readonly message: Uint8Array; readonly good: Uint8Array; readonly bad: Uint8Array } {
  const publicKey = mldsa65PublicKeyFromSeedSync(signer), message = utf8('text'), good = signMLDSA65Sync(signer, message)
  const other = good.slice()
  other[100]! ^= 1
  return { publicKey, message, good, bad: other }
}

export async function probeOutcomes(wasm: Uint8Array): Promise<Record<string, string>> {
  const out: Record<string, string> = {}
  const program = await load(wasm)
  const { store, world } = begin(program, people(300))
  const all = facts(mixture(300, 300, 5))
  for (const [name, cuts, fresh] of [['whole', [], false], ['cut', [1, 2, 50, 100], false], ['fresh', [7, 90, 30], true]] as const) {
    out[name] = digest(recorded(inCuts(program, store.copy(), world, all, cuts, { ...PUBLIC, fresh })))
  }
  const few = facts(mixture(6, 300, 6))
  for (const when of ['bound', 'run', 'late'] as const) {
    for (const what of ['trap', 'spin', 'deep', 'memory', 'garbage']) {
      program.forget()
      out[`${when} ${what}`] = attempt(() => {
        const some = bad(when, what, what === 'memory' ? 100 : 0, when === 'late' ? 'p1' : undefined)
        return digest(recorded(run(program, world, [...few.slice(0, 3), ...facts([some], 50), ...few.slice(3)], store)))
      })
    }
  }
  // The deepest that a module may go, and one more
  for (const depth of [900, 1_000, 1_100]) out[`depth ${depth}`] = run(program, world, facts([bad('run', 'deep', depth)]), store).outcomes[0]!.code
  // Many topics, what is only added to one, and following another program
  const many = begin(program, people(300), over(16))
  const gifts = facts(mixture(200, 300, 7).map((p, i) => i % 3 === 0 ? give(`p${i}`, 'p7', i) : p))
  out['topics'] = digest(recorded(inCuts(program, many.store.copy(), many.world, gifts, [], over(16))))
  out['topics cut'] = digest(recorded(inCuts(program, many.store.copy(), many.world, gifts, [3, 60], { ...over(16), fresh: true })))
  const old = begin(program, rows(300))
  for (const [name, byte] of [['adopt', '22'], ['adopt trap', '44'], ['adopt spin', '45'], ['adopt memory', '47']] as const) {
    let so: BatchAdopted | undefined
    do {
      const next = program.adopt(PUBLIC, { module: byte.repeat(32), config: key('old') }, topicOf(PUBLIC, old.world, 't0'), old.store, so)
      if ('refused' in next) { out[name] = next.refused; break }
      old.store.keep(next.nodes, [next.state!.top.hash])
      out[name] = bytesToHex(next.state!.root).slice(0, 16)
      so = next
    } while (so.next !== undefined)
  }
  const { publicKey, message, good, bad: wrong } = signatures(), by = store.meets(publicKey)
  out['signatures'] = run(program, world, facts([signed(by, message, good), signed(by, message, wrong)]), store).outcomes.map(o => o.code).join()
  return out
}

export const STACK_PARTS = ['batch', 'signature', 'decoding'] as const
/** One of these from every depth of this thread's stack, up to its end. What was seen: the right answer and faults, and nothing else. */
export async function probeStack(wasm: Uint8Array, part: typeof STACK_PARTS[number]): Promise<string> {
  const program = await load(wasm)
  const { store, world } = begin(program, people(20))
  const { publicKey, message, good } = signatures()
  const calls: Record<typeof part, () => string> = {
    batch: () => run(program, world, facts([pay('p1', 'p2', 1), bad('run', 'deep', 900)]), store).outcomes.map(o => o.code).join(),
    signature: () => { clearMLDSA65Memo(); return String(verifyMLDSA65Sync(publicKey, message, good)) },
    decoding: () => { program.forget(); return String(read(program, world, 'p1', store).length) },
  }
  const seen = new Set<string>()
  atTheEndOfTheStack(calls[part], value => { seen.add(value) }, error => {
    const own = error instanceof Error && (error.name === 'RangeError' || error.name === 'InternalError')
    seen.add(error instanceof HostFaultError ? 'fault' : own ? 'engine' : String(error))
  })
  return [...seen].sort().join(' ')
}

/** A program that may have more memory than the device gives it. Made and used before the device runs short, so that only growing can fail. */
export async function probeMemory(wasm: Uint8Array): Promise<() => string> {
  const program: BatchProgram = await load(wasm, { memoryBytes: 512 * 1024 * 1024 }, 'b2'.repeat(32))
  const { store, world }: { store: Store; world: World } = begin(program, people(20))
  const fill = (n: number): string => attempt(() => run(program, world, facts([pay('p1', 'p2', 1), bad('run', 'memory', n)]), store).outcomes.map(o => o.code).join())
  fill(1)
  return () => fill(400)
}

/** What a program answers while the engine gives it no instance: other memories hold all the room it has for them. Nobody writes to those, so they cost nothing. */
export async function probeNoInstance(wasm: Uint8Array): Promise<string> {
  const program = await load(wasm, undefined, 'b3'.repeat(32))
  const { store, world } = begin(program, people(20))
  const answer = (): string => attempt(() => run(program, world, facts([pay('p1', 'p2', 1)]), store).outcomes.map(o => o.code).join())
  const before = answer(), held: WebAssembly.Memory[] = []
  let none = before
  // The engine may give back the room of an instance that nobody holds any more after all was taken. Then there is one more, and it is taken again
  for (let again = 0; none === before && again < 20; again++) {
    program.forget()
    for (let pages = 65_536; pages >= 1;) {
      try { held.push(new WebAssembly.Memory({ initial: pages })) } catch { pages >>= 1 }
    }
    none = answer()
  }
  return `${before} ${none} ${held.length > 0 ? 'refused' : 'nothing held'}`
}
