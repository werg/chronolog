#!/usr/bin/env node
/** Run every off-log protocol proof. Only --allow-missing-tools permits an incomplete run. */
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { ownedTempDir } from './lib/owned-temp.ts'
import { join, resolve } from 'node:path'
import process from 'node:process'

const cryptoDir = resolve(import.meta.dirname, '../specs/crypto')
const flags = process.argv.slice(2)
if (flags.length > 1 || flags.some(flag => !['--require-tools', '--allow-missing-tools'].includes(flag))) {
  throw new Error('Usage: verify-crypto.ts [--require-tools | --allow-missing-tools]')
}

// Check both directions. Discovery alone would silently accept a deleted proof file.
const obligations: Readonly<Record<string, number>> = {
  'group_lockbox.spthy': 4,
  'hidden_authors.pv': 1,
  'mlkem_secrecy.pv': 1,
  'opaque_partition_settlement.pv': 3,
  'link_key.pv': 3,
  'sealed_run.pv': 6,
  'split_dealing.pv': 4,
  'outcome_tokens.pv': 2,
  'standing_task.pv': 6,
}
const models = (readdirSync(cryptoDir, { recursive: true }) as string[]).filter(name => /\.(pv|spthy)$/u.test(name)).sort()
for (const name of models) {
  if (!Object.hasOwn(obligations, name)) throw new Error(`Unregistered proof file: ${name}. Update obligations in tools/verify-crypto.ts.`)
}
for (const name of Object.keys(obligations)) {
  if (!models.includes(name)) throw new Error(`Missing proof file: ${name}`)
}

interface NegativeControl {
  readonly replace: string
  readonly with: string
  /** All that must fail without it. Every other obligation of the file must still hold. */
  readonly refuted: readonly string[]
}

const SAME_KEY = 'event(ExecutorAccepts(request, box, keyE, workE)) && event(CheckerAccepts(request, keyC, workC)) ==> keyE = keyC'
const SAME_RUN = 'event(ExecutorAccepts(request, box, keyE, workE)) && event(CheckerAccepts(request, keyC, workC)) ==> workE = workC'
const OWN_REQUEST = 'event(ExecutorAccepts(opened, box, keyE, workE)) && event(Sealed(asked, box)) ==> opened = asked'

const SLOT_ALONE = 'event(OutputKnown(draft, slot)) ==> event(Opened(draft, slot))'
const WORK_SHOWN = 'event(WorkKnown(draft)) ==> event(Opened(draft, slot))'
const OWN_TASK = 'event(SeatOpens(opened, seat, wrap)) && event(Boxed(asked, other, wrap)) ==> opened = asked'
const OWN_SEAT = 'event(SeatOpens(opened, seat, wrap)) && event(Boxed(asked, other, wrap)) ==> seat = other'
const SEATS_KEY = 'event(SeatAccepts(draft, keyA, workA)) && event(SeatAccepts(draft, keyB, workB)) ==> keyA = keyB'
const SEATS_WORK = 'event(SeatAccepts(draft, keyA, workA)) && event(SeatAccepts(draft, keyB, workB)) ==> workA = workB'

// Require the specific refutations from each temporary model, never just a nonzero exit.
const controls: Readonly<Record<string, readonly NegativeControl[]>> = {
  'group_lockbox.spthy': [{
    replace: 'OnlySuite(suite), ',
    with: '',
    refuted: ['lockbox_sole_post_quantum_suite (all-traces)'],
  }],
  'opaque_partition_settlement.pv': [{
    replace: 'if digest(groupId, ct) = d then',
    with: '',
    refuted: ['event(DigestAccepted(groupId, ct)) ==> event(Settled(groupId, ct))'],
  }],
  // An answerer that takes the link as confirmed without opening the offerer's first record
  'link_key.pv': [{
    replace: '  let m = open(record, lane(k, toAnswerer)) in\n',
    with: '',
    refuted: ['event(AnswererConfirms(a, b, t, k)) ==> event(OffererAccepts(a, b, t, k))'],
  }],
  'sealed_run.pv': [
    // No salt: a guess of the input can be compared with the request, and the request no longer fixes the key
    {
      replace: 'fun saltOf(key) : bitstring.',
      with: 'const noSalt : bitstring.\nletfun saltOf(k : key) = noSalt.',
      refuted: ['Weak secret secretInput', SAME_KEY],
    },
    // Executor and checker don't compare the commitment: one ciphertext can show them two runs
    {
      replace: 'letfun fits(run : bitstring, k : key, work : bitstring) = (commit(saltOf(k), runId(work)) = run).',
      with: 'letfun fits(run : bitstring, k : key, work : bitstring) = true.',
      refuted: [SAME_KEY, SAME_RUN],
    },
    // The box doesn't name its request: somebody can ask with it again on other terms
    {
      replace: 'letfun bound(draft : bitstring) = draft.',
      with: 'letfun bound(draft : bitstring) = boxTag.',
      refuted: [OWN_REQUEST],
    },
    // An opening for anybody who asks for one
    {
      replace: 'let reader = kpk(skC) in',
      with: 'in(net, reader : kempk);',
      refuted: ['not attacker(secretInput)', 'not attacker(outputOf((program, secretInput)))', 'Weak secret secretInput'],
    },
  ],
  'outcome_tokens.pv': [
    // No slot in the word
    { replace: 'letfun inWord(slot : bit) = slot.', with: 'letfun inWord(slot : bit) = zero.', refuted: ['event(Counts(draft, now, j, v, w)) ==> event(RunFor(draft, j, now))'] },
    // One index for all attempts
    { replace: '= (slot, attempt).', with: '= sameIndex.', refuted: ['event(Counts(draft, now, j, v, w)) ==> event(Said(draft, j, v, w))'] },
    // One owner's secrets for all
    { replace: 'letfun whose(o : owner) = o.', with: 'letfun whose(o : owner) = ownerX.', refuted: ['event(Counts(draft, now, j, v, w)) ==> event(Said(draft, j, v, w))', 'event(Counts(draft, now, j, v, w)) ==> event(RunFor(draft, j, now))'] },
    // A second seat
    { replace: 'letfun otherSeat(s : bitstring, r : coins) = nothing.', with: 'letfun otherSeat(s : bitstring, r : coins) = share(seatTwo, s, r).', refuted: ['event(Counts(draft, now, j, v, w)) ==> event(Said(draft, j, v, w))', 'event(Counts(draft, now, j, v, w)) ==> event(RunFor(draft, j, now))'] },
  ],
  'standing_task.pv': [
    // One key for all slots: whoever is shown one slot has the outputs of all
    {
      replace: 'fun slotKey(key, bitstring) : key.',
      with: 'fun oneKey(key) : key.\nletfun slotKey(k : key, slot : bitstring) = oneKey(k).',
      refuted: [SLOT_ALONE],
    },
    // No seat in the wrap: that of one seat opens for another
    {
      replace: 'letfun seatIn(seat : bitstring) = seat.',
      with: 'letfun seatIn(seat : bitstring) = boxTag.',
      refuted: [OWN_SEAT],
    },
    // No task in the boxes: a seat takes them under other terms, and what it is asked to show there is that of the first task
    {
      replace: 'letfun taskIn(draft : bitstring) = draft.',
      with: 'letfun taskIn(draft : bitstring) = boxTag.',
      refuted: [SLOT_ALONE, WORK_SHOWN, OWN_TASK],
    },
    // Nobody compares the commitment: two seats can have two keys and two works, and a work that was shown can be boxed anew
    {
      replace: 'letfun fits(base : bitstring, k : key, work : bitstring) = (commit(saltOf(workKey(k)), runId(work)) = base).',
      with: 'letfun fits(base : bitstring, k : key, work : bitstring) = true.',
      refuted: [SLOT_ALONE, SEATS_KEY, SEATS_WORK],
    },
  ],
  'split_dealing.pv': [
    // A seat takes whatever its box has: each seat can get another part
    {
      replace: '= (partName(draft, part, k) = name).',
      with: '= true.',
      refuted: ['event(Takes(dealing, part, v)) && event(Takes(dealing, part, w)) ==> v = w'],
    },
    // The box doesn't say what it is for
    {
      replace: '= (draft, owner, attempt, seat).',
      with: '= boxTag.',
      refuted: ['event(Opened(opened, box)) && event(Boxed(sealed, box)) ==> opened = sealed'],
    },
    // A redo with the keys of the first attempt: the attacker's two seats have all three
    {
      replace: 'new l1 : key; new l2 : key; new l3 : key;',
      with: 'let l1 = k1 in let l2 = k2 in let l3 = k3 in',
      refuted: ['not attacker(secretInput)', 'Weak secret secretInput'],
    },
  ],
}

// ProVerif prints free names with [] and renumbers variables. Compare the actual
// query, including its conclusion, rather than counting lines ending in "true".
function queryId(text: string): string {
  const names = new Map<string, string>()
  return text.replaceAll('[]', '').replace(/\b(\w+)_\d+\b/gu, (variable, name: string) => {
    if (names.has(name) && names.get(name) !== variable) throw new Error('inconsistent query variable')
    names.set(name, variable)
    return name
  }).replace(/\s+/gu, '')
}

function declarations(source: string, tamarin: boolean): string[] {
  if (tamarin) {
    const text = source.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/gu, '')
    return [...text.matchAll(/\blemma\s+(\w+)\s*:\s*(exists-trace|all-traces)?/gu)]
      .map(([, name, kind]) => `${name} (${kind ?? 'all-traces'})`)
  }
  // This suite uses one obligation per query declaration, weak secret or choice process.
  const text = source.replace(/\(\*[\s\S]*?\*\)/gu, '')
  const queries = [...text.matchAll(/\bquery\s+([^.]+)\./gu)]
    .map(([, query]) => (query ?? '').split(';').at(-1)!.trim().replace(/^attacker\b/u, 'not attacker'))
  for (const [, name] of text.matchAll(/\bweaksecret\s+(\w+)\s*\./gu)) queries.push(`Weak secret ${name}`)
  if (/\bchoice\s*\[/u.test(text)) queries.push('Observational equivalence')
  return queries.map(queryId)
}

function check(path: string, tool: 'tamarin-prover' | 'proverif', claims: readonly string[], refuted: readonly string[] = []): void {
  const tamarin = tool === 'tamarin-prover'
  const args = tamarin ? ['--quit-on-warning', '--prove', path] : [path]
  const result = spawnSync(tool, args, { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout: 300_000 })
  const output = `${result.stdout ?? ''}\n${result.stderr ?? ''}`
  console.log(output)
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error(`checker exited ${result.status ?? result.signal}`)
  if (/wellformedness checks? failed/iu.test(output)) throw new Error('wellformedness check failed')

  const pending = new Set(claims)
  if (refuted.some(claim => !pending.has(claim))) throw new Error('negative control no longer names a declared claim')
  const lines = tamarin
    ? output.match(/^[ \t]*\w+ \((?:all-traces|exists-trace)\):.*$/gmu) ?? []
    : output.match(/^[ \t]*RESULT\b.*$/gmu) ?? []
  for (const line of lines) {
    const verdict = tamarin
      ? /^(.+): (verified|falsified - found trace) \(\d+ steps?\)$/u.exec(line.trim())
      : /^RESULT (.+) is (true|false)\.$/u.exec(line.trim())
    if (!verdict || !verdict[1]) throw new Error(`inconclusive or malformed result: ${line}`)
    const claim = tamarin ? verdict[1] : queryId(verdict[1])
    if (!pending.delete(claim)) throw new Error(`unexpected or duplicate result: ${line}`)
    const passed = verdict[2] === 'verified' || verdict[2] === 'true'
    const expectedPass = !refuted.includes(claim)
    if (passed !== expectedPass) throw new Error(`unexpected verdict: ${line}`)
  }
  if (pending.size) throw new Error(`missing proof results: ${[...pending].join(', ')}`)
}

let ran = 0
let skipped = 0
let failed = 0
for (const model of models) {
  const tamarin = model.endsWith('.spthy')
  const tool = tamarin ? 'tamarin-prover' : 'proverif'
  const path = join(cryptoDir, model)
  const source = readFileSync(path, 'utf8')
  const claims = declarations(source, tamarin)
  if (new Set(claims).size !== claims.length || claims.length !== obligations[model]) {
    throw new Error(`${model}: expected ${obligations[model]} unique obligations. Check declarations and update the inventory.`)
  }
  try {
    console.log(`[${tool}] verifying ${model}...`)
    check(path, tool, claims)
    for (const control of controls[model] ?? []) {
      console.log(`[${tool}] negative control for ${model}: expect ${control.refuted.join(' and ')} to fail`)
      const dir = ownedTempDir('crypto-control-')
      try {
        const mutated = join(dir, model)
        if (source.split(control.replace).length !== 2) throw new Error('expected exactly one negative-control edit')
        writeFileSync(mutated, source.replace(control.replace, control.with))
        check(mutated, tool, claims, tamarin ? control.refuted : control.refuted.map(queryId))
      } finally { rmSync(dir, { recursive: true, force: true }) }
    }
    ran++
  } catch (error) {
    const err = error as NodeJS.ErrnoException
    if (err.code === 'ENOENT' && err.path === tool) {
      skipped++
      console.log(`[${tool}] not found on PATH, skipping ${model}.`)
    } else {
      failed++
      console.error(`[${tool}] FAILED ${model}: ${error instanceof Error ? error.message : String(error)}`)
    }
  }
}
if (failed || (skipped && !flags.includes('--allow-missing-tools'))) process.exitCode = 1
const status = failed > 0 ? 'FAILED' : skipped > 0 ? 'INCOMPLETE' : 'COMPLETE'
console.log(`[verify:crypto] ${status}: ${ran} proof files verified; ${skipped} skipped; ${failed} failed.`)
