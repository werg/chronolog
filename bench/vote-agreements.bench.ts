/**
 * What one device pays to settle questions with Malachite:
 * `pnpm bench:agreements <voters> <questions> <tries without an answer>`.
 * One device runs the driver, with its journal in memory; the others' steps are made up, each voter's
 * for all questions in one vote, and given as votes already checked. One of those votes is made,
 * signed and checked for real, and timed by itself.
 */
import { readFile } from 'node:fs/promises'
import { bytesToHex, NO_STEP } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { authorId, decodeEntry, encodeEntry, entryId, entryRoot, HISTORY_START, readVote, sealEntries, sealHolds, voteParts, type AgreementStep, type EntryPart, type VoteQuestion } from '@chronolog/kernel'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { MemoryBytesStore } from '@chronolog/records'
import { firstToPropose, VoteAgreements, type AgreedAnswer, type AgreeingVote } from '../packages/peer-session/src/vote-agreements.js'

const [n = 4, count = 1, nil = 0] = process.argv.slice(2).map(Number)
const DOMAIN = 'pay', FROM = 1_766_400_000_000, SELF = 1
const memoryMb = () => { (globalThis as { gc?: () => void }).gc?.(); return process.memoryUsage().rss / 1e6 }
const idOf = (...at: (string | number)[]) => new Uint8Array(Buffer.from(at.join('/').padEnd(32, '.')).subarray(0, 32))

const engine = await createWasiProtocolEngine({ bytes: await readFile(new URL('../packages/materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
const ids = Array.from({ length: n }, (_, i) => { const id = new Uint8Array(32); new DataView(id.buffer).setUint32(0, i + 1); return id })
const questions = Array.from({ length: count }, (_, i): VoteQuestion => ({ under: NO_STEP, topic: `account/${i}`, after: HISTORY_START, from: FROM }))
const voters = { from: FROM, signers: ids.map(bytesToHex) }
const first = new Map(questions.map(q => [q, firstToPropose(DOMAIN, q, voters, 0)]))
const answer = new Uint8Array(32).fill(0xab), named = Array.from({ length: Math.min(1_024, Math.ceil(n * 2 / 3)) }, (_, i) => idOf('first', String(i).padStart(4, '0')))

const store = new MemoryBytesStore(), log: AgreeingVote[] = [], own: AgreementStep[][] = [], agreed: AgreedAnswer[] = []
const journal = await ProtocolStepJournal.open({ store, logId: 'aa'.repeat(32), signer: 'bb'.repeat(32), owner: 'bench', expectedFence: 0, create: true })
// A try without an answer ends by its timers: they fire when nothing else is to do
const timers = new Set<() => void>()
const driver = new VoteAgreements({
  domain: DOMAIN, self: ids[SELF]!, voters, under: NO_STEP, journal, engine: () => Promise.resolve(engine),
  clock: { now: () => 0, after: (_, run) => { timers.add(run); return () => { timers.delete(run) } } },
  host: {
    votes: () => log.filter(v => v.by === ids[SELF]),
    propose: () => ({ answer, votes: named, throughMs: null }),
    judge: () => 'valid',
    vote: said => { own.push([...said.agreements]); return Promise.resolve([{ id: idOf('own', own.length), by: ids[SELF]!, places: [], agreements: said.agreements }]) },
    askOwn: heard => { for (const id of ids) heard(id) },
    handOn: () => undefined,
    agreed: (_, a) => { agreed.push(a) },
  },
})
const before = memoryMb(), began = performance.now(), cpu = process.cpuUsage()
let received = 0, most = 0
/** The others' votes of one step, one after another. */
async function others(step: AgreementStep['step'], round: number, say: Uint8Array | null): Promise<void> {
  for (const [i, by] of ids.entries()) {
    if (i === SELF) continue
    const agreements = questions.filter(q => step !== 'propose' || (first.get(q)! + round) % n === i).map((q): AgreementStep => step === 'propose'
      ? { ...q, try: round, step, answer, backed: null, votes: named, throughMs: null } : { ...q, try: round, step, answer: say })
    if (agreements.length === 0) continue
    driver.receive({ id: idOf(step, round, i), by, places: [], agreements })
    received++
    await driver.settled()
  }
}
for (const q of questions) driver.open(q, voters, 0)
await driver.settled()
for (let round = 0; round <= nil; round++) {
  const say = round < nil ? null : answer
  if (say !== null) await others('propose', round, say)
  for (const step of ['prevote', 'precommit'] as const) {
    await others(step, round, say)
    if (agreed.length < count) most = Math.max(most, memoryMb())
    if (say !== null) continue
    for (const run of [...timers]) { timers.delete(run); run() }
    await driver.settled()
  }
}
const used = process.cpuUsage(cpu), ms = performance.now() - began
if (agreed.length !== count) throw new Error(`${agreed.length} of ${count} agreed: ${JSON.stringify(questions.map(q => driver.status(q)))}`)

// One ordinary vote with a step on every question, as it goes over the network
const seed = new Uint8Array(32).fill(7), key = mldsa65PublicKeyFromSeedSync(seed), by = authorId('ml-dsa-65', key)
const head = { log: ids[0]!, domain: `votes/${DOMAIN}`, by, at: FROM }
const parts: EntryPart[] = [['request', 'v-1'], ['after', ids[0]!], ...voteParts({ agreements: questions.map((q): AgreementStep => ({ ...q, try: 0, step: 'precommit', answer })) })]
const id = entryId(head, entryRoot(seed, parts)), made = encodeEntry({ head, seed, parts, seal: sealEntries([id], seed)[0]! })
let checks = 0
const checking = process.cpuUsage()
for (const until = performance.now() + 1_000; performance.now() < until; checks++) {
  const entry = decodeEntry(made), own = entryId(entry.head, entryRoot(entry.seed, entry.parts))
  if (readVote(entry.head, entry.parts) === null || !sealHolds(entry.seal, { id: own, copy: own }, key)) throw new Error('its own vote')
}
const checked = process.cpuUsage(checking)
console.log(JSON.stringify({
  voters: n, questions: count, triesWithoutAnswer: nil, votesIn: received, votesOut: own.length,
  driverCpuMs: Math.round((used.user + used.system) / 1000), wallMs: Math.round(ms), memoryMb: Math.round(most - before),
  voteBytes: made.length, checkCpuMs: +((checked.user + checked.system) / 1000 / checks).toFixed(2), bytesIn: received * made.length,
}))
driver.close()
