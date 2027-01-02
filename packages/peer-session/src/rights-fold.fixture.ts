/** A log's rights and a program that is folded under them, without a session: what the host of programs tells them, and what becomes of a write. */
import { accountSubject, type Power } from '@chronolog/authority'
import { utf8 } from '@chronolog/canonical'
import { createInProcessSandbox, type ReducerSandbox } from '@chronolog/materializer'
import { DomainFoldEngine, type CommandOutcomeRecord, type EntryStatement, type LogEntry } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'
import { expect } from 'vitest'
import { wholeCheck } from './authority-page.fixture.js'
import { circleId } from './circles.js'
import { createAuthorityEntry } from './authority-fold.js'
import { credentialNote, signJoinAttestation } from './authority-credentials.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { BindRegister } from './authority-registers.js'
import { written } from './entries.fixture.js'
import { LogAuthorityView } from './log-authority-view.js'
import { ModulePrograms, queryTopics, type ModuleProgram } from './log-programs.js'
import { buildLogGenesis, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { bindingProgramHash } from './named-bytes.js'
import { DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF } from './program-registry.js'

/** One device: its programs, which know nothing of what another's have read, and the topics as it folded them. */
export interface FoldingDevice {
  readonly engine: DomainFoldEngine
  readonly program: ModuleProgram
  /** Fold `entry` where it stands. `fuel`: the most that a command may take. */
  fold(entry: LogEntry, fuel?: number): Promise<CommandOutcomeRecord>
  /** What a read of `topic` answers, which has no author. */
  ask(topic: string, input: unknown): Promise<unknown>
}

/** A log whose owner is `ann`, with `topics` that all run `source`. `powers`: what the genesis gives, beside what its creator and the sign-in service have; by default nothing. */
export async function rightsFold({ source, topics, powers = [], imports = async () => ({}), config }: {
  readonly source: string
  readonly topics: readonly string[]
  readonly powers?: readonly Power[]
  readonly imports?: (cas: ContentAddressedStore) => Promise<Readonly<Record<string, string>>>
  /** The binding's signed config. */
  readonly config?: BindRegister['config']
}) {
  const owner = createLogIdentity(), issuer = createLogIdentity()
  let now = 1_800_000_000_000
  const { genesis, entries } = buildLogGenesis({ creator: owner, creatorAccountId: 'ann', createdAtMs: now, powers, trustedIssuers: [issuer.publicKeyHex] }), { logId } = genesis
  const view = new LogAuthorityView(genesis, undefined, () => wholeCheck)
  view.ingest(entries.map(e => e.said))
  const sqliteDriver = await createSqliteCasDriver(), cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), module = `cas:sha256-${await cas.put(utf8(source), [], 'public')}`
  const made = { topics, domain: '/', module, exportName: 'default', imports: await imports(cas), builtins: { 'chronolog:sqlite': sqliteDriver.builtinId }, initialState: null, interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF, ...(config === undefined ? {} : { config }) }
  const binding: BindRegister = { ...made, programHash: bindingProgramHash(made), revision: 0, boundMs: topics.map(() => 0), sinceMs: 0, owner: accountSubject('ann'), made: { key: owner.id, atMs: 0, by: [] } }

  const attest = (device: LogPrincipalIdentity, accountId: string) => {
    const body = { logId, deviceHex: device.publicKeyHex, accountId, issuedAtMs: now, expiresAtMs: now + 3_600_000 }
    return { issuerHex: issuer.publicKeyHex, issuedAtMs: body.issuedAtMs, expiresAtMs: body.expiresAtMs, signatureHex: signJoinAttestation(issuer.signingSeed, body) }
  }
  /** Say something in the authority, and see that it counts. */
  const say = (author: LogPrincipalIdentity, assertions: readonly AuthorityAssertion[]): void => {
    const entry = createAuthorityEntry({ logId, author, authorTimeMs: ++now, assertions: [...assertions] }).said
    view.ingest([entry])
    expect(view.whyWithout(entry)).toBeNull()
  }
  return {
    genesis, view, owner, sqliteDriver, say, logId,
    now: () => now,
    /** `device` joins by nothing but the word of a sign-in service. */
    signIn: (device: LogPrincipalIdentity, accountId: string): void => { say(device, [{ relation: 'join', attestation: { accountId, ...attest(device, accountId) } }]) },
    /** What a guest's entry carries beside its command. */
    credential: (device: LogPrincipalIdentity, accountId: string): EntryStatement => credentialNote(accountId, attest(device, accountId)),
    write: (author: LogPrincipalIdentity, topic: string, command: string, input: unknown, notes: readonly EntryStatement[] = []): LogEntry =>
      written(author, { logId, domain: '/', at: ++now, commands: [{ topic, command, input }], notes: [...notes] }).said,
    device: (sandbox: ReducerSandbox = createInProcessSandbox({ sqliteDriver })): FoldingDevice => {
      const programs = new ModulePrograms({ logId, cas, sandbox }), program = programs.forBinding(binding) as ModuleProgram
      const engine = new DomainFoldEngine({ domain: '/', label: 'public', logId })
      engine.registerProgram(program)
      for (const topic of topics) engine.bindInitial(topic, binding.programHash, {})
      const bound = new Map(topics.map(topic => [topic, binding.programHash]))
      const states = () => queryTopics(new Map(topics.map(topic => [topic, engine.getTopicState(topic)])))
      return {
        engine, program,
        async fold(entry, fuel = 10_000_000) {
          const at = entry.head.at!, outcomes = await engine.fold([{ entry, rules: view.rulesAt('/', { position: at, dateMs: at }, { fuel: () => fuel, signedIn: () => { /* nobody sends signals here */ } }) }])
          expect(outcomes).toHaveLength(1)
          return outcomes[0]!
        },
        ask: (topic, input) => program.query(engine.getTopicState(topic), input, {
          label: 'public', topic, results: [], topics: states(), topicPrograms: bound, whoMay: view.whoMay(now), foldHeads: engine.foldHeads(),
          // The domain as a sibling would see it
          domains: { '/': { label: 'public', casPartition: 'public', topics: states() as never, topicBindings: programs.bindingsFor('/', bound) } },
        }),
      }
    },
  }
}

/** The id of a circle that `keeper` starts. */
export const circleOf = (keeper: LogPrincipalIdentity): string => circleId(keeper.id, '7'.repeat(32))
