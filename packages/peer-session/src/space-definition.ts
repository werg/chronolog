import { interpretationCommitment, type JsonValue } from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'
import type { EffectProgramConfig } from '../../protocol/src/effect-values.js'
import { ApplicationSpace, type ApplicationLease } from './application-space.js'
import type { ApplicationDevice } from './device.js'
import { effectReleaseProgram } from './effects-program.js'
import {
  createLogGenesis,
  type ConsensusSeed,
  type CreatedLogGenesis,
  type CreateLogGenesisOptions,
  type LogMemberSeed,
  type LogTopicSeed,
} from './genesis.js'
import type { ApplicationSession, OpenApplicationSessionOptions } from './session.js'

const OWNER_NAME = /^[a-z][a-z0-9_-]{0,63}$/u

/**
 * Pure, deterministic on-log directory reducer for a multi-owner `ApplicationSpace`.
 * Records logical owner names -> immutable genesis `logId` bindings as signed facts.
 */
export const SPACE_DIRECTORY_SOURCE = `
const OWNER_NAME = /^[a-z][a-z0-9_-]{0,63}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const SCOPES = ['open', 'public', 'log'];
function norm(state) {
  const owners = state && typeof state === 'object' && state.owners && typeof state.owners === 'object' && !Array.isArray(state.owners)
    ? state.owners : {};
  return { format: 'chronolog-space-directory/v1', owners };
}
export default {
  reduce(state, tx, ctx) {
    if (!ctx.can('administrator')) return { ok: false, code: 'unauthorized' };
    const cur = norm(state);
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, code: 'invalid_input' };
    if (input.action === 'registerOwner') {
      const o = input.owner;
      if (!o || typeof o !== 'object' || Array.isArray(o) ||
          typeof o.name !== 'string' || !OWNER_NAME.test(o.name) ||
          typeof o.logId !== 'string' || !HEX64.test(o.logId) ||
          typeof o.privateLog !== 'boolean' ||
          !(o.executionEnvironment === null || o.executionEnvironment === 'on-log') ||
          !SCOPES.includes(o.consensusPartition)) {
        return { ok: false, code: 'invalid_space_owner' };
      }
      const existing = Object.prototype.hasOwnProperty.call(cur.owners, o.name) ? cur.owners[o.name] : null;
      if (existing !== null) {
        if (existing.logId !== o.logId) return { ok: false, code: 'space_owner_conflict' };
        if (existing.privateLog !== o.privateLog || existing.executionEnvironment !== o.executionEnvironment) {
          return { ok: false, code: 'space_owner_immutable' };
        }
        // Consensus scope can upgrade monotonically from 'open' -> 'public' | 'log', never downgrade.
        if (existing.consensusPartition !== 'open' && o.consensusPartition !== existing.consensusPartition) {
          return { ok: false, code: 'space_owner_consensus_downgrade' };
        }
      }
      const record = {
        name: o.name,
        logId: o.logId,
        privateLog: o.privateLog,
        executionEnvironment: o.executionEnvironment,
        consensusPartition: o.consensusPartition,
        retired: existing ? existing.retired === true : false,
      };
      return {
        ok: true,
        state: { ...cur, owners: { ...cur.owners, [o.name]: record } },
        events: [{ topic: 'space.owner_registered', payload: { name: o.name, logId: o.logId } }],
      };
    }
    if (input.action === 'retireOwner') {
      if (typeof input.name !== 'string' || !Object.prototype.hasOwnProperty.call(cur.owners, input.name)) {
        return { ok: false, code: 'unknown_space_owner' };
      }
      const existing = cur.owners[input.name];
      if (existing.retired === true) return { ok: true, state: cur };
      return {
        ok: true,
        state: { ...cur, owners: { ...cur.owners, [input.name]: { ...existing, retired: true } } },
        events: [{ topic: 'space.owner_retired', payload: { name: input.name, logId: existing.logId } }],
      };
    }
    return { ok: false, code: 'unknown_action' };
  },
  query(state, input) {
    const cur = norm(state);
    if (input && typeof input === 'object' && !Array.isArray(input)) {
      if (input.kind === 'owner' && typeof input.name === 'string') {
        return Object.prototype.hasOwnProperty.call(cur.owners, input.name) ? cur.owners[input.name] : null;
      }
      if (input.kind === 'owners') {
        const includeRetired = input.includeRetired === true;
        return Object.keys(cur.owners).sort()
          .map(name => cur.owners[name])
          .filter(o => includeRetired || o.retired !== true);
      }
    }
    return cur;
  },
};
`.trim()

export interface SpaceOwnerRecord {
  readonly name: string
  readonly logId: string
  readonly privateLog: boolean
  readonly executionEnvironment: 'on-log' | null
  readonly consensusPartition: 'open' | 'public' | 'log'
  readonly retired: boolean
}

export interface SpaceOwnerSpec {
  readonly privateLog?: boolean
  readonly executionEnvironment?: 'on-log'
  /** `'open'` or omitted selects the zero-overhead local-first CRDT path. */
  readonly consensus?: ConsensusSeed | 'open'
  /** Optional sealed on-log effect release program wired automatically into imports/topics/seals. */
  readonly effects?: { readonly topic?: string; readonly config: EffectProgramConfig }
  readonly imports?: Readonly<Record<string, string>>
  readonly topics?: Readonly<Record<string, LogTopicSeed>>
  readonly seals?: CreateLogGenesisOptions['seals']
  readonly interpretation?: CreateLogGenesisOptions['interpretation']
  readonly limits?: CreateLogGenesisOptions['limits']
  readonly fuel?: CreateLogGenesisOptions['fuel']
  readonly admission?: CreateLogGenesisOptions['admission']
  readonly keysPolicy?: CreateLogGenesisOptions['keysPolicy']
}

export interface ApplicationSpaceDefinitionInput {
  readonly owners: Readonly<Record<string, SpaceOwnerSpec>>
  readonly directory?: {
    readonly privateLog?: boolean
    readonly executionEnvironment?: 'on-log'
    readonly consensus?: ConsensusSeed | 'open'
    readonly admission?: CreateLogGenesisOptions['admission']
  }
}

export interface ApplicationSpaceDefinition {
  readonly format: 'chronolog-application-space/v1'
  readonly definitionId: string
  readonly owners: Readonly<Record<string, SpaceOwnerSpec>>
  readonly directory: {
    readonly privateLog: boolean
    readonly executionEnvironment?: 'on-log'
    readonly consensus?: ConsensusSeed
    readonly admission?: CreateLogGenesisOptions['admission']
  }
}

function mergeSeals(a: CreateLogGenesisOptions['seals'], b: CreateLogGenesisOptions['seals']): NonNullable<CreateLogGenesisOptions['seals']> | undefined {
  if (a === undefined) return b
  if (b === undefined) return a
  const reducers = [...new Set([...(a.reducers ?? []), ...(b.reducers ?? [])])]
  const paths = [...(a.paths ?? []), ...(b.paths ?? [])]
  return { reducers, paths }
}

function consensusPartitionOf(seed: ConsensusSeed | 'open' | undefined): 'open' | 'public' | 'log' {
  if (seed === undefined || seed === 'open') return 'open'
  const s = seed.partition ?? 'log'
  return s === 'public' || s === 'log' ? s : 'log'
}

/**
 * Declare a multi-owner application whose independent logs each choose their own
 * privacy, interpretation, effect-release, and consensus model (e.g. open CRDT notes
 * alongside a Raft/BFT ledger and a sealed payout log) under one shared `ApplicationSpace`.
 */
export function defineApplicationSpace(input: ApplicationSpaceDefinitionInput): ApplicationSpaceDefinition {
  if (input === null || typeof input !== 'object' || input.owners === null || typeof input.owners !== 'object' || Array.isArray(input.owners)) {
    throw new Error('SPACE_DEFINITION_INVALID')
  }
  const names = Object.keys(input.owners).sort()
  if (names.length === 0 || names.length > 64) throw new Error('SPACE_DEFINITION_OWNERS_RANGE')
  const owners: Record<string, SpaceOwnerSpec> = {}
  const summary: Record<string, JsonValue> = {}
  for (const name of names) {
    if (!OWNER_NAME.test(name)) throw new Error(`SPACE_OWNER_NAME_INVALID:${name}`)
    const spec = input.owners[name]!
    if (spec === null || typeof spec !== 'object' || Array.isArray(spec)) throw new Error(`SPACE_OWNER_SPEC_INVALID:${name}`)
    const normalized: SpaceOwnerSpec = {
      ...spec,
      ...(spec.effects !== undefined ? { executionEnvironment: 'on-log' as const } : {}),
    }
    owners[name] = Object.freeze(normalized)
    summary[name] = {
      privateLog: normalized.privateLog ?? true,
      executionEnvironment: normalized.executionEnvironment ?? null,
      consensusPartition: consensusPartitionOf(normalized.consensus),
      topics: Object.keys(normalized.topics ?? {}).sort(),
      effectsTopic: normalized.effects ? (normalized.effects.topic ?? 'effects') : null,
    }
  }
  const dirConsensus = input.directory?.consensus === 'open' ? undefined : input.directory?.consensus
  const directory = Object.freeze({
    privateLog: input.directory?.privateLog ?? false,
    ...(input.directory?.executionEnvironment === undefined ? {} : { executionEnvironment: input.directory.executionEnvironment }),
    ...(dirConsensus === undefined ? {} : { consensus: dirConsensus }),
    ...(input.directory?.admission === undefined ? {} : { admission: input.directory.admission }),
  })
  const definitionId = interpretationCommitment('application-space-definition', {
    format: 'chronolog-application-space/v1',
    directory: { privateLog: directory.privateLog, executionEnvironment: directory.executionEnvironment ?? null, consensusPartition: consensusPartitionOf(directory.consensus) },
    owners: summary,
  })
  return Object.freeze({ format: 'chronolog-application-space/v1', definitionId, owners: Object.freeze(owners), directory })
}

async function createOwnerGenesis(spec: SpaceOwnerSpec, common: {
  readonly creator: LogMemberSeed
  readonly members?: readonly LogMemberSeed[]
}): Promise<CreatedLogGenesis> {
  const effectSeed = spec.effects === undefined ? undefined : effectReleaseProgram(spec.effects.config, spec.effects.topic)
  const consensus = spec.consensus === 'open' ? undefined : spec.consensus
  const combinedSeals = mergeSeals(spec.seals, effectSeed?.seals)
  return createLogGenesis({
    creator: common.creator,
    ...(common.members === undefined ? {} : { members: common.members }),
    privateLog: spec.privateLog ?? true,
    ...(spec.executionEnvironment === undefined ? {} : { executionEnvironment: spec.executionEnvironment }),
    ...(consensus === undefined ? {} : { consensus }),
    imports: { ...(spec.imports ?? {}), ...(effectSeed?.imports ?? {}) },
    topics: { ...(spec.topics ?? {}), ...(effectSeed?.topics ?? {}) },
    ...(combinedSeals === undefined ? {} : { seals: combinedSeals }),
    ...(spec.interpretation === undefined ? {} : { interpretation: spec.interpretation }),
    ...(spec.limits === undefined ? {} : { limits: spec.limits }),
    ...(spec.fuel === undefined ? {} : { fuel: spec.fuel }),
    ...(spec.admission === undefined ? {} : { admission: spec.admission }),
    ...(spec.keysPolicy === undefined ? {} : { keysPolicy: spec.keysPolicy }),
  })
}

export interface CreatedApplicationSpace {
  readonly definition: ApplicationSpaceDefinition
  readonly directory: CreatedLogGenesis
  readonly owners: Readonly<Record<string, CreatedLogGenesis>>
}

/** Create the on-log space directory genesis and every declared owner log genesis. */
export async function createApplicationSpace(
  definition: ApplicationSpaceDefinition,
  options: { readonly creator: LogMemberSeed; readonly members?: readonly LogMemberSeed[] },
): Promise<CreatedApplicationSpace> {
  const directory = await createLogGenesis({
    creator: options.creator,
    ...(options.members === undefined ? {} : { members: options.members }),
    privateLog: definition.directory.privateLog,
    ...(definition.directory.executionEnvironment === undefined ? {} : { executionEnvironment: definition.directory.executionEnvironment }),
    ...(definition.directory.consensus === undefined ? {} : { consensus: definition.directory.consensus }),
    ...(definition.directory.admission === undefined ? {} : { admission: definition.directory.admission }),
    imports: { 'chronolog/space-directory': SPACE_DIRECTORY_SOURCE },
    topics: { space: { module: 'chronolog/space-directory' } },
  })
  const owners: Record<string, CreatedLogGenesis> = {}
  for (const [name, spec] of Object.entries(definition.owners)) {
    owners[name] = await createOwnerGenesis(spec, options)
  }
  return Object.freeze({ definition, directory, owners: Object.freeze(owners) })
}

type OwnerSessionOptions = Omit<OpenApplicationSessionOptions, 'store' | 'device' | 'release' | 'logId'>

export interface ManagedApplicationSpace {
  readonly space: ApplicationSpace
  readonly directory: ApplicationSession
  owners(options?: { readonly includeRetired?: boolean }): Promise<readonly SpaceOwnerRecord[]>
  owner(name: string, options?: OwnerSessionOptions): Promise<ApplicationLease>
  /** Dynamically create a brand-new owner log (e.g. a Raft/BFT or sealed-effects log) and register it on-log. */
  addOwner(name: string, spec: SpaceOwnerSpec, options?: { readonly members?: readonly LogMemberSeed[] }): Promise<{ readonly created: CreatedLogGenesis; readonly lease: ApplicationLease }>
  /** Mark an owner retired on-log without erasing its provenance. */
  retireOwner(name: string): Promise<void>
  close(): Promise<void>
}

/**
 * Open a multi-owner `ApplicationSpace` backed by its sovereign on-log directory.
 * Initial owners supplied in `created` are registered on-log if absent; peers syncing
 * the directory log discover all owners (including dynamically added consensus logs).
 */
export async function openDefinedApplicationSpace(options: {
  readonly store: BytesStore
  readonly device: ApplicationDevice
  readonly directory: CreatedLogGenesis | { readonly logId: string; readonly genesis?: Uint8Array; readonly casNodes?: CreatedLogGenesis['casNodes']; readonly epoch0Key?: Uint8Array }
  readonly owners?: Readonly<Record<string, CreatedLogGenesis>>
}): Promise<ManagedApplicationSpace> {
  const space = new ApplicationSpace({
    store: options.store,
    device: options.device,
  })
  const dirGenesisBytes = 'genesisBytes' in options.directory ? options.directory.genesisBytes : options.directory.genesis
  const dirLease = await space.acquire(options.directory.logId, {
    ...(dirGenesisBytes === undefined ? {} : { genesis: dirGenesisBytes }),
    ...(options.directory.casNodes === undefined ? {} : { casNodes: options.directory.casNodes }),
    ...(options.directory.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, options.directory.epoch0Key]]) }),
  })
  const directory = dirLease.session
  const knownGenesises = new Map<string, CreatedLogGenesis>()
  const registerOnLog = async (name: string, created: CreatedLogGenesis): Promise<void> => {
    knownGenesises.set(name, created)
    const existing = (await directory.query('space', { kind: 'owner', name })).value as SpaceOwnerRecord | null
    const initialAdmission = created.genesis.initialTopics.$admission as Readonly<Record<string, JsonValue>> | undefined
    const initialScopes = initialAdmission?.consensusPartitions as Readonly<Record<string, { readonly partition?: 'public' | 'log' }>> | undefined
    const firstScope = initialScopes === undefined ? undefined : Object.values(initialScopes)[0]?.partition
    const consensusPartition: 'open' | 'public' | 'log' = firstScope === 'public' || firstScope === 'log' ? firstScope : 'open'
    if (existing !== null && existing.logId === created.logId && existing.consensusPartition === consensusPartition) return
    const op = await directory.submit({
      updates: [{
        topic: 'space',
        input: {
          action: 'registerOwner',
          owner: {
            name,
            logId: created.logId,
            privateLog: created.genesis.privateLog,
            executionEnvironment: created.genesis.executionEnvironment ?? null,
            consensusPartition,
          },
        },
      }],
    })
    const outcome = await op.materialized()
    if (outcome.outcome !== 'accepted') throw new Error(`SPACE_OWNER_REGISTER_FAILED:${outcome.rejectionCode ?? 'rejected'}`)
  }
  if (options.owners !== undefined) {
    for (const [name, created] of Object.entries(options.owners)) {
      await registerOnLog(name, created)
    }
  }
  return Object.freeze({
    space,
    directory,
    async owners(opts: { readonly includeRetired?: boolean } = {}): Promise<readonly SpaceOwnerRecord[]> {
      const list = (await directory.query('space', { kind: 'owners', includeRetired: opts.includeRetired === true })).value
      return Array.isArray(list) ? (list as readonly SpaceOwnerRecord[]) : []
    },
    async owner(name: string, ownerOpts: OwnerSessionOptions = {}): Promise<ApplicationLease> {
      const rec = (await directory.query('space', { kind: 'owner', name })).value as SpaceOwnerRecord | null
      if (rec === null) throw new Error(`SPACE_OWNER_UNKNOWN:${name}`)
      const seed = knownGenesises.get(name)
      return space.acquire(rec.logId, {
        ...(seed === undefined ? {} : {
          genesis: seed.genesisBytes,
          casNodes: seed.casNodes,
          ...(seed.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, seed.epoch0Key]]) }),
        }),
        ...ownerOpts,
      })
    },
    async addOwner(name: string, spec: SpaceOwnerSpec, addOpts: { readonly members?: readonly LogMemberSeed[] } = {}): Promise<{ readonly created: CreatedLogGenesis; readonly lease: ApplicationLease }> {
      if (!OWNER_NAME.test(name)) throw new Error(`SPACE_OWNER_NAME_INVALID:${name}`)
      const normalized: SpaceOwnerSpec = {
        ...spec,
        ...(spec.effects !== undefined ? { executionEnvironment: 'on-log' as const } : {}),
      }
      const created = await createOwnerGenesis(normalized, {
        creator: {
          publicKey: options.device.identity.publicKey,
          wrapKey: options.device.wrapKey.publicKey,
          administrator: true,
          writer: true,
        },
        ...(addOpts.members === undefined ? {} : { members: addOpts.members }),
      })
      await registerOnLog(name, created)
      const lease = await space.acquire(created.logId, {
        genesis: created.genesisBytes,
        casNodes: created.casNodes,
        ...(created.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, created.epoch0Key]]) }),
      })
      return { created, lease }
    },
    async retireOwner(name: string): Promise<void> {
      const op = await directory.submit({ updates: [{ topic: 'space', input: { action: 'retireOwner', name } }] })
      const outcome = await op.materialized()
      if (outcome.outcome !== 'accepted') throw new Error(`SPACE_OWNER_RETIRE_FAILED:${outcome.rejectionCode ?? 'rejected'}`)
    },
    async close(): Promise<void> {
      await dirLease.release()
      await space.close()
    },
  })
}
