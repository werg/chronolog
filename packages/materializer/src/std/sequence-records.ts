import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, isSigningPublicKeyHex, type LogGenesis } from '@chronolog/protocol'
import { casRef, type ContentAddressedStore } from '@chronolog/records'
import { SEQUENCE_RECORDS_PROGRAM_SOURCE } from '../std-programs.generated.js'


export async function createSequenceRecordsGenesis(input: {
  readonly cas: ContentAddressedStore
  readonly writers: readonly string[]
  readonly salt: Uint8Array
}): Promise<LogGenesis> {
  const writers = [...input.writers].sort()
  if (writers.length < 1 || writers.length > 16 || new Set(writers).size !== writers.length ||
      writers.some(k => !isSigningPublicKeyHex(k)) || input.salt.length !== 16) throw new Error('SEQUENCE_RECORDS_GENESIS_INVALID')
  const moduleRef = casRef(await input.cas.put(utf8(SEQUENCE_RECORDS_PROGRAM_SOURCE), [], 'public'))
  return {
    version: 1, privateLog: false, salt: input.salt.slice(),
    limits: { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 1024 * 1024, maxUpdatesPerOp: 1, maxFuel: 200000 },
    initialTopics: {
      $reducers: {
        // The records program imports no builtin. Enabling none keeps this genesis, the proof
        // template the sequence guests embed and every receipt over it independent of builtin
        // rebuilds (a new sqlite-cas hash would otherwise invalidate all of them).
        runtime: { js: DEFAULT_RUNTIME_MANIFEST.js, builtins: {} },
        imports: { 'chronolog/sequence-records/v1': moduleRef },
        topics: {
          $admission: { module: 'chronolog/sequence-records/v1', export: 'governance' },
          records: { module: 'chronolog/sequence-records/v1', export: 'records' },
        },
      },
      $admission: { writers }, records: {},
    },
  }
}
