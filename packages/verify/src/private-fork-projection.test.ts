import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { branchBootstrapGroups, verifyBranchInitialState } from '@chronolog/materializer/branch-bootstrap'
import { assertValidPrivateReducersConfig, assertValidReducersConfig, privateGroupTopic, controlFamilyTopic } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'
import { openBranchInitialState } from '../../peer-session/src/branches.js'

/**
 * Independent projection oracle: the generated selection alone determines which original
 * states, seals and application code enter the child. Key subsets independently determine
 * which of those states can be read; public bytes must expose neither private identifiers nor
 * source code. This exercises the real signed-origin, encrypted-bootstrap and CAS transfer path.
 */
describe('private branch projection security island', () => {
  it('projects arbitrary default/subgroup selections without leaking omitted code or crossing key scopes', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const creator = { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true }
    const created = await createLogGenesis({ creator, privateLog: true, enableBranches: true })
    const parent = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
    try {
      await parent.rotateEpoch()
      const { groupId } = await parent.groups.create({ members: [device.identity.publicKey] })
      const groups = ['default', groupId]
      const names = ['private_notes', 'private_drafts', privateGroupTopic(groupId, 'vault'), privateGroupTopic(groupId, 'archive')]
      const modules = names.map((_, index) => `confidential/module_${index}`)
      const sources = modules.map((name, index) => `// ${name}\nexport default { reduce(_state, tx) { return { ok: true, state: { value: tx.payload, tag: 'private-state-${index}' } }; }, query(s) { return s; } };`)
      for (let groupIndex = 0; groupIndex < groups.length; groupIndex++) {
        const indices = [groupIndex * 2, groupIndex * 2 + 1], group = groups[groupIndex]!
        const registration = await parent.updatePrivateReducers({ group,
          imports: Object.fromEntries(indices.map(index => [modules[index]!, sources[index]!])),
          topics: Object.fromEntries(indices.map(index => [names[index]!, { module: modules[index]! }])),
        })
        expect((await registration.materialized()).outcome).toBe('accepted')
        const write = await parent.submit({ awaitMaterialized: true, updates: indices.map(index => ({ topic: names[index]!, input: index + 10 })) })
        expect((await write.materialized()).outcome).toBe('accepted')
        const seal = await parent.seal({ reducers: indices.map(index => names[index]!), paths: indices.map(index => ({ topic: names[index]!, path: 'value' })) })
        expect((await seal.materialized()).outcome).toBe('accepted')
      }
      const sourcePublic = assertValidReducersConfig(parent.topic('$reducers'))
      const configs = groups.map(group => assertValidPrivateReducersConfig(parent.topic(controlFamilyTopic('reducers', group)), sourcePublic.imports, group))
      const moduleHashes = modules.map((module, index) => parseCasRef(configs[Math.floor(index / 2)]!.imports[module]!))
      const destination = await createLogGenesis({ creator, privateLog: true, enableBranches: true })
      await fc.assert(fc.asyncProperty(fc.subarray([0, 1, 2, 3]), fc.boolean(), fc.subarray(groups), async (selection, suppliedOrigin, readable) => {
        const branch = await parent.fork({ topics: selection.map(index => names[index]!),
          ...(suppliedOrigin ? { origin: destination.genesis, casNodes: destination.casNodes } : {}),
        })
        const selected = new Set(selection)
        const pub = assertValidReducersConfig(branch.genesis.initialTopics.$reducers)
        expect(Object.keys(pub.topics).every(name => name.startsWith('$'))).toBe(true)
        expect(Object.keys(pub.imports).every(name => name.startsWith('chronolog/'))).toBe(true)
        const publicBytes = [branch.genesisBytes, ...branch.casNodes.filter(node => node.partition === 'public').map(node => node.bytes)]
        for (let index = 0; index < names.length; index++) {
          expect(branch.casNodes.some(node => node.hash === moduleHashes[index])).toBe(selected.has(index))
          for (const bytes of publicBytes) {
            for (const marker of [names[index]!, modules[index]!, `private-state-${index}`]) expect(Buffer.from(bytes).includes(marker)).toBe(false)
          }
        }
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), scope: branch.logId })
        await cas.putManyVerified(branch.casNodes)
        const all = await openBranchInitialState({ genesis: branch.genesis, cas, keys: (group, epoch) => epoch === 0 && branch.groupEpochKeys[group] !== undefined ? [branch.groupEpochKeys[group]] : [] })
        const partial = await openBranchInitialState({ genesis: branch.genesis, cas, keys: (group, epoch) => epoch === 0 && readable.includes(group) && branch.groupEpochKeys[group] !== undefined ? [branch.groupEpochKeys[group]] : [] })
        for (let index = 0; index < names.length; index++) {
          const value = { value: index + 10, tag: `private-state-${index}` }, group = groups[Math.floor(index / 2)]!
          expect(all.topics[names[index]!]).toEqual(selected.has(index) ? value : undefined)
          expect(partial.topics[names[index]!]).toEqual(selected.has(index) && readable.includes(group) ? value : undefined)
        }
        for (let groupIndex = 0; groupIndex < groups.length; groupIndex++) {
          const group = groups[groupIndex]!, chosen = selection.filter(index => Math.floor(index / 2) === groupIndex).map(index => names[index]!).sort()
          const registry = controlFamilyTopic('reducers', group), seals = controlFamilyTopic('seals', group)
          if (chosen.length === 0) {
            expect(all.topics[registry]).toBeUndefined()
            expect(all.topics[seals]).toBeUndefined()
            expect(branchBootstrapGroups(branch.genesis)[group]).toBeUndefined()
          } else {
            const config = assertValidPrivateReducersConfig(all.topics[registry], pub.imports, group)
            expect(Object.keys(config.topics).sort()).toEqual(chosen)
            expect(all.topics[seals]).toEqual({ reducers: Object.fromEntries(chosen.map(name => [name, true])), paths: Object.fromEntries(chosen.map(name => [name, { value: 'frozen' }])) })
            expect(partial.topics[registry]).toEqual(readable.includes(group) ? all.topics[registry] : undefined)
            const groupState = { topics: Object.fromEntries([registry, seals, ...chosen].map(name => [name, all.topics[name]!])),
              executionState: all.executionState[group] === undefined ? {} : { [group]: all.executionState[group] },
            }
            // A valid commitment for one partition cannot be reused as decrypted state for
            // another, and a changed plaintext must not survive the origin commitment.
            expect(() => verifyBranchInitialState(branch.genesis, groupState, groups[1 - groupIndex])).toThrow('BRANCH_BOOTSTRAP_GROUP_MISMATCH')
            expect(() => verifyBranchInitialState(branch.genesis, { ...groupState, topics: { ...groupState.topics, [chosen[0]!]: { value: -1 } } }, group)).toThrow('BRANCH_BOOTSTRAP_STATE_MISMATCH')
          }
        }
      }), { seed: 20261203, numRuns: 20, examples: [
        [[0], false, ['default']], [[1, 2], true, [groupId]], [[], true, []], [[0, 1, 2, 3], false, groups],
      ] })
    } finally { await parent.close() }
  }, 30_000)
})
