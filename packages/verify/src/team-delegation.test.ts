import { describe, expect, it } from 'vitest'
import { createApplicationSession, createLogGenesis, defineApplication, openApplicationDevice } from '@chronolog/peer-session'
import { MemoryBytesStore } from '@chronolog/peer-session/kernel'

const APP = defineApplication({
  id: 'team-delegation-test',
  version: '1',
  commands: {},
  queries: {},
})

async function makeLog(opts: {
  controllers?: readonly string[]
  threshold?: number
  privateLog?: boolean
} = {}) {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const controllers = opts.controllers ? [...opts.controllers].sort() : [device.identity.publicKey]
  const created = await createLogGenesis({
    creator: {
      publicKey: device.identity.publicKey,
      wrapKey: device.wrapKey.publicKey,
      subject: 'device',
      reader: true,
      writer: true,
      administrator: true,
      publisher: true,
    },
    privateLog: opts.privateLog ?? false,
    admission: { mode: 'attested', hostKey: device.identity.publicKey, accounts: ['owner'] },
    authority: {
      format: 'chronolog-authority/v1',
      controllers,
      threshold: opts.threshold ?? 1,
    },
  })
  const session = await createApplicationSession({
    device,
    definition: APP,
    genesis: created.genesisBytes,
    casNodes: created.casNodes,
    ...(created.epoch0Key ? { epochKeys: new Map([[0, created.epoch0Key]]) } : {}),
  })
  return { device, created, session }
}

describe('Native 2-hop Team Home <-> Personal Home delegation & multi-capability role mapping', () => {
  it('delegates via Personal Home (new phone needs zero team admin approvals), maps multi-capabilities, and enforces 1-op team-wide & per-device revocation', async () => {
    // 1. Create Team Home (2-of-2 controllers: c1 + c2), Alice's Personal Home, Bob's Personal Home, and Target Tendril
    const c1 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const c2 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const teamGen = await createLogGenesis({
      creator: {
        publicKey: c1.identity.publicKey,
        wrapKey: c1.wrapKey.publicKey,
        subject: 'device',
        reader: true,
        writer: true,
        administrator: true,
        publisher: true,
      },
      privateLog: false,
      admission: { mode: 'open', openRead: true, openWrite: false },
      authority: {
        format: 'chronolog-authority/v1',
        controllers: [c1.identity.publicKey, c2.identity.publicKey].sort(),
        threshold: 2,
      },
    })
    const teamC1 = await createApplicationSession({ device: c1, definition: APP, genesis: teamGen.genesisBytes, casNodes: teamGen.casNodes })
    const teamC2 = await createApplicationSession({ device: c2, definition: APP, genesis: teamGen.genesisBytes, casNodes: teamGen.casNodes })

    const aliceHome = await makeLog()
    const bobHome = await makeLog()
    const target = await makeLog()

    const aliceLaptop = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const alicePhone = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const bobLaptop = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const bobPhone = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })

    try {
      // 2. Target Tendril trusts Team Home with multi-capability role mapping!
      const trustOp = await target.session.authority.trust({
        source: teamC1.logId,
        capability: 'team:reader',
        writer: false,
        administrator: false,
        publisher: false,
        capabilities: {
          'team:admin': { writer: true, administrator: true, publisher: true },
          'team:writer': { writer: true, administrator: false, publisher: false },
          'team:reader': { writer: false, administrator: false, publisher: false },
        },
      })
      expect((await trustOp.materialized()).outcome).toBe('accepted')

      // 3. Team Home 2-of-2 controllers delegate `team:admin` (blanket 'any') to Alice's Personal Home,
      // and `team:reader` to Bob's Personal Home.
      const aliceDelegCmd = {
        action: 'delegate' as const,
        epoch: 'root',
        delegation: {
          nonce: '11'.repeat(16),
          delegateLogId: aliceHome.session.logId,
          delegateCapability: 'member',
          capabilities: ['team:admin'],
          audiences: 'any' as const,
        },
      }
      const bobDelegCmd = {
        action: 'delegate' as const,
        epoch: 'root',
        delegation: {
          nonce: '22'.repeat(16),
          delegateLogId: bobHome.session.logId,
          delegateCapability: 'member',
          capabilities: ['team:reader'],
          audiences: [target.session.logId],
        },
      }

      // 1st signature alone is NOT sufficient (threshold = 2)
      const a1 = await teamC1.authority.endorse({ operationId: 'deleg-alice-c1', command: aliceDelegCmd })
      expect((await a1.operation.materialized()).outcome).toBe('accepted')
      expect(await teamC1.authority.query({
        kind: 'delegated',
        generation: a1.id,
        delegateLogId: aliceHome.session.logId,
        target: target.session.logId,
        capability: 'team:admin',
        delegateCapability: 'member',
      })).toBe(false)

      // 2nd signature completes 2-of-2 quorum for Alice & Bob
      await teamC2.mergeFacts(await teamC1.exportFacts())
      const a2 = await teamC2.authority.endorse({ operationId: 'deleg-alice-c2', command: aliceDelegCmd })
      expect((await a2.operation.materialized()).outcome).toBe('accepted')
      const b1 = await teamC1.authority.endorse({ operationId: 'deleg-bob-c1', command: bobDelegCmd })
      const b2 = await teamC2.authority.endorse({ operationId: 'deleg-bob-c2', command: bobDelegCmd })
      expect((await b1.operation.materialized()).outcome).toBe('accepted')
      expect((await b2.operation.materialized()).outcome).toBe('accepted')
      await teamC1.mergeFacts(await teamC2.exportFacts())

      expect(await teamC1.authority.query({
        kind: 'delegated',
        generation: a1.id,
        delegateLogId: aliceHome.session.logId,
        target: target.session.logId,
        capability: 'team:admin',
        delegateCapability: 'member',
      })).toBe(true)

      // 4. Alice authorizes her Laptop AND later her new Phone on her OWN Personal Home (ZERO Team admin signatures!)
      const aliceLaptopGrant = await aliceHome.session.authority.endorse({
        operationId: 'alice-laptop',
        command: {
          action: 'issue',
          epoch: 'root',
          grant: {
            nonce: '33'.repeat(16),
            publicKey: aliceLaptop.identity.publicKey,
            wrapKey: aliceLaptop.wrapKey.publicKey,
            capabilities: ['member'],
            audiences: 'any',
            outbox: [],
          },
        },
      })
      const alicePhoneGrant = await aliceHome.session.authority.endorse({
        operationId: 'alice-phone',
        command: {
          action: 'issue',
          epoch: 'root',
          grant: {
            nonce: '44'.repeat(16),
            publicKey: alicePhone.identity.publicKey,
            wrapKey: alicePhone.wrapKey.publicKey,
            capabilities: ['member'],
            audiences: 'any',
            outbox: [],
          },
        },
      })
      expect((await aliceLaptopGrant.operation.materialized()).outcome).toBe('accepted')
      expect((await alicePhoneGrant.operation.materialized()).outcome).toBe('accepted')

      // Bob authorizes his Laptop & Phone on Bob's Personal Home
      const bobLaptopGrant = await bobHome.session.authority.endorse({
        operationId: 'bob-laptop',
        command: {
          action: 'issue',
          epoch: 'root',
          grant: {
            nonce: '55'.repeat(16),
            publicKey: bobLaptop.identity.publicKey,
            wrapKey: bobLaptop.wrapKey.publicKey,
            capabilities: ['member'],
            audiences: [target.session.logId],
            outbox: [],
          },
        },
      })
      const bobPhoneGrant = await bobHome.session.authority.endorse({
        operationId: 'bob-phone',
        command: {
          action: 'issue',
          epoch: 'root',
          grant: {
            nonce: '66'.repeat(16),
            publicKey: bobPhone.identity.publicKey,
            wrapKey: bobPhone.wrapKey.publicKey,
            capabilities: ['member'],
            audiences: [target.session.logId],
            outbox: [],
          },
        },
      })
      expect((await bobLaptopGrant.operation.materialized()).outcome).toBe('accepted')
      expect((await bobPhoneGrant.operation.materialized()).outcome).toBe('accepted')

      // 5. Export genesis-rooted authority packets from Team Home & Personal Homes, and join Target!
      const aliceTeamPacket = await teamC1.authority.export({
        kind: 'delegated',
        generation: a1.id,
        delegateLogId: aliceHome.session.logId,
        target: target.session.logId,
        capability: 'team:admin',
        delegateCapability: 'member',
      })
      const bobTeamPacket = await teamC1.authority.export({
        kind: 'delegated',
        generation: b1.id,
        delegateLogId: bobHome.session.logId,
        target: target.session.logId,
        capability: 'team:reader',
        delegateCapability: 'member',
      })
      const aliceLaptopHomePacket = await aliceHome.session.authority.export({
        kind: 'authorized',
        generation: aliceLaptopGrant.id,
        publicKey: aliceLaptop.identity.publicKey,
        wrapKey: aliceLaptop.wrapKey.publicKey,
        target: target.session.logId,
        capability: 'member',
      })
      const alicePhoneHomePacket = await aliceHome.session.authority.export({
        kind: 'authorized',
        generation: alicePhoneGrant.id,
        publicKey: alicePhone.identity.publicKey,
        wrapKey: alicePhone.wrapKey.publicKey,
        target: target.session.logId,
        capability: 'member',
      })
      const bobLaptopHomePacket = await bobHome.session.authority.export({
        kind: 'authorized',
        generation: bobLaptopGrant.id,
        publicKey: bobLaptop.identity.publicKey,
        wrapKey: bobLaptop.wrapKey.publicKey,
        target: target.session.logId,
        capability: 'member',
      })
      const bobPhoneHomePacket = await bobHome.session.authority.export({
        kind: 'authorized',
        generation: bobPhoneGrant.id,
        publicKey: bobPhone.identity.publicKey,
        wrapKey: bobPhone.wrapKey.publicKey,
        target: target.session.logId,
        capability: 'member',
      })

      const targetFacts = await target.session.exportFacts()
      const aliceLaptopOnTarget = await createApplicationSession({ device: aliceLaptop, definition: APP, genesis: target.created.genesisBytes, casNodes: target.created.casNodes })
      const alicePhoneOnTarget = await createApplicationSession({ device: alicePhone, definition: APP, genesis: target.created.genesisBytes, casNodes: target.created.casNodes })
      const bobLaptopOnTarget = await createApplicationSession({ device: bobLaptop, definition: APP, genesis: target.created.genesisBytes, casNodes: target.created.casNodes })
      const bobPhoneOnTarget = await createApplicationSession({ device: bobPhone, definition: APP, genesis: target.created.genesisBytes, casNodes: target.created.casNodes })

      try {
        for (const s of [aliceLaptopOnTarget, alicePhoneOnTarget, bobLaptopOnTarget, bobPhoneOnTarget]) {
          await s.mergeFacts(targetFacts)
        }

        // Alice Laptop & Phone join as `team:admin` (mapped to admin + writer + publisher!)
        expect((await (await aliceLaptopOnTarget.authority.join({
          operationId: 'join-alice-laptop',
          source: teamC1.logId,
          generation: a1.id,
          capability: 'team:admin',
          packet: aliceTeamPacket,
          delegate: { source: aliceHome.session.logId, generation: aliceLaptopGrant.id, packet: aliceLaptopHomePacket },
        })).materialized()).outcome).toBe('accepted')

        expect((await (await alicePhoneOnTarget.authority.join({
          operationId: 'join-alice-phone',
          source: teamC1.logId,
          generation: a1.id,
          capability: 'team:admin',
          packet: aliceTeamPacket,
          delegate: { source: aliceHome.session.logId, generation: alicePhoneGrant.id, packet: alicePhoneHomePacket },
        })).materialized()).outcome).toBe('accepted')

        // Bob Laptop & Phone join as `team:reader` (mapped to read-only!)
        expect((await (await bobLaptopOnTarget.authority.join({
          operationId: 'join-bob-laptop',
          source: teamC1.logId,
          generation: b1.id,
          capability: 'team:reader',
          packet: bobTeamPacket,
          delegate: { source: bobHome.session.logId, generation: bobLaptopGrant.id, packet: bobLaptopHomePacket },
        })).materialized()).outcome).toBe('accepted')

        expect((await (await bobPhoneOnTarget.authority.join({
          operationId: 'join-bob-phone',
          source: teamC1.logId,
          generation: b1.id,
          capability: 'team:reader',
          packet: bobTeamPacket,
          delegate: { source: bobHome.session.logId, generation: bobPhoneGrant.id, packet: bobPhoneHomePacket },
        })).materialized()).outcome).toBe('accepted')

        // Deliver genesis-rooted observations to Target first, then merge all 4 device joins!
        await target.session.observations.receive(aliceTeamPacket)
        await target.session.observations.receive(bobTeamPacket)
        await target.session.observations.receive(aliceLaptopHomePacket)
        await target.session.observations.receive(alicePhoneHomePacket)
        await target.session.observations.receive(bobLaptopHomePacket)
        await target.session.observations.receive(bobPhoneHomePacket)
        for (const s of [aliceLaptopOnTarget, alicePhoneOnTarget, bobLaptopOnTarget, bobPhoneOnTarget]) {
          await target.session.mergeFacts(await s.exportFacts())
        }
        await target.session.observations.reconcile()

        const adminsBefore = (await target.session.query('$admission', { kind: 'roster', role: 'administrators' })).value as string[]
        const writersBefore = (await target.session.query('$admission', { kind: 'roster', role: 'writers' })).value as string[]
        const readersBefore = (await target.session.query('$admission', { kind: 'roster', role: 'readers' })).value as string[]

        expect(adminsBefore).toContain(aliceLaptop.identity.publicKey)
        expect(adminsBefore).toContain(alicePhone.identity.publicKey)
        expect(adminsBefore).not.toContain(bobLaptop.identity.publicKey)
        expect(writersBefore).not.toContain(bobLaptop.identity.publicKey)
        expect(readersBefore).toContain(bobLaptop.identity.publicKey)
        expect(readersBefore).toContain(bobPhone.identity.publicKey)

        // 6. 1-op Team-wide revocation: Team Home revokes Alice's delegation ONCE -> BOTH Laptop & Phone lose access!
        const revAliceCmd = { action: 'revoke' as const, epoch: 'root', generation: a1.id }
        await (await teamC1.authority.endorse({ operationId: 'rev-alice-c1', command: revAliceCmd })).operation.materialized()
        await teamC2.mergeFacts(await teamC1.exportFacts())
        await (await teamC2.authority.endorse({ operationId: 'rev-alice-c2', command: revAliceCmd })).operation.materialized()
        await teamC1.mergeFacts(await teamC2.exportFacts())

        const revAlicePacket = await teamC1.authority.export({
          kind: 'delegated',
          generation: a1.id,
          delegateLogId: aliceHome.session.logId,
          target: target.session.logId,
          capability: 'team:admin',
          delegateCapability: 'member',
        })
        expect(revAlicePacket.certificate.result.value).toBe(false)
        await target.session.observations.receive(revAlicePacket)
        await target.session.observations.reconcile()

        const adminsAfterTeamRevoke = (await target.session.query('$admission', { kind: 'roster', role: 'administrators' })).value as string[]
        const readersAfterTeamRevoke = (await target.session.query('$admission', { kind: 'roster', role: 'readers' })).value as string[]
        expect(adminsAfterTeamRevoke).not.toContain(aliceLaptop.identity.publicKey)
        expect(adminsAfterTeamRevoke).not.toContain(alicePhone.identity.publicKey)
        expect(readersAfterTeamRevoke).not.toContain(aliceLaptop.identity.publicKey)
        expect(readersAfterTeamRevoke).not.toContain(alicePhone.identity.publicKey)

        // 7. 1-op single-device revocation: Bob revokes ONLY his lost Phone on his Personal Home -> Laptop stays active!
        await (await bobHome.session.authority.endorse({
          operationId: 'rev-bob-phone',
          command: { action: 'revoke', epoch: 'root', generation: bobPhoneGrant.id },
        })).operation.materialized()
        const revBobPhonePacket = await bobHome.session.authority.export({
          kind: 'authorized',
          generation: bobPhoneGrant.id,
          publicKey: bobPhone.identity.publicKey,
          wrapKey: bobPhone.wrapKey.publicKey,
          target: target.session.logId,
          capability: 'member',
        })
        expect(revBobPhonePacket.certificate.result.value).toBe(false)
        await target.session.observations.receive(revBobPhonePacket)
        await target.session.observations.reconcile()

        const readersAfterPhoneRevoke = (await target.session.query('$admission', { kind: 'roster', role: 'readers' })).value as string[]
        expect(readersAfterPhoneRevoke).toContain(bobLaptop.identity.publicKey)
        expect(readersAfterPhoneRevoke).not.toContain(bobPhone.identity.publicKey)
      } finally {
        await Promise.all([
          aliceLaptopOnTarget.close(),
          alicePhoneOnTarget.close(),
          bobLaptopOnTarget.close(),
          bobPhoneOnTarget.close(),
        ])
      }
    } finally {
      await Promise.all([
        teamC1.close(),
        teamC2.close(),
        aliceHome.session.close(),
        bobHome.session.close(),
        target.session.close(),
        c1.close(),
        c2.close(),
        aliceHome.device.close(),
        bobHome.device.close(),
        target.device.close(),
        aliceLaptop.close(),
        alicePhone.close(),
        bobLaptop.close(),
        bobPhone.close(),
      ])
    }
  })

  it('supports bounded N-hop delegation (Org -> Team -> Personal Home -> Device) with strict maxDepth attenuation and target depth caps', async () => {
    const org = await makeLog()
    const team = await makeLog()
    const subTeam = await makeLog()
    const aliceHome = await makeLog()
    const charlieHome = await makeLog()
    const target = await makeLog()
    const strictTarget = await makeLog()
    const aliceLaptop = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const aliceTablet = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const charlieLaptop = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })

    try {
      // Target trusts Org Home up to default protocol depth (4), mapping 'org:eng' -> writer
      expect((await (await target.session.authority.trust({
        source: org.session.logId,
        capabilities: {
          'org:eng': { writer: true },
        },
      })).materialized()).outcome).toBe('accepted')

      // Strict target caps delegation depth at 1 (2-hop max: Root -> Personal -> Device; rejects 3-hop)
      expect((await (await strictTarget.session.authority.trust({
        source: org.session.logId,
        maxDelegationDepth: 1,
        capabilities: {
          'org:eng': { writer: true },
        },
      })).materialized()).outcome).toBe('accepted')

      // Hop 0: Org Home delegates 'org:eng' -> Team Home ('team:writer') with maxDepth: 1
      // (meaning Team Home may delegate 1 more hop to Personal Homes, NOT Org -> Team -> SubTeam -> Personal)
      const orgToTeam = await org.session.authority.endorse({
        operationId: 'org-to-team',
        command: {
          action: 'delegate',
          epoch: 'root',
          delegation: {
            nonce: 'a1'.repeat(16),
            delegateLogId: team.session.logId,
            delegateCapability: 'team:writer',
            capabilities: ['org:eng'],
            audiences: 'any',
            maxDepth: 1,
          },
        },
      })
      expect((await orgToTeam.operation.materialized()).outcome).toBe('accepted')

      // Hop 1: Team Home delegates 'team:writer' -> Alice Personal Home ('member') as a LEAF delegate (maxDepth omitted => 0)
      const teamToAlice = await team.session.authority.endorse({
        operationId: 'team-to-alice',
        command: {
          action: 'delegate',
          epoch: 'root',
          delegation: {
            nonce: 'a2'.repeat(16),
            delegateLogId: aliceHome.session.logId,
            delegateCapability: 'member',
            capabilities: ['team:writer'],
            audiences: 'any',
          },
        },
      })
      expect((await teamToAlice.operation.materialized()).outcome).toBe('accepted')

      // Leaf: Alice Personal Home authorizes Alice Laptop & Alice Tablet
      const aliceLaptopGrant = await aliceHome.session.authority.endorse({
        operationId: 'alice-laptop-nhop',
        command: {
          action: 'issue',
          epoch: 'root',
          grant: {
            nonce: 'a3'.repeat(16),
            publicKey: aliceLaptop.identity.publicKey,
            wrapKey: aliceLaptop.wrapKey.publicKey,
            capabilities: ['member'],
            audiences: 'any',
            outbox: [],
          },
        },
      })
      const aliceTabletGrant = await aliceHome.session.authority.endorse({
        operationId: 'alice-tablet-nhop',
        command: {
          action: 'issue',
          epoch: 'root',
          grant: {
            nonce: 'a4'.repeat(16),
            publicKey: aliceTablet.identity.publicKey,
            wrapKey: aliceTablet.wrapKey.publicKey,
            capabilities: ['member'],
            audiences: 'any',
            outbox: [],
          },
        },
      })
      expect((await aliceLaptopGrant.operation.materialized()).outcome).toBe('accepted')
      expect((await aliceTabletGrant.operation.materialized()).outcome).toBe('accepted')

      // Rogue re-delegations to test strict maxDepth attenuation:
      // Case A: Alice (leaf, maxDepth=0) tries to re-delegate to Charlie Home
      const aliceToCharlie = await aliceHome.session.authority.endorse({
        operationId: 'alice-to-charlie',
        command: {
          action: 'delegate',
          epoch: 'root',
          delegation: {
            nonce: 'b1'.repeat(16),
            delegateLogId: charlieHome.session.logId,
            delegateCapability: 'member',
            capabilities: ['member'],
            audiences: 'any',
          },
        },
      })
      expect((await aliceToCharlie.operation.materialized()).outcome).toBe('accepted')

      // Case B: Team tries to amplify depth by delegating to SubTeam with maxDepth: 1,
      // and SubTeam delegates to Charlie Home — Org's maxDepth: 1 on Org -> Team MUST block this!
      const teamToSubTeam = await team.session.authority.endorse({
        operationId: 'team-to-subteam',
        command: {
          action: 'delegate',
          epoch: 'root',
          delegation: {
            nonce: 'b2'.repeat(16),
            delegateLogId: subTeam.session.logId,
            delegateCapability: 'sub:writer',
            capabilities: ['team:writer'],
            audiences: 'any',
            maxDepth: 1,
          },
        },
      })
      const subTeamToCharlie = await subTeam.session.authority.endorse({
        operationId: 'subteam-to-charlie',
        command: {
          action: 'delegate',
          epoch: 'root',
          delegation: {
            nonce: 'b3'.repeat(16),
            delegateLogId: charlieHome.session.logId,
            delegateCapability: 'member',
            capabilities: ['sub:writer'],
            audiences: 'any',
          },
        },
      })
      const charlieLaptopGrant = await charlieHome.session.authority.endorse({
        operationId: 'charlie-laptop',
        command: {
          action: 'issue',
          epoch: 'root',
          grant: {
            nonce: 'b4'.repeat(16),
            publicKey: charlieLaptop.identity.publicKey,
            wrapKey: charlieLaptop.wrapKey.publicKey,
            capabilities: ['member'],
            audiences: 'any',
            outbox: [],
          },
        },
      })
      expect((await teamToSubTeam.operation.materialized()).outcome).toBe('accepted')
      expect((await subTeamToCharlie.operation.materialized()).outcome).toBe('accepted')
      expect((await charlieLaptopGrant.operation.materialized()).outcome).toBe('accepted')

      // 1. Valid 3-hop chain (2 delegation links: Org -> Team -> AliceHome -> AliceLaptop) SUCCEEDS on target!
      const orgToTeamPacket = await org.session.authority.export({
        kind: 'delegated',
        generation: orgToTeam.id,
        delegateLogId: team.session.logId,
        target: target.session.logId,
        capability: 'org:eng',
        delegateCapability: 'team:writer',
        minMaxDepth: 1,
      })
      expect(orgToTeamPacket.certificate.result.value).toBe(true)

      const teamToAlicePacket = await team.session.authority.export({
        kind: 'delegated',
        generation: teamToAlice.id,
        delegateLogId: aliceHome.session.logId,
        target: target.session.logId,
        capability: 'team:writer',
        delegateCapability: 'member',
      })
      expect(teamToAlicePacket.certificate.result.value).toBe(true)

      const aliceLaptopPacket = await aliceHome.session.authority.export({
        kind: 'authorized',
        generation: aliceLaptopGrant.id,
        publicKey: aliceLaptop.identity.publicKey,
        wrapKey: aliceLaptop.wrapKey.publicKey,
        target: target.session.logId,
        capability: 'member',
      })

      const aliceOnTarget = await createApplicationSession({ device: aliceLaptop, definition: APP, genesis: target.created.genesisBytes, casNodes: target.created.casNodes })
      const charlieOnTarget = await createApplicationSession({ device: charlieLaptop, definition: APP, genesis: target.created.genesisBytes, casNodes: target.created.casNodes })
      const aliceOnStrict = await createApplicationSession({ device: aliceTablet, definition: APP, genesis: strictTarget.created.genesisBytes, casNodes: strictTarget.created.casNodes })
      try {
        await aliceOnTarget.mergeFacts(await target.session.exportFacts())
        const joinAlice = await aliceOnTarget.authority.join({
          operationId: 'join-alice-3hop',
          source: org.session.logId,
          generation: orgToTeam.id,
          capability: 'org:eng',
          packet: orgToTeamPacket,
          delegates: [
            { source: team.session.logId, generation: teamToAlice.id, capability: 'team:writer', packet: teamToAlicePacket },
            { source: aliceHome.session.logId, generation: aliceLaptopGrant.id, capability: 'member', packet: aliceLaptopPacket },
          ],
        })
        expect((await joinAlice.materialized()).outcome).toBe('accepted')

        await target.session.observations.receive(orgToTeamPacket)
        await target.session.observations.receive(teamToAlicePacket)
        await target.session.observations.receive(aliceLaptopPacket)
        await target.session.mergeFacts(await aliceOnTarget.exportFacts())
        const writers = (await target.session.query('$admission', { kind: 'roster', role: 'writers' })).value as string[]
        expect(writers).toContain(aliceLaptop.identity.publicKey)

        // 2. Strict target with maxDelegationDepth: 1 REJECTS the 2-link chain with observed_delegation_depth_exceeded!
        await aliceOnStrict.mergeFacts(await strictTarget.session.exportFacts())
        const strictOrgPacket = await org.session.authority.export({
          kind: 'delegated',
          generation: orgToTeam.id,
          delegateLogId: team.session.logId,
          target: strictTarget.session.logId,
          capability: 'org:eng',
          delegateCapability: 'team:writer',
          minMaxDepth: 1,
        })
        const strictTeamPacket = await team.session.authority.export({
          kind: 'delegated',
          generation: teamToAlice.id,
          delegateLogId: aliceHome.session.logId,
          target: strictTarget.session.logId,
          capability: 'team:writer',
          delegateCapability: 'member',
        })
        const strictAlicePacket = await aliceHome.session.authority.export({
          kind: 'authorized',
          generation: aliceTabletGrant.id,
          publicKey: aliceTablet.identity.publicKey,
          wrapKey: aliceTablet.wrapKey.publicKey,
          target: strictTarget.session.logId,
          capability: 'member',
        })
        const joinStrict = await aliceOnStrict.authority.join({
          operationId: 'join-alice-strict-rejected',
          source: org.session.logId,
          generation: orgToTeam.id,
          capability: 'org:eng',
          packet: strictOrgPacket,
          delegates: [
            { source: team.session.logId, generation: teamToAlice.id, capability: 'team:writer', packet: strictTeamPacket },
            { source: aliceHome.session.logId, generation: aliceTabletGrant.id, capability: 'member', packet: strictAlicePacket },
          ],
        })
        const strictOutcome = await joinStrict.materialized()
        expect(strictOutcome.outcome).toBe('rejected')
        expect(strictOutcome.rejectionCode).toBe('observed_delegation_depth_exceeded')

        // 3. Anti-escalation: 3-link chain (Org -> Team -> SubTeam -> CharlieHome -> CharlieLaptop)
        // MUST BE REJECTED because Org granted maxDepth: 1 to Team, which cannot satisfy minMaxDepth: 2!
        const orgDepth2Packet = await org.session.authority.export({
          kind: 'delegated',
          generation: orgToTeam.id,
          delegateLogId: team.session.logId,
          target: target.session.logId,
          capability: 'org:eng',
          delegateCapability: 'team:writer',
          minMaxDepth: 2,
        })
        expect(orgDepth2Packet.certificate.result.value).toBe(false)

        const teamToSubPacket = await team.session.authority.export({
          kind: 'delegated',
          generation: teamToSubTeam.id,
          delegateLogId: subTeam.session.logId,
          target: target.session.logId,
          capability: 'team:writer',
          delegateCapability: 'sub:writer',
          minMaxDepth: 1,
        })
        const subToCharliePacket = await subTeam.session.authority.export({
          kind: 'delegated',
          generation: subTeamToCharlie.id,
          delegateLogId: charlieHome.session.logId,
          target: target.session.logId,
          capability: 'sub:writer',
          delegateCapability: 'member',
        })
        const charlieLaptopPacket = await charlieHome.session.authority.export({
          kind: 'authorized',
          generation: charlieLaptopGrant.id,
          publicKey: charlieLaptop.identity.publicKey,
          wrapKey: charlieLaptop.wrapKey.publicKey,
          target: target.session.logId,
          capability: 'member',
        })

        await charlieOnTarget.mergeFacts(await target.session.exportFacts())
        const joinCharlieDepthBypass = await charlieOnTarget.authority.join({
          operationId: 'join-charlie-depth-bypass',
          source: org.session.logId,
          generation: orgToTeam.id,
          capability: 'org:eng',
          packet: orgDepth2Packet,
          delegates: [
            { source: team.session.logId, generation: teamToSubTeam.id, capability: 'team:writer', packet: teamToSubPacket },
            { source: subTeam.session.logId, generation: subTeamToCharlie.id, capability: 'sub:writer', packet: subToCharliePacket },
            { source: charlieHome.session.logId, generation: charlieLaptopGrant.id, capability: 'member', packet: charlieLaptopPacket },
          ],
        })
        const bypassOutcome = await joinCharlieDepthBypass.materialized()
        expect(bypassOutcome.outcome).toBe('rejected')
        expect(bypassOutcome.rejectionCode).toBe('observed_grant_unavailable')

        // 4. Anti-escalation: Leaf delegate (AliceHome, maxDepth=0) cannot re-delegate to CharlieHome
        const teamToAliceDepth1 = await team.session.authority.export({
          kind: 'delegated',
          generation: teamToAlice.id,
          delegateLogId: aliceHome.session.logId,
          target: target.session.logId,
          capability: 'team:writer',
          delegateCapability: 'member',
          minMaxDepth: 1,
        })
        expect(teamToAliceDepth1.certificate.result.value).toBe(false)

        // 5. Mid-chain revocation: revoking Org -> Team immediately revokes Alice Laptop on Target!
        await (await org.session.authority.endorse({
          operationId: 'revoke-org-to-team',
          command: { action: 'revoke', epoch: 'root', generation: orgToTeam.id },
        })).operation.materialized()
        const revokedOrgToTeam = await org.session.authority.export({
          kind: 'delegated',
          generation: orgToTeam.id,
          delegateLogId: team.session.logId,
          target: target.session.logId,
          capability: 'org:eng',
          delegateCapability: 'team:writer',
          minMaxDepth: 1,
        })
        expect(revokedOrgToTeam.certificate.result.value).toBe(false)
        await target.session.observations.receive(revokedOrgToTeam)
        await target.session.observations.reconcile()

        const writersAfterOrgRevoke = (await target.session.query('$admission', { kind: 'roster', role: 'writers' })).value as string[]
        expect(writersAfterOrgRevoke).not.toContain(aliceLaptop.identity.publicKey)
      } finally {
        await Promise.all([
          aliceOnTarget.close(),
          charlieOnTarget.close(),
          aliceOnStrict.close(),
        ])
      }
    } finally {
      await Promise.all([
        org.session.close(),
        team.session.close(),
        subTeam.session.close(),
        aliceHome.session.close(),
        charlieHome.session.close(),
        target.session.close(),
        strictTarget.session.close(),
        org.device.close(),
        team.device.close(),
        subTeam.device.close(),
        aliceHome.device.close(),
        charlieHome.device.close(),
        target.device.close(),
        strictTarget.device.close(),
        aliceLaptop.close(),
        aliceTablet.close(),
        charlieLaptop.close(),
      ])
    }
  })
})
