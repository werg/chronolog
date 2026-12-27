import { describe, expect, it } from 'vitest'
import { createLog, createLogIdentity, LogApplicationSession, LogService, MemoryBytesStore } from '@chronolog/peer-session'
import { casRef } from '@chronolog/records'
import { packReducers } from './packer.js'
import { RegistryClient } from './registry-client.js'

describe('registry packages on application logs', () => {
  it('publishes a packed reducer once and installs its verified public DAG into a second log', async () => {
    const host = new LogService()
    const identity = createLogIdentity()
    const open = async (topic: string) => {
      const genesis = await createLog(host, {
        creator: identity, domains: [{ domain: 'app', isDefaultDomain: true, topics: [topic] }],
      })
      const app = await LogApplicationSession.open({ host, genesis, identity, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await app.sync()
      return app
    }
    const registry = await open('packages')
    const target = await open('counter')
    try {
      const client = await RegistryClient.bind(registry)
      const bundle = await packReducers({
        entries: { counter: { source: 'export default { reduce(s, tx) { return { ok: true, state: (s ?? 0) + tx.payload } } }' } },
        verify: false,
      })
      const release = { name: 'counter', version: '1.0.0', pkgRef: bundle.imports.counter!, casNodes: bundle.casNodes }
      expect((await (await client.publish(release)).materialized()).outcome).toBe('accepted')
      expect((await (await client.publish(release)).materialized()).rejectionCode).toBe('version_already_exists')
      expect(await client.versions('counter')).toMatchObject([{ version: '1.0.0', pkgRef: release.pkgRef }])
      await expect(client.installInto(target, { name: 'counter', requireAudit: true })).rejects.toThrow('REGISTRY_AUDIT_REQUIRED')
      await client.attestAudit({ pkgRef: release.pkgRef, verdict: 'approved' })
      await expect(client.installInto(target, { name: 'counter', requireAudit: true, trustedAuditors: [] })).rejects.toThrow('REGISTRY_AUDIT_REQUIRED')
      // Whoever writes the command says it: the key that a list names, or its id
      const [drvRef, other] = await Promise.all(['a recipe', 'another'].map(async text => casRef(await registry.cas.put(new TextEncoder().encode(text), [], 'public')))) as [string, string]
      const wants = { name: 'built', minBuildAttestations: 1, trustedBuilders: [identity.id] }
      expect((await (await client.publish({ ...release, name: 'built', drvRef })).materialized()).outcome).toBe('accepted')
      await client.attestBuild({ drvRef: other, outputRef: release.pkgRef, runtime: 'esbuild' })
      await expect(client.installInto(target, wants)).rejects.toThrow('REGISTRY_BUILD_ATTESTATIONS_INSUFFICIENT:0<1')
      await client.attestBuild({ drvRef, outputRef: release.pkgRef, runtime: 'esbuild' })
      await expect(client.installInto(target, { ...wants, trustedBuilders: [createLogIdentity().id] })).rejects.toThrow('REGISTRY_BUILD_ATTESTATIONS_INSUFFICIENT:0<1')
      expect((await client.resolve('built'))!.attestations.filter(a => a.kind === 'build').map(a => a.signer)).toEqual([identity.id, identity.id])
      await registry.sync()
      const reader = await LogApplicationSession.open({ host, genesis: registry.genesis, identity, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      try {
        await reader.sync()
        await new RegistryClient(reader).installInto(target, { name: 'counter', requireAudit: true, trustedAuditors: [identity.publicKeyHex] })
      } finally {
        await reader.close()
      }
      await client.attestAudit({ pkgRef: release.pkgRef, verdict: 'revoked', notes: 'it lies' })
      await expect(client.installInto(target, wants)).rejects.toThrow(`REGISTRY_PACKAGE_REVOKED_BY_AUDITOR:${release.pkgRef}:${identity.id}`)
      expect((await (await target.write('counter', 'add', 7)).materialized()).outcome).toBe('accepted')
      expect(target.topic('counter')).toBe(7)
    } finally {
      await registry.close()
      await target.close()
    }
  })
})
