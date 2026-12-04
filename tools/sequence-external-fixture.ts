/** Derive the disclosed-auth fixture from existing signed cores; never generate new identities. */
import { readFile, writeFile } from 'node:fs/promises'
import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyBinding, mldsa65Representative } from '@chronolog/crypto'
import { canonicalJson, decodeOperationCore, domainSeparatedBytes, V2_OP_DOMAIN, operationIdDigest } from '@chronolog/protocol'
const dir = new URL('../proofs/sequence/fixtures/', import.meta.url)
const prefix = process.argv[2] ?? ''
if (prefix !== '' && !/^[a-z][a-z0-9-]*-$/u.test(prefix)) throw new Error('Expected a fixture prefix ending in a hyphen')
const witness = JSON.parse(await readFile(new URL(`${prefix}authenticate.json`, dir), 'utf8')) as {
  mode: string; batches: {operations: {core: number[]; signature: number[]}[]}[]
}
const rows = witness.batches[0]!.operations.map(o => {
  const core = decodeOperationCore(Uint8Array.from(o.core))
  return { operationId: bytesToHex(operationIdDigest(core)), publicKey: bytesToHex(core.author),
    mu: bytesToHex(mldsa65Representative(core.author, domainSeparatedBytes(V2_OP_DOMAIN, Uint8Array.from(o.core)))), signature: bytesToHex(Uint8Array.from(o.signature)) }
}).sort((a,b) => a.operationId < b.operationId ? -1 : 1)
const bindings = rows.map(r => [r.operationId, bytesToHex(mldsa65PublicKeyBinding(hexToBytes(r.publicKey))), r.mu])
const domain = utf8('chronolog/sequence-external-bindings/v1'), body = utf8(canonicalJson(bindings))
const bytes = new Uint8Array(4 + domain.length + 1 + body.length)
new DataView(bytes.buffer).setUint32(0, domain.length); bytes.set(domain,4); bytes.set(body,5+domain.length)
const authentication: unknown = JSON.parse(await readFile(new URL(`${prefix}authenticate.journal`, dir), 'utf8'))
const statement = { format: 'chronolog-sequence-external-auth/v1', authentication, bindingsRoot: bytesToHex(sha256Sync(bytes)) }
witness.mode = 'external'
for (const batch of witness.batches) for (const o of batch.operations) o.signature = []
await writeFile(new URL(`${prefix}external.json`, dir), JSON.stringify(witness)+'\n')
await writeFile(new URL(`${prefix}external.signatures.json`, dir), JSON.stringify(rows)+'\n')
await writeFile(new URL(`${prefix}external.expected.json`, dir), JSON.stringify(statement)+'\n')
