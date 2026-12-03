import { XWING_PUBLIC_KEY_BYTES } from '@chronolog/crypto'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, isSigningPublicKeyHex, MLDSA65_PUBLIC_KEY_BYTES, type LogGenesis } from '@chronolog/protocol'
import { casRef, type ContentAddressedStore } from '@chronolog/records'

/** Fixed ML-DSA/X-Wing registry for independently verified full replay; no ZK backend is enabled. */
export const DEVICE_REGISTRY_PROFILE = 'chronolog-device-registry/v2'
export const DEVICE_REGISTRY_SOURCE = `
const HASH = /^[0-9a-f]{64}$/;
const SIGNER = /^[0-9a-f]{${MLDSA65_PUBLIC_KEY_BYTES * 2}}$/;
const WRAP = /^[0-9a-f]{${XWING_PUBLIC_KEY_BYTES * 2}}$/;
const hash = v => typeof v === 'string' && HASH.test(v);
const signer = v => typeof v === 'string' && SIGNER.test(v);
const wrap = v => typeof v === 'string' && WRAP.test(v);
const caps = ['writer', 'administrator', 'publisher', 'member', 'reader'];
export const governance = {
  reduce() { return { ok: false, code: 'immutable_governance' }; },
  authorize(s, tx) { return { ok: tx.author === s.administrator }; },
  query(s, q) {
    if (q && q.kind === 'can') return q.actor === s.administrator && caps.includes(q.capability);
    return null;
  }
};
export const devices = {
  reduce(s, tx, ctx) {
    if (!ctx.can('administrator', tx.author)) return { ok: false, code: 'administrator_required' };
    const p = tx.payload;
    if (!p || typeof p !== 'object' || Array.isArray(p) ||
        !hash(p.target) || !signer(p.publicKey) ||
        (p.action !== 'add' && p.action !== 'remove') ||
        Object.keys(p).length !== (p.action === 'add' ? 4 : 3) ||
        (p.action === 'add' && !wrap(p.wrapKey))) return { ok: false, code: 'invalid_device' };
    const key = p.target + ':' + p.publicKey;
    const next = { ...s };
    if (!(key in next) && Object.keys(next).length >= 64) return { ok: false, code: 'registry_full' };
    if (p.action === 'remove') next[key] = '';
    else {
      if (key in next && next[key] !== p.wrapKey) return { ok: false, code: 'device_grant_immutable' };
      next[key] = p.wrapKey;
    }
    return { ok: true, state: next };
  },
  query(s, q) {
    return !!q && q.kind === 'device' && hash(q.target) && signer(q.publicKey) &&
      wrap(q.wrapKey) && s[q.target + ':' + q.publicKey] === q.wrapKey;
  }
};
`

/** No upgrades, branches, initial device assertions, or execution-state shortcuts. */
export async function createDeviceRegistryGenesis(input: {
  readonly cas: ContentAddressedStore
  readonly administrator: string
  readonly salt: Uint8Array
}): Promise<LogGenesis> {
  if (!isSigningPublicKeyHex(input.administrator) || input.salt.length !== 16) throw new Error('DEVICE_REGISTRY_GENESIS_INVALID')
  const moduleRef = casRef(await input.cas.put(utf8(DEVICE_REGISTRY_SOURCE), [], 'public'))
  return {
    version: 1, privateLog: false, salt: input.salt.slice(),
    limits: { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 1024 * 1024, maxUpdatesPerOp: 1, maxFuel: 200000 },
    initialTopics: {
      $reducers: {
        runtime: { ...DEFAULT_RUNTIME_MANIFEST },
        imports: { 'chronolog/device-registry/v2': moduleRef },
        topics: {
          $admission: { module: 'chronolog/device-registry/v2', export: 'governance' },
          devices: { module: 'chronolog/device-registry/v2', export: 'devices' },
        },
      },
      $admission: { administrator: input.administrator },
      devices: {},
    },
  }
}
