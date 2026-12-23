/** @chronolog/peer-session/passkey over an authenticator in memory: what is asked, what purposes get, and why there is no answer. */
import { createHmac, randomBytes } from 'node:crypto'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { askPasskey, createPasskey, PasskeyError, passkeysHere, passkeySecret } from './passkey.js'

const buffer = (bytes: Uint8Array): ArrayBuffer => Uint8Array.from(bytes).buffer
type Asked = { publicKey: PublicKeyCredentialRequestOptions & PublicKeyCredentialCreationOptions }

/** A browser with one authenticator. `prf`: gives secrets at once, only when asked again after it was made, or never. */
function browser({ prf = 'always', fails, says }: { prf?: 'always' | 'later' | 'never'; fails?: string; says?: boolean } = {}) {
  const seed = randomBytes(32), id = randomBytes(16), asked: { how: 'get' | 'create'; publicKey: Asked['publicKey'] }[] = []
  const answer = (how: 'get' | 'create') => async ({ publicKey }: Asked) => {
    asked.push({ how, publicKey })
    if (fails !== undefined) throw Object.assign(new Error(fails), { name: fails })
    const input = (publicKey.extensions as { prf?: { eval: { first: Uint8Array } } } | undefined)?.prf?.eval.first
    const first = input !== undefined && (prf === 'always' || prf === 'later' && how === 'get') ? buffer(createHmac('sha256', seed).update(input).digest()) : undefined
    return {
      id: id.toString('base64url'), rawId: buffer(id), type: 'public-key', authenticatorAttachment: 'platform',
      getClientExtensionResults: () => input === undefined ? {} : { prf: { ...(how === 'create' ? { enabled: prf !== 'never' } : {}), ...(first === undefined ? {} : { results: { first } }) } },
      response: how === 'get' ? { clientDataJSON: buffer(Buffer.from('{}')), authenticatorData: buffer(randomBytes(37)), signature: buffer(randomBytes(64)), userHandle: null }
        : { clientDataJSON: buffer(Buffer.from('{}')), attestationObject: buffer(randomBytes(99)), getTransports: () => ['internal'] },
    }
  }
  vi.stubGlobal('isSecureContext', true)
  vi.stubGlobal('PublicKeyCredential', Object.assign(function PublicKeyCredential() {}, says === undefined ? {} : { getClientCapabilities: async () => ({ 'extension:prf': says }) }))
  vi.stubGlobal('navigator', { credentials: { get: answer('get'), create: answer('create') } })
  return { asked, id: id.toString('base64url') }
}
afterEach(() => { vi.unstubAllGlobals() })

const NAMES = { rp: { name: 'Pages' }, user: { name: 'Ada', displayName: 'Ada' } }
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex')
const code = (work: Promise<unknown>) => work.then(() => 'answered', (e: unknown) => e instanceof PasskeyError ? e.code : String(e))

describe('a passkey', () => {
  it('gives each purpose a secret of its own, the same at every prompt', async () => {
    browser()
    const made = (await createPasskey(NAMES, { secret: true })).secret!, asked = (await askPasskey({}, { secret: true })).secret!
    const recovery = hex(await made.derive(['home-recovery', 'log-1']))
    expect(hex(await asked.derive(['home-recovery', 'log-1']))).toBe(recovery)
    const others = await Promise.all([['payment', 'log-1'], ['home-recovery', 'log-2'], ['home-recovery', 'log-', '1'], ['home-recovery,log-1']].map(async p => hex(await made.derive(p as [string]))))
    expect(new Set([recovery, ...others]).size).toBe(5)
  })

  it('locks bytes for one purpose, with a key that no derived secret shows', async () => {
    browser()
    const secret = (await askPasskey({}, { secret: true })).secret!, code32 = new Uint8Array(randomBytes(32))
    const sealed = await secret.lock(['recovery', 'a'], code32)
    expect(await secret.unlock(['recovery', 'a'], sealed)).toEqual(code32)
    expect(await code(secret.unlock(['recovery', 'b'], sealed))).toBe('failed')
    expect(await code((await passkeySecret(await secret.derive(['recovery', 'a']))).unlock(['recovery', 'a'], sealed))).toBe('failed')
    const bent = sealed.slice()
    bent[20]! ^= 1
    expect(await code(secret.unlock(['recovery', 'a'], bent))).toBe('failed')
  })

  it('answers what a service asked, and never shows the service the secret', async () => {
    const { asked, id } = browser()
    const { answer, secret } = await askPasskey({ challenge: 'AAECAw', rpId: 'pages.test', allowCredentials: [{ type: 'public-key', id }], userVerification: 'preferred' }, { secret: true })
    expect(secret).not.toBeNull()
    const { publicKey } = asked[0]!
    expect(publicKey).toMatchObject({ rpId: 'pages.test', userVerification: 'preferred' })
    expect(new Uint8Array(publicKey.challenge as ArrayBuffer)).toEqual(new Uint8Array([0, 1, 2, 3]))
    expect(Buffer.from(publicKey.allowCredentials![0]!.id as Uint8Array).toString('base64url')).toBe(id)
    expect(answer).toMatchObject({ id, rawId: id, type: 'public-key', clientExtensionResults: {}, response: { clientDataJSON: 'e30' } })
    expect(Object.keys(answer.response).sort()).toEqual(['authenticatorData', 'clientDataJSON', 'signature'])
    expect((await createPasskey(NAMES)).answer.response).toMatchObject({ transports: ['internal'], attestationObject: expect.any(String) })
    // Without `secret` nobody asks the passkey for one
    expect(asked[1]!.publicKey.extensions).toBeUndefined()
  })

  it('asks a new passkey once more where it gives a secret only then', async () => {
    const { asked, id } = browser({ prf: 'later' })
    expect((await createPasskey(NAMES, { secret: true })).secret).not.toBeNull()
    expect(asked.map(a => a.how)).toEqual(['create', 'get'])
    expect(Buffer.from(asked[1]!.publicKey.allowCredentials![0]!.id as Uint8Array).toString('base64url')).toBe(id)
  })

  it('says in one word why there is no answer', async () => {
    browser({ prf: 'never' })
    expect(await code(askPasskey({}, { secret: true }))).toBe('unsupported')
    expect(await code(createPasskey(NAMES, { secret: true }))).toBe('unsupported')
    expect(await code(askPasskey())).toBe('answered')
    for (const [fails, word] of [['NotAllowedError', 'declined'], ['InvalidStateError', 'exists'], ['NotSupportedError', 'unsupported'], ['SecurityError', 'failed']] as const) {
      browser({ fails })
      expect(await code(createPasskey(NAMES))).toBe(word)
    }
    browser({ says: false })
    expect(await passkeysHere()).toBe('answers')
    browser()
    expect(await passkeysHere()).toBe('secrets')
    vi.stubGlobal('PublicKeyCredential', undefined)
    expect(await passkeysHere()).toBe('none')
    expect(await code(askPasskey())).toBe('unsupported')
  })
})
