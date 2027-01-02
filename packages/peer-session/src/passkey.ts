/**
 * A person's passkey in a browser: ask for it or make one, and get secrets from it ("Passkeys" in this package's README).
 *
 * One prompt answers a service that wants to know who this is (`answer`), and gives a `PasskeySecret` where the passkey
 * can (WebAuthn's `prf` extension). A secret is always for a named purpose, and what one purpose gets says nothing
 * about another's. This file imports nothing, so a page or a script inside a document can take it alone.
 */

/** Why there is no answer. */
export type PasskeyRefusal =
  /** This browser has no passkeys, or this passkey gives no secrets. Offer another way, such as the person's phone. */
  | 'unsupported'
  /** Nobody confirmed: the prompt was closed or timed out, or there is no passkey here. Browsers don't say which. */
  | 'declined'
  /** The one to make is on this device already. */
  | 'exists'
  | 'failed'

export class PasskeyError extends Error {
  constructor(readonly code: PasskeyRefusal, message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'PasskeyError'
  }
}

/** What a secret is for: a name that nobody else uses, then what tells its uses apart (a log's id, an origin). */
export type PasskeyPurpose = readonly [name: string, ...of: string[]]

/** What a passkey gives its person, for as long as somebody holds this object. Nothing reads the passkey's own output from it. */
export interface PasskeySecret {
  /** 32 bytes for `purpose`, the same each time. */
  derive(purpose: PasskeyPurpose): Promise<Uint8Array<ArrayBuffer>>
  /** Seal `bytes` for `purpose`. The key of it is none that `derive` gives. */
  lock(purpose: PasskeyPurpose, bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>>
  /** What `lock` sealed for the same purpose with the same passkey. Rejects anything else. */
  unlock(purpose: PasskeyPurpose, sealed: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>>
}

/** A credential in the JSON of WebAuthn, with base64url for bytes. What its extensions answered is left out. */
interface CredentialJSON<Response> {
  readonly id: string
  readonly rawId: string
  readonly type: 'public-key'
  readonly authenticatorAttachment?: AuthenticatorAttachment
  readonly clientExtensionResults: Record<string, never>
  readonly response: { readonly clientDataJSON: string } & Response
}
/** What a passkey signed (`AuthenticationResponseJSON`). */
export type PasskeySignature = CredentialJSON<{ readonly authenticatorData: string; readonly signature: string; readonly userHandle?: string }>
/** A passkey just made (`RegistrationResponseJSON`). */
export type PasskeyRegistration = CredentialJSON<{ readonly attestationObject: string; readonly transports: AuthenticatorTransport[] }>

export interface PasskeyAnswer<Answer> {
  /** For a service to check, as WebAuthn writes it in JSON. */
  readonly answer: Answer
  /** Null where nobody asked for one now (`PasskeyOptions.secret`). */
  readonly secret: PasskeySecret | null
  /** Whether a copy is kept elsewhere, as the passkey says (WebAuthn's backup state). False also where it doesn't say: lost with its device, for all anybody knows. */
  readonly synced: boolean
}

export interface PasskeyOptions {
  /** Also get a secret. Without one the call rejects as `unsupported`. `'later'`, for `createPasskey`: only make sure that it gives one when it's asked, and ask it in a click of its own. */
  readonly secret?: boolean | 'later'
}

type Bytes = Uint8Array<ArrayBuffer>
type Prf = { readonly enabled?: boolean; readonly results?: { readonly first?: BufferSource } }

const utf8 = (text: string): Bytes => new TextEncoder().encode(text)
/** Every passkey is asked for the same output; the purposes are told apart after it. */
const PRF_INPUT = utf8('chronolog/passkey/v1')
const IV_BYTES = 12

/** The bit by which an authenticator says that the passkey is backed up now. */
const BACKED_UP = 0x10, FLAGS_AT = 32

const toBase64Url = (bytes: ArrayBuffer): string => btoa(Array.from(new Uint8Array(bytes), b => String.fromCharCode(b)).join('')).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '')
const fromBase64Url = (text: string): Bytes => Uint8Array.from(atob(text.replace(/-/gu, '+').replace(/_/gu, '/')), c => c.charCodeAt(0))

/**
 * What passkeys can do in this browser, as far as it says: `secrets` (a passkey may still give none), `answers` alone, or
 * nothing. Asks nobody.
 */
export async function passkeysHere(): Promise<'secrets' | 'answers' | 'none'> {
  if (!globalThis.isSecureContext || typeof globalThis.PublicKeyCredential !== 'function' || globalThis.navigator?.credentials === undefined) return 'none'
  try {
    const can = await (PublicKeyCredential as { getClientCapabilities?: () => Promise<Record<string, boolean>> }).getClientCapabilities?.()
    if (can?.['extension:prf'] === false) return 'answers'
  } catch { /* It says nothing: the prompt will tell */ }
  return 'secrets'
}

/**
 * Ask for a passkey, in the click or tap that asked for it. `request` is what a service wrote, or left out where only the secret counts:
 * then any passkey of this origin will do.
 */
export async function askPasskey(request: Partial<PublicKeyCredentialRequestOptionsJSON> = {}, options: PasskeyOptions = {}): Promise<PasskeyAnswer<PasskeySignature>> {
  const { challenge, allowCredentials, extensions: _extensions, ...rest } = request
  const publicKey = {
    userVerification: 'required', ...rest, challenge: challenge === undefined ? random() : fromBase64Url(challenge),
    ...(allowCredentials === undefined ? {} : { allowCredentials: named(allowCredentials) }), ...prfOf(options),
  } as PublicKeyCredentialRequestOptions
  const credential = await prompted(() => navigator.credentials.get({ publicKey }))
  return { answer: written(credential) as PasskeySignature, secret: options.secret === true ? await secretOf(prfAnswer(credential)?.results?.first) : null, synced: syncedOf(credential) }
}

/**
 * Make a passkey, in the click or tap that asked for it. `request` is what a service wrote, or the names a person will see in their
 * password manager. Some passkeys give their first secret only when they are asked again: then there is a second prompt.
 */
export async function createPasskey(request: PublicKeyCredentialCreationOptionsJSON | { readonly rp: PublicKeyCredentialRpEntity; readonly user: { readonly name: string; readonly displayName: string } }, options: PasskeyOptions = {}): Promise<PasskeyAnswer<PasskeyRegistration>> {
  const { challenge, excludeCredentials, extensions: _extensions, user, ...rest } = request as Partial<PublicKeyCredentialCreationOptionsJSON> & Pick<PublicKeyCredentialCreationOptionsJSON, 'user' | 'rp'>
  const publicKey = {
    // ES256, EdDSA and RS256: between them every authenticator has one
    pubKeyCredParams: [-7, -8, -257].map(alg => ({ type: 'public-key', alg })), authenticatorSelection: { residentKey: 'required', userVerification: 'required' }, ...rest,
    user: { ...user, id: (user.id as string | undefined) === undefined ? random() : fromBase64Url(user.id) },
    challenge: challenge === undefined ? random() : fromBase64Url(challenge),
    ...(excludeCredentials === undefined ? {} : { excludeCredentials: named(excludeCredentials) }), ...prfOf(options),
  } as PublicKeyCredentialCreationOptions
  const credential = await prompted(() => navigator.credentials.create({ publicKey })), answer = written(credential) as PasskeyRegistration, synced = syncedOf(credential), prf = prfAnswer(credential)
  if (options.secret === 'later' && prf?.enabled !== true && prf?.results?.first === undefined) throw noSecrets()
  if (options.secret !== true) return { answer, secret: null, synced }
  if (prf?.results?.first !== undefined || prf?.enabled !== true) return { answer, secret: await secretOf(prf?.results?.first), synced }
  const { secret } = await askPasskey({ ...(rest.rp.id === undefined ? {} : { rpId: rest.rp.id }), allowCredentials: [{ type: 'public-key', id: answer.id }] }, options)
  return { answer, secret, synced }
}

/**
 * A secret out of 32 bytes that `derive` gave elsewhere: a window that holds the passkey hands a page one that is for that page alone,
 * and the page derives, locks and unlocks with it. The bytes are copied, so whoever has them should wipe them.
 */
export async function passkeySecret(bytes: Uint8Array<ArrayBuffer>): Promise<PasskeySecret> {
  if (bytes.length !== 32) throw new PasskeyError('failed', 'A passkey secret has 32 bytes.')
  const root = await crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveBits', 'deriveKey'])
  // As JSON, a purpose's parts can't run into each other
  const way = (use: 'derive' | 'lock', purpose: PasskeyPurpose) => ({ name: 'HKDF', hash: 'SHA-256', salt: PRF_INPUT, info: utf8(JSON.stringify([use, ...purpose])) })
  const key = (purpose: PasskeyPurpose) => crypto.subtle.deriveKey(way('lock', purpose), root, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  return {
    derive: async purpose => new Uint8Array(await crypto.subtle.deriveBits(way('derive', purpose), root, 256)),
    async lock(purpose, plain) {
      const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES)), body = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await key(purpose), plain))
      const sealed = new Uint8Array(IV_BYTES + body.length)
      sealed.set(iv)
      sealed.set(body, IV_BYTES)
      return sealed
    },
    async unlock(purpose, sealed) {
      try { return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: sealed.slice(0, IV_BYTES) }, await key(purpose), sealed.slice(IV_BYTES))) }
      catch (cause) { throw new PasskeyError('failed', 'This passkey does not open that.', { cause }) }
    },
  }
}

const noSecrets = (): PasskeyError => new PasskeyError('unsupported', 'This passkey gives no secrets.')
function syncedOf({ response }: PublicKeyCredential): boolean {
  const { authenticatorData, getAuthenticatorData } = response as AuthenticatorAssertionResponse & Partial<AuthenticatorAttestationResponse>, data = authenticatorData ?? getAuthenticatorData?.call(response)
  return data !== undefined && ((new Uint8Array(data)[FLAGS_AT] ?? 0) & BACKED_UP) !== 0
}
const random = (): Bytes => crypto.getRandomValues(new Uint8Array(32))
const named = (credentials: readonly PublicKeyCredentialDescriptorJSON[]) => credentials.map(c => ({ ...c, id: fromBase64Url(c.id) }))
const prfOf = (options: PasskeyOptions) => options.secret === true || options.secret === 'later' ? { extensions: { prf: { eval: { first: PRF_INPUT } } } } : {}
const prfAnswer = (credential: PublicKeyCredential): Prf | undefined => (credential.getClientExtensionResults() as { prf?: Prf }).prf

async function prompted(ask: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
  if (await passkeysHere() === 'none') throw new PasskeyError('unsupported', 'This browser has no passkeys.')
  let credential: Credential | null
  try { credential = await ask() }
  catch (cause) {
    const name = (cause as { name?: unknown } | null)?.name
    if (name === 'NotAllowedError' || name === 'AbortError') throw new PasskeyError('declined', 'Nobody confirmed with a passkey.', { cause })
    if (name === 'InvalidStateError') throw new PasskeyError('exists', 'This device has that passkey already.', { cause })
    if (name === 'NotSupportedError') throw new PasskeyError('unsupported', 'This device can\'t make such a passkey.', { cause })
    throw new PasskeyError('failed', 'The passkey did not work.', { cause })
  }
  if (credential === null) throw new PasskeyError('declined', 'Nobody confirmed with a passkey.')
  return credential as PublicKeyCredential
}

async function secretOf(output: BufferSource | undefined): Promise<PasskeySecret> {
  if (output === undefined) throw noSecrets()
  const bytes = ArrayBuffer.isView(output) ? new Uint8Array(output.buffer, output.byteOffset, output.byteLength) : new Uint8Array(output)
  try { return await passkeySecret(bytes) } finally { bytes.fill(0) }
}

/** The credential in JSON, without what its extensions answered: `prf` would be the secret itself. */
function written(credential: PublicKeyCredential): PasskeySignature | PasskeyRegistration {
  const response = credential.response as AuthenticatorAssertionResponse & AuthenticatorAttestationResponse
  const maybe = (name: string, value: ArrayBuffer | null | undefined) => value === undefined || value === null ? {} : { [name]: toBase64Url(value) }
  return {
    id: credential.id, rawId: toBase64Url(credential.rawId), type: credential.type, clientExtensionResults: {},
    ...(credential.authenticatorAttachment === null ? {} : { authenticatorAttachment: credential.authenticatorAttachment }),
    response: {
      clientDataJSON: toBase64Url(response.clientDataJSON), ...maybe('attestationObject', response.attestationObject), ...maybe('signature', response.signature), ...maybe('userHandle', response.userHandle),
      ...(response.signature === undefined ? { transports: response.getTransports?.() ?? [] } : maybe('authenticatorData', response.authenticatorData)),
    },
  } as unknown as PasskeySignature | PasskeyRegistration
}
