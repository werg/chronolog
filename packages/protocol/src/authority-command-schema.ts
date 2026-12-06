import type { JsonValue } from './v2.js'
import { MAX_DELEGATION_DEPTH } from './standard-constants.js'

const text = (pattern: string): JsonValue => ({ type: 'string', pattern })
const object = (properties: Record<string, JsonValue>, required = Object.keys(properties)): JsonValue =>
  ({ type: 'object', properties, required })
const array = (items: JsonValue, maxItems: number, minItems = 0): JsonValue => ({ type: 'array', items, minItems, maxItems })
const hash = text('^[0-9a-f]{64}$'), signer = text('^[0-9a-f]{3904}$'), wrap = text('^[0-9a-f]{2368}$')
const nonce = text('^[0-9a-f]{32}$'), capability = text('^[a-z][a-z0-9:_-]{0,63}$')
const epoch: JsonValue = { anyOf: [{ type: 'string', enum: ['root'] }, hash] }
const audience: JsonValue = { anyOf: [{ type: 'string', enum: ['any', 'self'] }, array(hash, 64, 1)] }
const controllers = object({ controllers: array(signer, 16, 1), threshold: { type: 'integer', minimum: 1, maximum: 16 } })
const outbox = object({ channel: text('^[a-z][a-z0-9_-]{0,63}$'), sources: audience, destinations: audience })
const grant = object({
  device: signer, nonce, publicKey: signer, wrapKey: wrap, capabilities: array(capability, 32, 1),
  audiences: audience, outbox: array(outbox, 32),
}, ['nonce', 'publicKey', 'wrapKey', 'capabilities', 'audiences', 'outbox'])
const delegation = object({
  nonce, delegateLogId: hash, delegateCapability: capability, capabilities: array(capability, 32, 1),
  audiences: audience, maxDepth: { type: 'integer', minimum: 1, maximum: MAX_DELEGATION_DEPTH },
}, ['nonce', 'delegateLogId', 'delegateCapability', 'capabilities', 'audiences'])
const command = (action: string, fields: Record<string, JsonValue>): JsonValue => object({ action: { type: 'string', enum: [action] }, epoch, ...fields })

/** Public executable descriptor; sorted sets, quorum relations and byte budgets are normalized by the model. */
export const AUTHORITY_COMMAND_SCHEMA: JsonValue = {
  anyOf: [
    command('setRecovery', { nonce, key: { anyOf: [{ type: 'null' }, signer] } }),
    command('recoverController', { enrollment: hash, publicKey: signer, wrapKey: wrap }),
    command('linkDevice', { parent: hash, target: hash, publicKey: signer, wrapKey: wrap }),
    command('issue', { grant }), command('delegate', { delegation }),
    command('retireDevice', { device: signer }), command('retireController', { device: signer }),
    command('revoke', { generation: hash }),
    command('rotate', { nonce, policy: controllers, carry: array(hash, 512) }),
  ],
}
