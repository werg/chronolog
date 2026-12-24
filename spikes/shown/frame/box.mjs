// @ts-nocheck: a prototype whose types are not written down; what becomes of it in packages/ is TypeScript
/* global TextEncoder, crypto */
// A page's key in a box for a group of Home (PROOFS_BY_DESIGN §5). What the box is for is part of what is authenticated, so it opens in no other place.
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
const text = new TextEncoder()
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
/** What stands on the page's log for each of its keys, beside the box. */
export const commitmentOf = async (key) => hex(await sha256(new Uint8Array([...text.encode('page-key/v1'), ...key])))
const place = ({ home, group, homeKey, page, pageKey, commitment }) => text.encode(JSON.stringify(['chronolog/group-box/v1', home, group, homeKey, page, pageKey, commitment]))
/** The group's pair follows from its present key, so everybody who has that has both halves. */
export async function groupPair(groupKey, { home, group, homeKey }) {
  const material = await crypto.subtle.importKey('raw', groupKey, 'HKDF', false, ['deriveBits'])
  const info = text.encode(JSON.stringify(['chronolog/group-seal/v1', home, group, homeKey]))
  return ml_kem768.keygen(new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info }, material, 512)))
}
async function cipher(shared) {
  const material = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: text.encode('chronolog/group-box/v1') }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
}
// each box has a key of its own, so the nonce may be zero
const nonce = new Uint8Array(12)
export async function seal(publicKey, key, at) {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey)
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: place(at) }, await cipher(sharedSecret), key)
  return new Uint8Array([...cipherText, ...new Uint8Array(sealed)])
}
export async function open(secretKey, box, at) {
  const shared = ml_kem768.decapsulate(box.slice(0, 1088), secretKey)
  const key = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: place(at) }, await cipher(shared), box.slice(1088)))
  if (await commitmentOf(key) !== at.commitment) throw new Error('BOX_KEY')
  return key
}
