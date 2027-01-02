/** A page that asks the approval window for a second way in, and back in (`ways-window.ts`). All that the window says to it lies in `window.heard`. */
import { bytesToHex, principalIdSync } from '../../packages/canonical/src/index.js'
import { verifyMLDSA65Sync } from '../../packages/crypto/src/index.js'
import { decodeEntry, readEntry } from '../../packages/kernel/src/index.js'
import { openApproval } from '../../packages/peer-session/src/approval.js'

const heard: string[] = [], answers: Record<string, unknown> = {}, ports: MessagePort[] = []
const plain = (of: unknown): string => JSON.stringify(of, (_, v: unknown) => (v instanceof Uint8Array ? bytesToHex(v) : v))
// A page that means harm hears and says whatever it likes on its own port
const Channel = globalThis.MessageChannel
globalThis.MessageChannel = class extends Channel {
  constructor() { super(); ports.push(this.port1); this.port1.addEventListener('message', event => { heard.push(plain(event.data)) }) }
}
Object.assign(window, { heard, answers })

const url = new URLSearchParams(location.search).get('window')!, CREATOR = 'c'.repeat(64), LOG = 'a'.repeat(64), STRANGER = 'e'.repeat(64)
const open = (address: string) => window.open(address, 'approval')
let passkey = ''
const account = (members = [passkey]) => ({ kind: 'account', creator: CREATOR, of: { members, waitMs: 7 * 86_400_000 } })
const log = () => ({ kind: 'entry', creator: CREATOR, of: { log: LOG, step: { number: 3, hash: 'b'.repeat(64) }, proofs: { [passkey]: 'passkey' }, helpers: null, waitMs: 7 * 86_400_000 } })
interface Signed { readonly says: Uint8Array; readonly signed: readonly { readonly publicKey: Uint8Array; readonly signature: Uint8Array }[] }
interface Entries { readonly entries: readonly { readonly entry: Uint8Array }[] }

/** What came back, in words: whose signatures hold, and what the entry of the log says. */
async function ways(of: object): Promise<unknown> {
  const { first, parts } = await openApproval({ url, open }).request('ways', of) as { first: unknown; parts: readonly unknown[] | null }
  return { first, parts: parts?.map(part => {
    if ('entries' in (part as object)) return (part as Entries).entries.map(({ entry }) => { const { by, along, askedFrom, says } = readEntry(decodeEntry(entry)); return { by, along: along.map(id => bytesToHex(id)), askedFrom, says: plain(says) } })
    const { says, signed } = part as Signed
    return { ...JSON.parse(new TextDecoder().decode(says)) as object, signers: signed.map(({ publicKey, signature }) => (verifyMLDSA65Sync(publicKey, says, signature) ? bytesToHex(principalIdSync(publicKey)) : 'does not hold')) }
  }) ?? null }
}
const first = { kind: 'account', of: { to: 'Ben' } }
const ask: Record<string, () => Promise<unknown>> = {
  key: async () => { passkey = (await openApproval({ url, open }).key(CREATOR as Parameters<ReturnType<typeof openApproval>['key']>[0])).id; return passkey },
  offer: () => ways({ act: 'add', first, parts: [account(), log()] }),
  add: () => ways({ act: 'add', parts: [account()] }),
  recover: () => ways({ act: 'recover', parts: [account()] }),
  stop: () => ways({ act: 'stop', parts: [account()] }),
  stranger: () => ways({ act: 'add', parts: [account([passkey, STRANGER])] }),
  broken: () => ways({ act: 'add', first, parts: [{ ...account(), of: {} }] }),
  // What a page can't ask for: a key that it names, a kind without ways, a recovery that nobody came for
  key2: () => ways({ act: 'add', parts: [], made: { passkey: STRANGER } }),
  noway: () => ways({ act: 'add', parts: [{ ...account(), kind: 'key' }] }),
  nofirst: () => ways({ act: 'recover', first, parts: [account()] }),
}
for (const [name, run] of Object.entries(ask)) {
  const button = Object.assign(document.createElement('button'), { id: name, textContent: name })
  button.onclick = () => {
    delete answers[name]
    run().then(answer => { answers[name] = { answer } }, (error: { code?: string; message: string }) => { answers[name] = { code: error.code ?? error.message } })
  }
  document.body.append(button)
}
/** Whatever else it says while the person is in the window. */
Object.assign(window, { meddle: () => { for (const message of [{ id: 7, kind: 'ways', of: { act: 'recover', parts: [account([STRANGER])] } }, { id: 0, then: { passkey: STRANGER } }, { got: 0, bytes: new Uint8Array(32) }]) ports.at(-1)!.postMessage(message) } })
