/**
 * Ask the approval window (docs/APPROVALS.md) from a page. The window is on an origin of its own, holds the person's key and shows
 * what it signs: this file only opens it, tells it what is wanted, and hands it the bytes it asks for.
 */
import { bytesToHex, principalIdSync, type PrincipalId } from '@chronolog/canonical'
import { draftParts, encodeKernelCbor, type EntrySeal } from '@chronolog/kernel'
import type { AlsoSigns, ApprovalAsk, ApprovedSigner, Approver } from './log-approver.js'

export { alsoApproved } from './log-approver.js'

/** What page and window say to each other. A window that speaks another version says nothing. */
export const APPROVAL_PROTOCOL = 1
/** The seed of the parts a page asks with: the entry gets one of its own once somebody agreed. */
export const NO_SEED = new Uint8Array(32)

/** Something the window wants to look at. It hashes what it gets, so a page can hand over nothing else. */
export type ApprovalObject =
  /** The body of a Git object: a commit, a directory or a file. */
  | { readonly git: 'commit' | 'tree' | 'blob'; readonly sha: string }
  /** A published file by its SHA-256, the release that is replaced (`releaseBytes`), or what somebody proposed (`proposalBytes`). */
  | { readonly sha256: string }
  /** The source of a program, by its `cas:` reference. */
  | { readonly module: string }
  /** What a binding runs, by its program hash (`programBytes`). */
  | { readonly program: string }
  /** An entry of the log's authority, by its id. */
  | { readonly entry: string }
  /** From the device with this key, what its number goes by (`DeviceNumberLink`): what it commits to, then what it opens with for `answer`. */
  | { readonly number: string; readonly answer?: string }
  /** What the log calls this device (`LogMember.displayName`), as text. The window shows it as the page's word. */
  | { readonly name: string }

/** Why nothing was signed. */
export type ApprovalRefusal =
  /** The browser opened no window: ask in the click itself. */
  | 'blocked'
  /** The person said no, or closed the window. */
  | 'declined'
  /** The window can't show what this does, so it asks nobody. */
  | 'unknown'
  | 'failed'
export class ApprovalError extends Error {
  constructor(readonly code: ApprovalRefusal, message: string) {
    super(message)
    this.name = 'ApprovalError'
  }
}

export interface ApprovalWindowOptions {
  /** The window's address. */
  readonly url: string
  /** Bytes the window asks for. Null: this device doesn't have them, and the window says so. */
  readonly object?: (what: ApprovalObject) => Promise<Uint8Array | null>
  /** How many writes it is asked for together, all of one log: it shows them at once and takes one yes for all. Default 1. */
  readonly writes?: number
  /** For tests, and for apps that open windows in their own way. */
  readonly open?: (url: string) => Window | null
}

/** One window for one yes. */
export interface ApprovalWindow extends Approver {
  /** The key with which somebody approves in the log that `creator` begins or began, once they agreed to use their passkey for that: the log has to name it first. */
  key(creator: PrincipalId): Promise<{ readonly id: PrincipalId; readonly publicKey: Uint8Array }>
  /**
   * This window for the second of two keys (`alsoApproved`): it shows what the first one signed, and signs along. `publicKey`: what `key` gave for that log.
   * It has to be at another host than the first. A passkey works only at the address where it was made, so neither host gets both.
   */
  second(publicKey: Uint8Array): AlsoSigns
  /** What another kind of request gets there (`ApprovalKind`), once somebody agreed. */
  request(kind: string, of: unknown): Promise<unknown>
  /** Ask no longer: what waits for it rejects as `declined`. */
  close(): void
}

/** What the window says over the port. `to`: the message it answers. */
export type FromWindow = { readonly want: number; readonly object: ApprovalObject } | { readonly to: number; readonly answer: unknown } | { readonly no: ApprovalRefusal; readonly why: string }
/** What the page says: what it asks for, then what is to be sealed, and the bytes the window wanted. */
export type ToWindow = { readonly id: number; readonly kind: string; readonly of: unknown } | { readonly id: number; readonly then: unknown } | { readonly got: number; readonly bytes: Uint8Array | null }

const CLOSED_CHECK_MS = 400

/** Open the window. Call it in the click that wants it, before anything else is awaited. */
export function openApproval({ url, object = async () => null, writes = 1, open = address => window.open(address, '_blank', 'popup,width=720,height=820') }: ApprovalWindowOptions): ApprovalWindow {
  const { origin } = new URL(url, location.href), child = open(url)
  if (child === null) throw new ApprovalError('blocked', 'Allow the approval window, then try again.')
  const { port1: port, port2 } = new MessageChannel(), waiting = new Map<number, (answer: unknown) => void>()
  let refuse!: (error: ApprovalError) => void, greet!: () => void, last = 0, over = false
  const gone = new Promise<never>((_, reject) => { refuse = reject }), ready = new Promise<void>(resolve => { greet = resolve })
  gone.catch(() => undefined)
  const end = (code: ApprovalRefusal, why: string): void => {
    if (over) return
    over = true
    clearInterval(check)
    window.removeEventListener('message', greeted)
    port.close()
    refuse(new ApprovalError(code, why))
  }
  // It closes itself once it said everything, and what it said last may come after that
  const check = setInterval(() => { if (child.closed) { clearInterval(check); setTimeout(() => { end('declined', 'The approval window was closed.') }, CLOSED_CHECK_MS) } }, CLOSED_CHECK_MS)
  function greeted(event: MessageEvent): void {
    if (event.source !== child || event.origin !== origin || (event.data as { approval?: unknown } | null)?.approval !== APPROVAL_PROTOCOL) return
    window.removeEventListener('message', greeted)
    child!.postMessage({ approval: APPROVAL_PROTOCOL }, origin, [port2])
    greet()
  }
  window.addEventListener('message', greeted)
  port.onmessage = ({ data }: MessageEvent<FromWindow>) => {
    if ('want' in data) void object(data.object).catch(() => null).then(bytes => { tell({ got: data.want, bytes }) })
    else if ('to' in data) waiting.get(data.to)?.(data.answer)
    else end(data.no, data.why)
  }
  const tell = (message: ToWindow): void => { port.postMessage(message) }
  const said = async (message: (id: number) => ToWindow): Promise<unknown> => {
    await Promise.race([ready, gone])
    const id = last++
    return Promise.race([new Promise<unknown>(resolve => { waiting.set(id, resolve); tell(message(id)) }), gone])
  }
  const request = async (kind: string, of: unknown): Promise<unknown> => {
    const answer = await said(id => ({ id, kind, of }))
    end('failed', 'The approval window has answered.')
    return answer
  }
  const asked: { readonly log: string; readonly creator: PrincipalId; readonly domain: string; readonly parts: Uint8Array }[] = []
  let send!: () => void, calls = 0, sealed = 0
  const all = new Promise<void>(resolve => { send = resolve })
  const agreed = all.then(() => said(id => ({ id, kind: 'entry', of: asked })) as Promise<Uint8Array>)
  agreed.catch(() => undefined)
  // The second of two keys, for the same writes at once
  const approved: object[] = []
  let callsAlso = 0
  let sendAlso!: () => void
  const along = new Promise<void>(resolve => { sendAlso = resolve }).then(() => request('also', approved) as Promise<readonly Uint8Array[]>)
  along.catch(() => undefined)
  return {
    at: origin,
    async ask({ log, creator, domain, draft, more }: ApprovalAsk): Promise<ApprovedSigner> {
      if (calls >= writes) throw new ApprovalError('failed', `This window was opened for ${writes}`)
      const which = asked.push({ log, creator, domain, parts: encodeKernelCbor(draftParts(draft, NO_SEED)) }) - 1
      if (more !== true && ++calls === writes) send()
      return {
        publicKey: await Promise.race([agreed, gone]), askedFrom: location.origin,
        async seal(entry) {
          const seal = await said(id => ({ id, then: { which, ...entry } })) as EntrySeal
          if (++sealed === asked.length) end('failed', 'The approval window has signed what it was asked for.')
          return seal
        },
      }
    },
    async key(creator) {
      const publicKey = await request('key', { creator }) as Uint8Array
      return { id: bytesToHex(principalIdSync(publicKey)) as PrincipalId, publicKey }
    },
    second: publicKey => ({ publicKey, at: origin, async sign({ parts, more, ...entry }) {
      const which = approved.push({ ...entry, parts: encodeKernelCbor(parts) }) - 1
      if (more !== true && ++callsAlso === writes) sendAlso()
      return (await along)[which]!
    } }),
    request,
    close() { end('declined', 'The page asks no longer.'); child.close() },
  }
}
