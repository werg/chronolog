/**
 * Somebody who signs an entry that a page wants, with a key the page doesn't hold (docs/APPROVALS.md). In a browser that is the
 * approval window (`@chronolog/peer-session/approval`): it shows what it is asked, and dates and signs the entry itself.
 */
import { hexToBytes, principalIdSync, type PrincipalId } from '@chronolog/canonical'
import { signMLDSA65Sync } from '@chronolog/crypto'
import { alongMessage, draftParts, entryId, entryRoot, sealHolds, type Entry, type EntryDraft, type EntryPart, type EntrySeal } from '@chronolog/kernel'

/** What an entry is to say, without its author and date. */
export interface ApprovalAsk {
  readonly log: string
  /** Who began the log (`DomainLogGenesis.creator`): an approver has a key of their own for each, and the log can name it from its start. */
  readonly creator: PrincipalId
  /** `AUTHORITY_DOMAIN` for statements of the log's authority. */
  readonly domain: string
  readonly draft: EntryDraft
}

/** Whoever said yes to one `ApprovalAsk`. */
export interface ApprovedSigner {
  readonly publicKey: Uint8Array
  /** The origin of the page that asked, as the signer saw it: it goes into the entry (`LogEntry.askedFrom`). */
  readonly askedFrom: string
  /** Who signs along (`alsoApproved`). */
  readonly also?: Uint8Array
  /**
   * The author's seal of the entry that says what was asked, at this date, with this seed. `sealing`: what stands for its
   * ciphertext in a private domain (`sealingDigest`), else null. Once.
   */
  readonly seal: (entry: { readonly at: number; readonly seed: Uint8Array; readonly sealing: Uint8Array | null }) => Promise<EntrySeal>
}

/** An entry that whoever approves it dated and will seal, for somebody who signs along. */
export interface ApprovedEntry extends Omit<ApprovalAsk, 'draft'> {
  readonly by: Uint8Array
  readonly at: number
  readonly seed: Uint8Array
  readonly parts: readonly EntryPart[]
}

/** A second key of the same person, for a log that takes two (`ApprovalRule.need`). */
export interface AlsoSigns {
  readonly publicKey: Uint8Array
  /** The origin of the window that has it, where one does. */
  readonly at?: string
  /** Its signature of just this entry (`with`). */
  readonly sign: (entry: ApprovedEntry) => Promise<Uint8Array>
}

export interface Approver {
  /** Rejects where the person says no. */
  ask(ask: ApprovalAsk): Promise<ApprovedSigner>
  /** Who signs along with it (`alsoApproved`). */
  readonly also?: Uint8Array
  readonly at?: string
}

/** The entry's id, which is what somebody who signs along signs. */
export const approvedId = ({ log, domain, by, at, seed, parts }: ApprovedEntry): Uint8Array => entryId({ log: hexToBytes(log), domain, by, at }, entryRoot(seed, parts))

/** A key this device holds, to sign along with the approval window: a window that signs something else than was asked gets no signature for it. */
export const signsAlso = ({ publicKey, signingSeed }: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }): AlsoSigns => ({
  publicKey, sign: async entry => signMLDSA65Sync(signingSeed, alongMessage(approvedId(entry))),
})

/** What `approver` signs, signed by `second` as well. Two windows of one host are one lock, so that is refused. */
export function alsoApproved(approver: Approver, second: AlsoSigns): Approver {
  if (second.at !== undefined && second.at === approver.at) throw new TypeError(`Both approval windows are at ${second.at}: the second key belongs to another host`)
  return {
    also: second.publicKey,
    async ask(ask) {
      const draft = { ...ask.draft, along: [principalIdSync(second.publicKey)] }, signer = await approver.ask({ ...ask, draft }), by = principalIdSync(signer.publicKey)
      return { ...signer, also: second.publicKey, seal: async entry => {
        const { at, seed } = entry, { log, creator, domain } = ask
        const seal = await signer.seal(entry), signature = await second.sign({ log, creator, domain, by, at, seed, parts: draftParts({ ...draft, approved: { from: signer.askedFrom } }, seed) })
        return { ...seal, signatures: [...seal.signatures, signature] }
      } }
    },
  }
}

/** The seal of `open` by whoever approved it. `sealed`: how it goes to a private domain. One that says something else gets nowhere from here. */
export async function sealApproved(signer: ApprovedSigner, open: Omit<Entry, 'seal'>, sealed?: { readonly copy: Uint8Array; readonly sealing: Uint8Array }): Promise<EntrySeal> {
  const id = entryId(open.head, entryRoot(open.seed, open.parts)), seal = await signer.seal({ at: open.head.at!, seed: open.seed, sealing: sealed?.sealing ?? null })
  if (!sealHolds(seal, { id, copy: sealed?.copy ?? id }, signer.publicKey, signer.also === undefined ? [] : [signer.also])) {
    throw Object.assign(new Error('APPROVAL_INVALID: what was signed is not what was asked'), { code: 'APPROVAL_INVALID' })
  }
  return seal
}

// ── Where the session runs in a Worker and the approver is asked from the page ──

type AcrossPort = { readonly ask: ApprovalAsk } | { readonly seal: Parameters<ApprovedSigner['seal']>[0] }
type BackAcross = { readonly gives: unknown } | { readonly refuses: { readonly code: string; readonly message: string } }

/** `approver` for whoever has the port, for one write. */
export function approverPort(approver: Approver): MessagePort {
  const { port1, port2 } = new MessageChannel()
  let signer: ApprovedSigner | undefined
  port1.onmessage = ({ data }: MessageEvent<AcrossPort>) => {
    void (async () => {
      if ('seal' in data) return signer!.seal(data.seal)
      signer = await approver.ask(data.ask)
      return { publicKey: signer.publicKey, askedFrom: signer.askedFrom }
    })().then(gives => { port1.postMessage({ gives } satisfies BackAcross) }, (error: unknown) => {
      const { code = 'APPROVAL_FAILED', message = String(error) } = (error ?? {}) as { code?: string; message?: string }
      port1.postMessage({ refuses: { code, message } } satisfies BackAcross)
    })
  }
  return port2
}

/** The approver behind a port of `approverPort`. */
export function approverAt(port: MessagePort, also?: Uint8Array): Approver {
  const say = <T>(message: AcrossPort): Promise<T> => new Promise((resolve, reject) => {
    port.onmessage = ({ data }: MessageEvent<BackAcross>) => {
      if ('gives' in data) resolve(data.gives as T)
      else reject(Object.assign(new Error(data.refuses.message), { code: data.refuses.code }))
    }
    port.postMessage(message)
  })
  return {
    ...(also === undefined ? {} : { also }),
    async ask(ask) {
      const signer = await say<Pick<ApprovedSigner, 'publicKey' | 'askedFrom'>>({ ask })
      return { ...signer, ...(also === undefined ? {} : { also }), seal: entry => say<EntrySeal>({ seal: entry }).finally(() => { port.close() }) }
    },
  }
}

const hasApproved = (v: unknown): v is { readonly approved: unknown } => typeof v === 'object' && v !== null && 'approved' in v
/** A call's arguments for another realm: an approver in a field `approved` goes as its port. */
export function sendApprover(args: readonly unknown[]): { readonly args: readonly unknown[]; readonly ports: MessagePort[] } {
  const ports: MessagePort[] = []
  return { args: args.map(arg => {
    if (!hasApproved(arg) || typeof (arg.approved as Approver | null)?.ask !== 'function') return arg
    const approver = arg.approved as Approver, port = approverPort(approver)
    ports.push(port)
    return { ...arg, approved: { port, also: approver.also } }
  }), ports }
}
/** What `sendApprover` sent. */
export const receiveApprover = (args: readonly unknown[]): readonly unknown[] =>
  args.map(arg => {
    const { port, also } = (hasApproved(arg) && typeof arg.approved === 'object' ? arg.approved ?? {} : {}) as { port?: unknown; also?: Uint8Array }
    return typeof MessagePort !== 'undefined' && port instanceof MessagePort ? { ...arg as object, approved: approverAt(port, also) } : arg
  })
