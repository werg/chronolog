/** An approver (`log-approver.ts`) across a port: the session runs in a Worker, and the approver is asked from the page. */
import type { EntrySeal } from '@chronolog/kernel'
import type { ApprovalAsk, ApprovedSigner, Approver } from './log-approver.js'

/** `n`: the entry it is about, by its place among those of the write. */
type AcrossPort = { readonly n: number } & ({ readonly ask: ApprovalAsk } | { readonly seal: Parameters<ApprovedSigner['seal']>[0] })
type BackAcross = { readonly n: number } & ({ readonly gives: unknown } | { readonly refuses: { readonly code: string; readonly message: string } })

/** `approver` for whoever has the port, for one write. */
export function approverPort(approver: Approver): MessagePort {
  const { port1, port2 } = new MessageChannel(), signers = new Map<number, ApprovedSigner>()
  port1.onmessage = ({ data }: MessageEvent<AcrossPort>) => {
    void (async () => {
      if ('seal' in data) return signers.get(data.n)!.seal(data.seal)
      const signer = await approver.ask(data.ask)
      signers.set(data.n, signer)
      return { publicKey: signer.publicKey, askedFrom: signer.askedFrom }
    })().then(gives => { port1.postMessage({ n: data.n, gives } satisfies BackAcross) }, (error: unknown) => {
      const { code = 'APPROVAL_FAILED', message = String(error) } = (error ?? {}) as { code?: string; message?: string }
      port1.postMessage({ n: data.n, refuses: { code, message } } satisfies BackAcross)
    })
  }
  return port2
}

/** The approver behind a port of `approverPort`. */
export function approverAt(port: MessagePort, also?: Uint8Array): Approver {
  const waits = new Map<number, (back: BackAcross) => void>()
  let asked = 0, sealed = 0
  port.onmessage = ({ data }: MessageEvent<BackAcross>) => { waits.get(data.n)?.(data) }
  const say = <T>(message: AcrossPort): Promise<T> => new Promise((resolve, reject) => {
    waits.set(message.n, data => {
      if ('gives' in data) resolve(data.gives as T)
      else reject(Object.assign(new Error(data.refuses.message), { code: data.refuses.code }))
    })
    port.postMessage(message)
  })
  return {
    ...(also === undefined ? {} : { also }),
    async ask(ask) {
      const n = asked++, signer = await say<Pick<ApprovedSigner, 'publicKey' | 'askedFrom'>>({ n, ask })
      return { ...signer, ...(also === undefined ? {} : { also }), seal: entry => say<EntrySeal>({ n, seal: entry }).finally(() => { if (++sealed === asked) port.close() }) }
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
