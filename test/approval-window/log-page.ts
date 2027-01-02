/** A page whose log runs in a Worker (`log-worker.ts`), and which asks two approval windows, each at a host of its own. `window.did` runs a step in the click that the test makes. */
import { alsoApproved, openApproval, type ApprovalWindow } from '@chronolog/peer-session/approval'
import { utf8 } from '@chronolog/peer-session/canonical'
import { connectLogApplication, type RemoteLogApplication } from '@chronolog/peer-session/log-service'

const [first, second] = new URLSearchParams(location.search).getAll('window') as [string, string], answers: Record<string, unknown> = {}
Object.assign(window, { answers })
const worker = new Worker('/log-worker.js', { type: 'module' })
const call = <T>(test: string, of?: unknown): Promise<T> => new Promise((resolve, reject) => {
  const heard = ({ data }: MessageEvent<{ test?: string; gives?: unknown; fails?: string }>): void => {
    if (data.test !== test) return
    worker.removeEventListener('message', heard)
    if (data.fails === undefined) resolve(data.gives as T)
    else reject(new Error(data.fails))
  }
  worker.addEventListener('message', heard)
  worker.addEventListener('error', event => { reject(new Error(event.message)) })
  worker.postMessage({ test, of })
})
interface Begun { release: Parameters<RemoteLogApplication['publishRelease']>[0]; program: Parameters<RemoteLogApplication['rebindTopic']>[0]; laptop: string; files: Record<string, string> }
let app: RemoteLogApplication, begun: Begun, other: ApprovalWindow | undefined
const creator = call<string>('creator'), keys: { id: string; publicKey: Uint8Array }[] = []
/** The window at a host. The test keeps it, and its passkey with it. */
const at = (url: string, name: string): ApprovalWindow => openApproval({ url, open: address => window.open(address, name),
  object: async what => ('sha256' in what && what.sha256 in begun.files ? utf8(begun.files[what.sha256]!) : app.approvalObject(what)) })
const key = async (window: ApprovalWindow) => { keys.push(await window.key(await creator as Parameters<ApprovalWindow['key']>[0])); return keys.length }
const code = (write: Promise<unknown>): Promise<unknown> => write.then(() => 'taken', (error: { code?: string; message: string }) => error.code ?? error.message)

const steps: Record<string, () => Promise<unknown>> = {
  key: () => key(at(first, 'approval')),
  key2: () => key(at(second, 'approval2')),
  begin: async () => {
    begun = await call('begin', { proofs: keys.map(k => k.id), origin: location.origin })
    app = await connectLogApplication(worker)
    // The page and the owner's device by themselves
    return Promise.all([app.publishRelease(begun.release), app.rebindTopic(begun.program), app.setRoute('default', 'other'), app.askFirst(['branch main', 'notes'], null)].map(code))
  },
  release: () => app.publishRelease({ ...begun.release, approved: at(first, 'approval') }),
  program: async () => { await app.rebindTopic({ ...begun.program, approved: at(first, 'approval') }) },
  signers: async () => (await app.changeSigners([{ admit: begun.laptop, lists: { roots: 1 } }], { approved: at(first, 'approval') })).step !== null,
  need: () => app.askFirst(['branch main', 'notes'], { origin: location.origin, need: 2 }, { approved: at(first, 'approval') }),
  // Two windows, each opened by a click
  open2: async () => { other = at(second, 'approval2') },
  route: () => app.setRoute('default', 'other', { approved: alsoApproved(at(first, 'approval'), other!.second(keys[1]!.publicKey)) }),
  later: async () => { await app.sync(); return [begun.release.treeRoot, await call('later')] },
}
for (const [name, run] of Object.entries(steps)) {
  const button = Object.assign(document.createElement('button'), { id: name, textContent: name })
  button.onclick = () => {
    delete answers[name]
    run().then(answer => { answers[name] = { answer } }, (error: { code?: string; message: string }) => { answers[name] = { fails: `${error.code ?? ''} ${error.message}` } })
  }
  document.body.append(button)
}
