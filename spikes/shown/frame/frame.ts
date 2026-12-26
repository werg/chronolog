// Runs in Home's own origin, in a frame that a page opens. It has the group's key; a page gets the key of that one page.
import { groupPair, open } from './box.ts'

interface HomeFrameState {
  readonly home: string
  readonly group: string
  readonly keys: Readonly<Record<number, readonly number[]>>
  readonly pages: Readonly<Record<string, string>>
}

interface PageKeyRequest {
  readonly type?: unknown
  readonly pageKey?: unknown
}

interface BoxResponse {
  readonly box: readonly number[]
  readonly homeKey: number
  readonly commitment: string
}

const { home, group, keys, pages } = (window as unknown as { homeState: HomeFrameState }).homeState // Home's own state, decrypted here: its keys by number, and which origin has which log
addEventListener('message', (event: MessageEvent<PageKeyRequest>) => { void (async () => {
  const { data, origin, source } = event
  if (data?.type !== 'page-key' || typeof data.pageKey !== 'number' || !Number.isSafeInteger(data.pageKey) || source === window || source === null || !('postMessage' in source)) return
  const pageKey = data.pageKey
  const target = source as Window
  const answer = (more: Record<string, unknown>): void => {
    target.postMessage({ type: 'page-key', pageKey, ...more }, origin === 'null' ? '*' : origin)
  }
  // Who asks is what the browser says, and which log is theirs is what Home's list says. Nothing else in the message is read.
  const page = Object.hasOwn(pages, origin) ? (pages[origin] ?? null) : null
  if (page === null) { answer({ refused: 'NOT_A_PAGE_OF_THIS_HOME' }); return }
  try {
    const { box, homeKey, commitment } = (await (await fetch(`/boxes/${encodeURIComponent(page)}/${pageKey}`)).json()) as BoxResponse
    const keyBytes = Object.hasOwn(keys, homeKey) ? keys[homeKey] : undefined
    if (!keyBytes) throw new Error('HOME_KEY')
    const pair = await groupPair(new Uint8Array(keyBytes), { home, group, homeKey })
    try {
      answer({ key: Array.from(await open(pair.secretKey, new Uint8Array(box), { home, group, homeKey, page, pageKey, commitment })) })
    } finally {
      pair.secretKey.fill(0)
    }
  } catch {
    answer({ refused: 'BOX_DOES_NOT_OPEN' })
  }
})() })
parent.postMessage({ type: 'home-ready' }, '*')
