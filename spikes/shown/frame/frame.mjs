// @ts-nocheck: a prototype whose types are not written down; what becomes of it in packages/ is TypeScript
/* global addEventListener, fetch, parent, window */
// Runs in Home's own origin, in a frame that a page opens. It has the group's key; a page gets the key of that one page.
import { groupPair, open } from './box.mjs'
const { home, group, keys, pages } = window.homeState // Home's own state, decrypted here: its keys by number, and which origin has which log
addEventListener('message', async ({ data, origin, source }) => {
  if (data?.type !== 'page-key' || !Number.isSafeInteger(data.pageKey) || source === window) return
  const answer = (more) => source.postMessage({ type: 'page-key', pageKey: data.pageKey, ...more }, origin === 'null' ? '*' : origin)
  // Who asks is what the browser says, and which log is theirs is what Home's list says. Nothing else in the message is read.
  const page = Object.hasOwn(pages, origin) ? pages[origin] : null
  if (page === null) { answer({ refused: 'NOT_A_PAGE_OF_THIS_HOME' }); return }
  try {
    const { box, homeKey, commitment } = await (await fetch(`/boxes/${encodeURIComponent(page)}/${data.pageKey}`)).json()
    if (!Object.hasOwn(keys, homeKey)) throw new Error('HOME_KEY')
    const pair = await groupPair(new Uint8Array(keys[homeKey]), { home, group, homeKey })
    try { answer({ key: Array.from(await open(pair.secretKey, new Uint8Array(box), { home, group, homeKey, page, pageKey: data.pageKey, commitment })) }) } finally { pair.secretKey.fill(0) }
  } catch { answer({ refused: 'BOX_DOES_NOT_OPEN' }) }
})
parent.postMessage({ type: 'home-ready' }, '*')
