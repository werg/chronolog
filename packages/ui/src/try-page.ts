/// <reference lib="dom" />
/** The tab of `try.ts`: both people's screens beside each other, over one Worker. */
import { connectLogApplication } from '@chronolog/peer-session/log-service'
import type { Ask } from './try.js'
import { show } from './web/index.js'

// The Worker checks the app's proof for both people before it answers
const worker = new Worker('./worker.mjs', { type: 'module' })
worker.onmessage = (event: MessageEvent<string>) => { document.body.replaceChildren(Object.assign(document.createElement('pre'), { textContent: `This app can\u2019t be tried. ${event.data}` })); console.error(event.data) }
const fallback = new URLSearchParams(location.search).get('fallback') === '1'
await Promise.all(['a', 'b'].map(async (id, i) => {
  const { port1, port2 } = new MessageChannel()
  worker.postMessage({ person: i as 0 | 1, port: port2 } satisfies Ask, [port2])
  await show(document.getElementById(id)!, await connectLogApplication(port1, { timeoutMs: 120_000 }), { approval: document.body.dataset['approval'], ...(fallback ? { fallback: true } : {}) })
}))
