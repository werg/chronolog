// Two pages of one Home, each on its own origin, one of them bad. In Chromium and Firefox. SHOWN_PLAYWRIGHT.
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'
import type { BrowserType, Page } from '@playwright/test'
import { commitmentOf, groupPair, open, seal } from './box.ts'

interface StoredBox {
  readonly box: readonly number[]
  readonly homeKey: number
  readonly commitment: string
}

interface PageKeyReply {
  readonly type: 'page-key'
  readonly pageKey: number
  readonly key?: readonly number[]
  readonly refused?: string
}

interface FrameTestWindow {
  ready: Promise<void>
  frame: HTMLIFrameElement
  answers: { origin: string; data: { type: string; data?: unknown } }[]
  ask(message: unknown, to?: HTMLIFrameElement): Promise<PageKeyReply | 'nothing'>
  embed(url: string, sandbox?: string): Promise<HTMLIFrameElement>
}

const playwrightPath = process.env.SHOWN_PLAYWRIGHT
const framePath = process.env.SHOWN_FRAME
if (!playwrightPath || !framePath) throw new Error('Set SHOWN_PLAYWRIGHT and SHOWN_FRAME')
const { chromium, firefox } = ((await import(playwrightPath)) as { default: { chromium: BrowserType; firefox: BrowserType } }).default
const script = readFileSync(framePath)
const groupKey = new Uint8Array(randomBytes(32))
const oldKey = new Uint8Array(randomBytes(32))
const home = 'home-1'
const group = 'team'
const keyA = new Uint8Array(randomBytes(32))
const keyB = new Uint8Array(randomBytes(32))
const keyB0 = new Uint8Array(randomBytes(32))
const boxes = new Map<string, StoredBox>()
let port = 0
let server: Server
let at: ((path: string) => StoredBox | undefined) | undefined

const origin = (name: string): string => `http://${name}.localhost:${port}`
const put = async (page: string, pageKey: number, key: Uint8Array<ArrayBuffer>, homeKey = 2): Promise<Uint8Array> => {
  const pair = await groupPair(homeKey === 2 ? groupKey : oldKey, { home, group, homeKey })
  const commitment = await commitmentOf(key)
  const box = await seal(pair.publicKey, key, { home, group, homeKey, page, pageKey, commitment })
  boxes.set(`${page}/${pageKey}`, { box: Array.from(box), homeKey, commitment })
  return box
}

before(async () => {
  assert.equal((await put('log-a', 1, keyA)).length, 1136)
  await put('log-b', 1, keyB)
  await put('log-b', 0, keyB0, 1) // from before Home's last key
  server = createServer((req, res) => {
    const host = (req.headers.host ?? '').split('.')[0] ?? ''
    const path = decodeURIComponent(req.url ?? '')
    const html = (body: string): void => {
      res.setHeader('content-type', 'text/html')
      res.end(`<!doctype html><meta charset=utf-8>${body}`)
    }
    if (host === 'home' && path === '/frame') {
      html(`<script>window.homeState = ${JSON.stringify({ home, group, keys: { 1: [...oldKey], 2: [...groupKey] }, pages: { [origin('a')]: 'log-a', [origin('b')]: 'log-b' } })}</script><script type=module src=/frame.js></script>`)
    } else if (host === 'home' && path === '/frame.js') {
      res.setHeader('content-type', 'text/javascript')
      res.end(script)
    } else if (host === 'home' && path.startsWith('/boxes/')) {
      // the host's word on boxes is not trusted: `at` may hand out what it likes
      const box = (at ?? (p => boxes.get(p)))(path.slice(7))
      if (box) res.end(JSON.stringify(box))
      else res.writeHead(404).end()
    } else if (path === '/') {
      html(`<p>${host}<script>
      window.answers = []
      addEventListener('message', (e) => answers.push({ origin: e.origin, data: e.data }))
      window.ask = (message, to = frame) => new Promise((done) => { const n = answers.length; to.contentWindow.postMessage(message, '*'); const t = setInterval(() => { if (answers.length > n) { clearInterval(t); done(answers.at(-1).data) } }, 5); setTimeout(() => { clearInterval(t); done('nothing') }, 1500) })
      window.embed = (url, sandbox) => new Promise((done) => { const f = document.createElement('iframe'); if (sandbox) f.sandbox = sandbox; f.src = url; f.onload = () => setTimeout(() => done(f), 300); document.body.append(f) })
      window.ready = embed('${origin('home')}/frame').then((f) => { window.frame = f })
    </script>`)
    } else {
      res.writeHead(404).end()
    }
  }).listen(0, '127.0.0.1')
  await new Promise<void>(r => { server.on('listening', r) })
  port = (server.address() as AddressInfo).port
})
after(() => { server.closeAllConnections(); server.close() })

for (const type of [chromium, firefox]) {
  void test(`${type.name()}: a page gets its own key and no other`, async () => {
    const browser = await type.launch()
    try {
      const visit = async (name: string): Promise<Page> => {
        const p = await browser.newPage()
        await p.goto(origin(name))
        await p.evaluate(() => (window as unknown as FrameTestWindow).ready)
        return p
      }
      const a = await visit('a')
      const b = await visit('b')
      const ask = (p: Page, message: unknown) => p.evaluate(m => (window as unknown as FrameTestWindow).ask(m), message)
      at = undefined
      assert.deepEqual((await ask(a, { type: 'page-key', pageKey: 1 }) as PageKeyReply).key, [...keyA], 'page a')
      assert.deepEqual((await ask(b, { type: 'page-key', pageKey: 1 }) as PageKeyReply).key, [...keyB], 'page b')
      assert.deepEqual((await ask(b, { type: 'page-key', pageKey: 0 }) as PageKeyReply).key, [...keyB0], 'its own older key, sealed to an old key of Home')

      // b says it is a, in every field it can think of
      const boxA1 = boxes.get('log-a/1')!
      const boxB1 = boxes.get('log-b/1')!
      const lie = await ask(b, { type: 'page-key', pageKey: 1, page: 'log-a', log: 'log-a', origin: origin('a'), box: boxA1, commitment: boxA1.commitment }) as PageKeyReply
      assert.deepEqual(lie.key, [...keyB], 'its words change nothing')
      // b copies a's box into its own log, with a's commitment or its own; or the host mixes them up
      at = path => (path === 'log-b/1' ? boxes.get('log-a/1') : boxes.get(path))
      assert.deepEqual(await ask(b, { type: 'page-key', pageKey: 1 }), { type: 'page-key', pageKey: 1, refused: 'BOX_DOES_NOT_OPEN' })
      at = path => (path === 'log-b/1' ? { ...boxA1, commitment: boxB1.commitment } : boxes.get(path))
      assert.equal((await ask(b, { type: 'page-key', pageKey: 1 }) as PageKeyReply).refused, 'BOX_DOES_NOT_OPEN')
      // the right box under another number of the page's keys
      at = path => (path === 'log-b/7' ? boxes.get('log-b/1') : boxes.get(path))
      assert.equal((await ask(b, { type: 'page-key', pageKey: 7 }) as PageKeyReply).refused, 'BOX_DOES_NOT_OPEN')
      at = undefined
      // a path instead of a number
      assert.equal(await ask(b, { type: 'page-key', pageKey: '../log-a/1' }), 'nothing')
      // b looks into Home's frame, and into page a, which it embeds and which gets its key there
      assert.match(await b.evaluate(() => {
        try {
          return String(((window as unknown as FrameTestWindow).frame.contentWindow as unknown as { homeState: { keys: unknown } }).homeState.keys)
        } catch (e) {
          return e instanceof Error ? e.name : String(e)
        }
      }), /SecurityError/)
      const seen = await b.evaluate(async url => {
        const f = await (window as unknown as FrameTestWindow).embed(url)
        await new Promise<void>(r => { setTimeout(r, 800) })
        try {
          return JSON.stringify((f.contentWindow as unknown as FrameTestWindow).answers)
        } catch (e) {
          return e instanceof Error ? e.name : String(e)
        }
      }, origin('a'))
      assert.match(seen, /SecurityError/)
      // strangers: an origin that is no page of this Home, and a sandboxed frame that has none
      const c = await visit('c')
      assert.equal((await ask(c, { type: 'page-key', pageKey: 1 }) as PageKeyReply).refused, 'NOT_A_PAGE_OF_THIS_HOME')
      // A document inside page b opens Home's frame itself, or asks the one that b has open. One that is b's own gets b's key both ways, so the way
      // there is good. The same one without an origin gets nothing from its own, for Home's script does not even start in it, and a no from b's.
      const inside = (sandbox: boolean, how: 'own' | 'theirs') => b.evaluate(async ([url, useSandbox, mode]: readonly [string, boolean, string]) => {
        const w = window as unknown as FrameTestWindow
        const f = document.createElement('iframe')
        if (useSandbox) f.sandbox.add('allow-scripts')
        f.srcdoc = `<script>
          const ask = (home) => home.postMessage({ type: 'page-key', pageKey: 1 }, '*')
          addEventListener('message', (e) => { if (e.data.type === 'page-key') parent.postMessage({ type: 'told', data: e.data }, '*'); if (e.data.type === 'home-ready') ask(e.source) })
          if (${mode === 'own'}) { const f = document.createElement('iframe'); f.src = '${url}'; f.onload = () => parent.postMessage({ type: 'loaded' }, '*'); document.documentElement.append(f) }
          else { ask(parent.frames[0]); parent.postMessage({ type: 'loaded' }, '*') }
        </${'script'}>`
        const from = w.answers.length
        const heard = (kind: string) => w.answers.slice(from).filter(x => x.data.type === kind)
        document.body.append(f)
        for (let i = 0; i < 300 && heard('loaded').length === 0; i++) await new Promise<void>(r => { setTimeout(r, 100) })
        if (heard('loaded').length === 0) return 'never loaded'
        for (let i = 0; i < 20 && heard('told').length === 0; i++) await new Promise<void>(r => { setTimeout(r, 100) })
        f.remove()
        return heard('told').map(x => x.data.data)
      }, [`${origin('home')}/frame`, sandbox, how] as const)
      const given = [{ type: 'page-key', pageKey: 1, key: [...keyB] }]
      assert.deepEqual(await inside(false, 'own'), given)
      assert.deepEqual(await inside(false, 'theirs'), given)
      assert.deepEqual(await inside(true, 'own'), [])
      assert.deepEqual(await inside(true, 'theirs'), [{ type: 'page-key', pageKey: 1, refused: 'NOT_A_PAGE_OF_THIS_HOME' }])
      const t = await a.evaluate(async () => {
        const s = performance.now()
        await (window as unknown as FrameTestWindow).ask({ type: 'page-key', pageKey: 1 })
        return performance.now() - s
      })
      console.log(`  ${type.name()} ${browser.version()}: a key asked for and given in ${t.toFixed(0)} ms`)
    } finally {
      await browser.close()
    }
  })
}

void test('a member who has left Home\'s group cannot open a box for the newer key', async () => {
  const { box, homeKey, commitment } = boxes.get('log-a/1')!
  const old = await groupPair(oldKey, { home, group, homeKey })
  await assert.rejects(open(old.secretKey, new Uint8Array(box), { home, group, homeKey, page: 'log-a', pageKey: 1, commitment }))
})
