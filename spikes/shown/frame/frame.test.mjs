// @ts-nocheck: a prototype whose types are not written down; what becomes of it in packages/ is TypeScript
/* global console, document, performance, process, setTimeout, window */
// Two pages of one Home, each on its own origin, one of them bad. In Chromium and Firefox. SHOWN_PLAYWRIGHT.
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { after, before, test } from 'node:test'
import { commitmentOf, groupPair, open, seal } from './box.mjs'

const { chromium, firefox } = (await import(process.env.SHOWN_PLAYWRIGHT)).default
const script = readFileSync(process.env.SHOWN_FRAME)
const groupKey = randomBytes(32), oldKey = randomBytes(32)
const home = 'home-1', group = 'team'
const keyA = randomBytes(32), keyB = randomBytes(32), keyB0 = randomBytes(32)
const boxes = new Map()
let port, server, at
const origin = (name) => `http://${name}.localhost:${port}`
const put = async (page, pageKey, key, homeKey = 2) => {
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
    const host = req.headers.host.split('.')[0], path = decodeURIComponent(req.url)
    const html = (body) => { res.setHeader('content-type', 'text/html'); res.end(`<!doctype html><meta charset=utf-8>${body}`) }
    if (host === 'home' && path === '/frame') html(`<script>window.homeState = ${JSON.stringify({ home, group, keys: { 1: [...oldKey], 2: [...groupKey] }, pages: { [origin('a')]: 'log-a', [origin('b')]: 'log-b' } })}</script><script type=module src=/frame.js></script>`)
    else if (host === 'home' && path === '/frame.js') { res.setHeader('content-type', 'text/javascript'); res.end(script) }
    // the host's word on boxes is not trusted: `at` may hand out what it likes
    else if (host === 'home' && path.startsWith('/boxes/')) { const box = (at ?? ((p) => boxes.get(p)))(path.slice(7)); if (box) res.end(JSON.stringify(box)); else res.writeHead(404).end() }
    else if (path === '/') html(`<p>${host}<script>
      window.answers = []
      addEventListener('message', (e) => answers.push({ origin: e.origin, data: e.data }))
      window.ask = (message, to = frame) => new Promise((done) => { const n = answers.length; to.contentWindow.postMessage(message, '*'); const t = setInterval(() => { if (answers.length > n) { clearInterval(t); done(answers.at(-1).data) } }, 5); setTimeout(() => { clearInterval(t); done('nothing') }, 1500) })
      window.embed = (url, sandbox) => new Promise((done) => { const f = document.createElement('iframe'); if (sandbox) f.sandbox = sandbox; f.src = url; f.onload = () => setTimeout(() => done(f), 300); document.body.append(f) })
      window.ready = embed('${origin('home')}/frame').then((f) => { window.frame = f })
    </script>`)
    else res.writeHead(404).end()
  }).listen(0, '127.0.0.1')
  await new Promise((r) => server.on('listening', r))
  port = server.address().port
})
after(() => { server.closeAllConnections(); server.close() })

for (const type of [chromium, firefox]) {
  test(`${type.name()}: a page gets its own key and no other`, async () => {
    const browser = await type.launch()
    try {
      const visit = async (name) => { const p = await browser.newPage(); await p.goto(origin(name)); await p.evaluate(() => window.ready); return p }
      const a = await visit('a'), b = await visit('b')
      const ask = (p, message) => p.evaluate((m) => window.ask(m), message)
      at = undefined
      assert.deepEqual((await ask(a, { type: 'page-key', pageKey: 1 })).key, [...keyA], 'page a')
      assert.deepEqual((await ask(b, { type: 'page-key', pageKey: 1 })).key, [...keyB], 'page b')
      assert.deepEqual((await ask(b, { type: 'page-key', pageKey: 0 })).key, [...keyB0], 'its own older key, sealed to an old key of Home')

      // b says it is a, in every field it can think of
      const lie = await ask(b, { type: 'page-key', pageKey: 1, page: 'log-a', log: 'log-a', origin: origin('a'), box: boxes.get('log-a/1'), commitment: boxes.get('log-a/1').commitment })
      assert.deepEqual(lie.key, [...keyB], 'its words change nothing')
      // b copies a's box into its own log, with a's commitment or its own; or the host mixes them up
      at = (path) => path === 'log-b/1' ? boxes.get('log-a/1') : boxes.get(path)
      assert.deepEqual(await ask(b, { type: 'page-key', pageKey: 1 }), { type: 'page-key', pageKey: 1, refused: 'BOX_DOES_NOT_OPEN' })
      at = (path) => path === 'log-b/1' ? { ...boxes.get('log-a/1'), commitment: boxes.get('log-b/1').commitment } : boxes.get(path)
      assert.equal((await ask(b, { type: 'page-key', pageKey: 1 })).refused, 'BOX_DOES_NOT_OPEN')
      // the right box under another number of the page's keys
      at = (path) => path === 'log-b/7' ? boxes.get('log-b/1') : boxes.get(path)
      assert.equal((await ask(b, { type: 'page-key', pageKey: 7 })).refused, 'BOX_DOES_NOT_OPEN')
      at = undefined
      // a path instead of a number
      assert.equal(await ask(b, { type: 'page-key', pageKey: '../log-a/1' }), 'nothing')
      // b looks into Home's frame, and into page a, which it embeds and which gets its key there
      assert.match(await b.evaluate(() => { try { return String(window.frame.contentWindow.homeState.keys) } catch (e) { return e.name } }), /SecurityError/)
      const seen = await b.evaluate(async (url) => {
        const f = await window.embed(url)
        await new Promise((r) => setTimeout(r, 800))
        try { return JSON.stringify(f.contentWindow.answers) } catch (e) { return e.name }
      }, origin('a'))
      assert.match(seen, /SecurityError/)
      // strangers: an origin that is no page of this Home, and a sandboxed frame that has none
      const c = await visit('c')
      assert.equal((await ask(c, { type: 'page-key', pageKey: 1 })).refused, 'NOT_A_PAGE_OF_THIS_HOME')
      // A document inside page b opens Home's frame itself, or asks the one that b has open. One that is b's own gets b's key both ways, so the way
      // there is good. The same one without an origin gets nothing from its own, for Home's script does not even start in it, and a no from b's.
      const inside = (sandbox, how) => b.evaluate(async ([url, sandbox, how]) => {
        const f = document.createElement('iframe')
        if (sandbox) f.sandbox = 'allow-scripts'
        f.srcdoc = `<script>
          const ask = (home) => home.postMessage({ type: 'page-key', pageKey: 1 }, '*')
          addEventListener('message', (e) => { if (e.data.type === 'page-key') parent.postMessage({ type: 'told', data: e.data }, '*'); if (e.data.type === 'home-ready') ask(e.source) })
          if (${how === 'own'}) { const f = document.createElement('iframe'); f.src = '${url}'; f.onload = () => parent.postMessage({ type: 'loaded' }, '*'); document.documentElement.append(f) }
          else { ask(parent.frames[0]); parent.postMessage({ type: 'loaded' }, '*') }
        </${'script'}>`
        const from = window.answers.length
        const heard = (type) => window.answers.slice(from).filter((x) => x.data.type === type)
        document.body.append(f)
        for (let i = 0; i < 300 && heard('loaded').length === 0; i++) await new Promise((r) => setTimeout(r, 100))
        if (heard('loaded').length === 0) return 'never loaded'
        for (let i = 0; i < 20 && heard('told').length === 0; i++) await new Promise((r) => setTimeout(r, 100))
        f.remove()
        return heard('told').map((x) => x.data.data)
      }, [`${origin('home')}/frame`, sandbox, how])
      const given = [{ type: 'page-key', pageKey: 1, key: [...keyB] }]
      assert.deepEqual(await inside(false, 'own'), given)
      assert.deepEqual(await inside(false, 'theirs'), given)
      assert.deepEqual(await inside(true, 'own'), [])
      assert.deepEqual(await inside(true, 'theirs'), [{ type: 'page-key', pageKey: 1, refused: 'NOT_A_PAGE_OF_THIS_HOME' }])
      const t = await a.evaluate(async () => { const s = performance.now(); await window.ask({ type: 'page-key', pageKey: 1 }); return performance.now() - s })
      console.log(`  ${type.name()} ${browser.version()}: a key asked for and given in ${t.toFixed(0)} ms`)
    } finally { await browser.close() }
  })
}
test('a member who has left Home\'s group cannot open a box for the newer key', async () => {
  const { box, homeKey, commitment } = boxes.get('log-a/1')
  const old = await groupPair(oldKey, { home, group, homeKey })
  await assert.rejects(open(old.secretKey, new Uint8Array(box), { home, group, homeKey, page: 'log-a', pageKey: 1, commitment }))
})
