// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { chromium, firefox, webkit, type Page } from '@playwright/test'
import { build, type BuildOptions, type Plugin } from 'esbuild'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'

/**
 * The approval window (docs/APPROVALS.md) in Chromium, Firefox and WebKit, asked by a page on another origin. In Chromium a virtual
 * authenticator holds the passkey. The other two have none a test can use, so there only the passkey's own answer is made up:
 * whether a real one gives secrets from such a window has to be tried on devices.
 *
 * `--package <folder>`: the session as it is published (`pnpm package:session` makes `artifacts/peer-session/package`) in place of the sources, for the part that
 * has a whole log. The other part makes up entries by hand, with what no package gives.
 */
const { values: { package: published } } = parseArgs({ options: { package: { type: 'string' } } })
const fromPackage: Plugin = { name: 'published-session', setup(b) {
  b.onResolve({ filter: /^@chronolog\/peer-session\// }, ({ path }) => ({ path: join(resolve(published!), `${path.slice('@chronolog/peer-session/'.length)}.mjs`) }))
} }
const bundle = () => ({ write: false as const, bundle: true, platform: 'browser' as const, format: 'esm' as const, target: 'es2022', external: ['module', 'node:*', 'binaryen'],
  // What the package leaves to whoever installs it lies there
  nodePaths: ['packages/materializer/node_modules'], plugins: published === undefined ? [] : [fromPackage] }) satisfies BuildOptions
const engines = { chromium, firefox, webkit }, wanted = (process.env.CHRONOLOG_BROWSERS ?? 'chromium,firefox,webkit').split(',') as (keyof typeof engines)[]
const [page, approval] = await Promise.all(['page', 'window'].map(async name => (await build({ ...bundle(), entryPoints: [`test/approval-window/${name}.ts`] })).outputFiles[0]!.text)) as [string, string]
/** The page with a log, its Worker and what they load later, by path. */
const logCode = new Map((await build({ ...bundle(), splitting: true, outdir: '/', entryPoints: ['log-page', 'log-worker'].map(name => `test/approval-window/${name}.ts`) }))
  .outputFiles.map(file => [file.path, file.text] as const))
/** The engine that a Worker fetches to run a log's JavaScript programs, where the bundle looks for it, as an app has to serve it. */
const engine = { path: '/wasm/quickjs.wasm', bytes: await readFile('packages/materializer/wasm/quickjs.wasm') }
/** How often each server was asked for its page's code: a page whose headers forbid the frame doesn't come that far there. */
const ran = new Map<Server, number>()
const serve = async (script: string, body: string, headers: Record<string, string>, more = new Map<string, string>()): Promise<Server> => {
  const server = createServer((request, response) => {
    if (request.url === engine.path) {
      response.writeHead(200, { 'Cache-Control': 'no-store', 'Content-Type': 'application/wasm' })
      response.end(engine.bytes)
      return
    }
    const other = more.get(request.url!), code = request.url === '/code.js' || other !== undefined
    if (code) ran.set(server, (ran.get(server) ?? 0) + 1)
    response.writeHead(200, { 'Cache-Control': 'no-store', 'Content-Type': code ? 'text/javascript' : 'text/html; charset=utf-8', ...(code ? {} : headers) })
    response.end(other ?? (code ? script : `<!doctype html><meta charset="utf-8"><title>t</title><link rel="icon" href="data:,">${body}<script type="module" src="/code.js"></script>`))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return server
}
const strict = { 'Content-Security-Policy': "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; img-src data:; frame-ancestors 'none'", 'X-Frame-Options': 'DENY' }
const pages = await serve(page, '', {}), windows = await serve(approval, '<main></main>', strict), framed = await serve(approval, '<main></main>', {}), logs = await serve("import '/log-page.js'", '', {}, logCode)
const at = (server: Server, host: string) => `http://${host}:${(server.address() as AddressInfo).port}/`
const pageUrl = (window: string) => `${at(pages, '127.0.0.1')}?window=${encodeURIComponent(window)}`

/** A passkey for the window's page. It keeps its secret as long as that page is there, so the test asks in one window again and again. */
async function passkeyIn(name: string, popup: Page): Promise<void> {
  if (name !== 'chromium') return
  const cdp = await popup.context().newCDPSession(popup)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, hasPrf: true, isUserVerified: true, automaticPresenceSimulation: true } })
}
/** Where a test can have no authenticator: what one would answer, once it was made. */
function madeUp(): void {
  const made = () => ({ rawId: new ArrayBuffer(4), id: 'AAAAAA', type: 'public-key', response: { clientDataJSON: new ArrayBuffer(1), authenticatorData: new ArrayBuffer(1), signature: new ArrayBuffer(1), userHandle: null, attestationObject: new ArrayBuffer(1), getTransports: () => [] },
    getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: new Uint8Array(32).fill(location.hostname === 'localhost' ? 5 : 6).buffer } } }) })
  const there = () => sessionStorage.getItem('made') !== null
  Object.defineProperty(globalThis, 'PublicKeyCredential', { configurable: true, value: function PublicKeyCredential() { /* only that there is one */ } })
  Object.defineProperty(navigator, 'credentials', { configurable: true, value: {
    create: async () => { sessionStorage.setItem('made', '1'); return made() },
    get: async () => { if (!there()) throw new DOMException('none', 'NotAllowedError'); return made() },
  } })
}

async function run(name: keyof typeof engines): Promise<void> {
  const browser = await engines[name].launch({ headless: true })
  try {
    const context = await browser.newContext(), problems: string[] = []
    // What tsx puts around a function's name isn't in a browser
    await context.addInitScript({ content: 'globalThis.__name = value => value' })
    if (name !== 'chromium') await context.addInitScript(madeUp)
    // The window would close itself, and its passkey with it
    await context.addInitScript(() => { window.close = () => { sessionStorage.setItem('closes', String(Number(sessionStorage.getItem('closes') ?? 0) + 1)) } })
    const tab = await context.newPage()
    let popup: Page | undefined
    context.on('page', p => { p.on('pageerror', error => { problems.push(String(error)) })
      p.on('console', message => { if (message.type() === 'error') problems.push(message.text()) })
      p.on('dialog', dialog => { problems.push(`dialog ${dialog.message()}`); void dialog.dismiss() }) })
    await tab.goto(pageUrl(at(windows, 'localhost')))
    const answerOf = async (what: string) => (await tab.waitForFunction(name => (window as unknown as { answers: Record<string, unknown> }).answers[name], what, { timeout: 20_000 })).jsonValue() as Promise<{ answer?: unknown; code?: string }>
    const ask = async (what: string): Promise<Page> => {
      if (popup !== undefined && !popup.isClosed()) { await Promise.all([popup.waitForEvent('load'), tab.click(`#${what}`)]); return popup }
      [popup] = await Promise.all([tab.waitForEvent('popup'), tab.click(`#${what}`)])
      await passkeyIn(name, popup)
      return popup
    }
    const yes = '.approval-yes:enabled'

    // There is no passkey yet: asking for one gives nothing, and then one is made
    popup = await ask('key')
    assert.equal(await popup.locator('h1').textContent(), 'Use your passkey to approve changes there?')
    assert.equal(await popup.locator('.approval-from strong').textContent(), new URL(tab.url()).host)
    assert.equal(await popup.locator('.approval-yes').isDisabled(), true, 'a click meant for the page must not agree')
    await popup.click('.approval-make:enabled')
    const made = await answerOf('key'), key = made.answer
    assert.match(String(key), /^[0-9a-f]{3904}$/u, JSON.stringify([made, await popup.locator('main').textContent(), problems]))

    // The merge, as its files are, and what its author wrote as text of theirs
    popup = await ask('merge')
    await popup.waitForSelector(yes)
    assert.deepEqual(await popup.locator('.approval-changes code').allTextContents(), ['<b>.txt', 'a.txt'])
    await popup.locator('.approval-changes summary').nth(1).click()
    assert.equal(await popup.locator('.approval-changes del').textContent(), '- two\n')
    assert.equal(await popup.locator('.approval-changes ins').textContent(), '+ three\n')
    assert.match((await popup.locator('.approval-words').textContent())!, /<img src=x onerror=alert\(1\)>.*wrote, says the commit.*This changes nothing\n<script>/su)
    assert.equal(await popup.locator('img, main script').count(), 0)
    await popup.click(yes)
    assert.deepEqual(await answerOf('merge'), { answer: key })
    await popup.waitForFunction(() => sessionStorage.getItem('closes') === '2')

    popup = await ask('two')
    await popup.waitForSelector(yes)
    assert.equal(await popup.locator('.approval-yes').textContent(), 'Approve all 2')
    assert.equal(await popup.locator('h1').count(), 2)
    await popup.click(yes)
    assert.deepEqual(await answerOf('two'), { answer: [key, key] })

    // A lost device is locked out by name. A page that has a yes for one can't use it for two
    for (const what of ['lock', 'more']) {
      popup = await ask(what)
      await popup.waitForSelector(yes)
      assert.equal(await popup.locator('h1').textContent(), 'Lock out this device, everywhere, now?')
      assert.deepEqual(await popup.locator('.approval-facts dd').allTextContents(), ['1'.repeat(64), 'here, and wherever people come in by this log', '3'.repeat(64), 'a'.repeat(64)])
      assert.equal(await popup.locator('.approval-words').count(), what === 'lock' ? 2 : 0)
      assert.equal(await popup.locator('main img').count(), 0)
      await popup.click(yes)
      assert.deepEqual(await answerOf(what), what === 'lock' ? { answer: key } : { code: 'the seal does not hold' })
    }

    // In a log: the owner's device alone gets nothing in, the window does, and everybody reads it
    popup = await ask('log')
    await popup.waitForSelector(yes)
    assert.match((await popup.locator('main').textContent())!, /other/u)
    await popup.click(yes)
    assert.deepEqual(await answerOf('log'), { answer: { alone: 'AUTHORITY_RULE_ASKS', before: null, after: 'other', later: 'other' } })

    // No, a page that lies, something this window doesn't know, and closed
    popup = await ask('merge')
    await popup.click('.approval-no:enabled')
    assert.deepEqual(await answerOf('merge'), { code: 'declined' })
    for (const [what, says] of [['lie', /something else/u], ['nobody', /doesn't say whom/u], ['unknown', /can't show/u]] as const) {
      popup = await ask(what)
      assert.deepEqual(await answerOf(what), { code: 'unknown' })
      assert.match((await popup.locator('main').textContent())!, says)
      assert.equal(await popup.locator('button').count(), 0)
    }
    popup = await ask('merge')
    await popup.waitForSelector(yes)
    await popup.close()
    assert.deepEqual(await answerOf('merge'), { code: 'declined' })

    // By itself it asks for nothing, and in a frame it doesn't work, even where a host forgot the headers
    const alone = await context.newPage()
    await alone.goto(at(windows, 'localhost'))
    assert.match((await alone.locator('main').textContent())!, /nothing to approve/u)
    await alone.goto(at(pages, '127.0.0.1') + '?window=x')
    assert.deepEqual(problems.splice(0), [])
    for (const [server, works] of [[windows, false], [framed, true]] as const) {
      const before = ran.get(server) ?? 0
      await alone.evaluate(url => { document.body.replaceChildren(Object.assign(document.createElement('iframe'), { src: url })) }, at(server, 'localhost'))
      if (works) await alone.frameLocator('iframe').locator('main').getByText('only works by itself').waitFor({ timeout: 10_000 })
      else await alone.waitForTimeout(1_000)
      assert.equal(ran.get(server) ?? 0, works ? before + 1 : before, works ? 'it was framed' : 'its headers let a page frame it')
    }
    // Each browser says in its own words that it refused the frame
    assert.deepEqual(problems.filter(what => !/frame-ancestors|X-Frame-Options/iu.test(what)), [])
    console.log(`${name} ${browser.version()}: approval window ok${name === 'chromium' ? ', with a passkey' : ', the passkey made up'}`)
  } catch (error) {
    for (const p of browser.contexts().flatMap(c => c.pages())) console.error(p.url(), await p.locator('body').innerText().catch(String))
    throw error
  } finally { await browser.close() }
}

/** A log in a Worker, as an app has it: each thing that takes an approval is refused without the window and goes in with it, at last with two windows of two hosts. */
async function runLog(name: keyof typeof engines): Promise<void> {
  const browser = await engines[name].launch({ headless: true })
  try {
    const context = await browser.newContext(), problems: string[] = [], yes = '.approval-yes:enabled'
    await context.addInitScript({ content: 'globalThis.__name = value => value' })
    if (name !== 'chromium') await context.addInitScript(madeUp)
    await context.addInitScript(() => { if (typeof window !== 'undefined') window.close = () => { /* the test keeps it */ } })
    context.on('page', p => { p.on('pageerror', error => { problems.push(String(error)) })
      p.on('console', message => { if (message.type() === 'error') problems.push(message.text()) }) })
    // A passkey belongs to a host's name, which 127.0.0.1 is not. Where the answer is made up it does
    const tab = await context.newPage(), hosts = [at(windows, 'localhost'), at(windows, name === 'chromium' ? 'second.localhost' : '127.0.0.1')], popups: Page[] = []
    await tab.goto(`${at(logs, '127.0.0.1')}?${hosts.map(url => `window=${encodeURIComponent(url)}`).join('&')}`)
    const answerOf = async (what: string) => {
      const answer = await (await tab.waitForFunction(step => (window as unknown as { answers: Record<string, unknown> }).answers[step], what, { timeout: 60_000 })).jsonValue() as { answer?: unknown; fails?: string }
      assert.equal(answer.fails, undefined, `${what}: ${answer.fails ?? ''} ${problems.join('\n')}`)
      return answer.answer
    }
    /** Click `what`, which opens the window at host `n` or asks in it again. */
    const ask = async (what: string, n = 0): Promise<Page> => {
      const there = popups[n]
      if (there !== undefined) await Promise.all([there.waitForEvent('load'), tab.click(`#${what}`)])
      else {
        const [popup] = await Promise.all([tab.waitForEvent('popup'), tab.click(`#${what}`)])
        await passkeyIn(name, popup)
        popups[n] = popup
      }
      return popups[n]!
    }
    for (const [n, what] of ['key', 'key2'].entries()) {
      await (await ask(what, n)).click('.approval-make:enabled')
      assert.equal(await answerOf(what), n + 1)
    }
    await tab.click('#begin')
    assert.deepEqual(await answerOf('begin'), Array(4).fill('AUTHORITY_RULE_ASKS'))

    const shows = async (what: string, title: RegExp, changes: readonly string[]): Promise<void> => {
      const popup = await ask(what)
      await popup.waitForSelector(yes)
      assert.match((await popup.locator('h1').textContent())!, title)
      assert.deepEqual(await popup.locator('.approval-changes code').allTextContents(), changes)
      // What is in a file is read when it's opened
      for (const file of await popup.locator('.approval-changes details').all()) { await file.locator('summary').click(); await file.locator('del, ins').first().waitFor() }
      if (what === 'release') assert.deepEqual([await popup.locator('.approval-changes del').first().textContent(), await popup.locator('.approval-changes ins').first().textContent()].map(text => text!.trim()), ['- a', '+ b'])
      if (what === 'program') assert.match((await popup.locator('main').textContent())!, /state: 1.*state: 2/su)
      await popup.click(yes)
      await answerOf(what)
    }
    await shows('release', /^Publish on main\?$/u, ['a.js', 'b.js', 'index.html'])
    await shows('program', /^Change the program of notes\?$/u, ['Program'])
    await shows('signers', /^Change who signs for this log\?$/u, [])
    assert.equal(await answerOf('signers'), true)
    await shows('need', /^Change who has to agree to changes\?$/u, [])

    const other = await ask('open2', 1)
    await answerOf('open2')
    const one = await ask('route')
    await one.click(yes)
    await other.waitForSelector(yes)
    assert.match((await other.locator('main').textContent())!, /Approved already by/u)
    await other.click(yes)
    await answerOf('route')

    await tab.click('#later')
    const [treeRoot, later] = await answerOf('later') as [string, unknown]
    // `need` counts the rules at the branch: the one the window is asked by, and with two to approve one more for each passkey, which asks for another than it
    assert.deepEqual(later, { release: treeRoot, route: 'other', need: 3, signs: true })
    assert.deepEqual(problems, [])
    console.log(`${name} ${browser.version()}: a log in a Worker, approved in windows ok${published === undefined ? '' : ', from the package'}`)
  } catch (error) {
    for (const p of browser.contexts().flatMap(c => c.pages())) console.error(p.url(), await p.locator('body').innerText().catch(String))
    throw error
  } finally { await browser.close() }
}

let failed = false
for (const name of wanted) for (const part of published === undefined ? [run, runLog] : [runLog]) await part(name).catch((error: unknown) => { failed = true; console.error(`${name}: FAILED`, error) })
for (const server of [pages, windows, framed, logs]) server.close()
if (failed) process.exitCode = 1
