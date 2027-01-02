// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { chromium, firefox, webkit, type CDPSession, type Page } from '@playwright/test'
import { build } from 'esbuild'

/**
 * A second way in through the approval window, and back in (docs/APPROVALS.md), as a person goes through it, asked by a page on another origin. In Chromium virtual
 * authenticators hold the passkeys, one for each device. Firefox and WebKit have none a test can use, so there devices and passkeys are made up.
 */
const engines = { chromium, firefox, webkit }, wanted = (process.env.CHRONOLOG_BROWSERS ?? 'chromium,firefox,webkit').split(',') as (keyof typeof engines)[]
const [page, approval] = await Promise.all(['ways-page', 'ways-window'].map(async name => (await build({ write: false, bundle: true, platform: 'browser', format: 'esm', target: 'es2022', external: ['module', 'node:*', 'binaryen'], entryPoints: [`test/approval-window/${name}.ts`] })).outputFiles[0]!.text)) as [string, string]
const serve = async (script: string, body: string, headers: Record<string, string>): Promise<Server> => {
  const server = createServer((request, response) => {
    const code = request.url === '/code.js'
    response.writeHead(200, { 'Cache-Control': 'no-store', 'Content-Type': code ? 'text/javascript' : 'text/html; charset=utf-8', ...(code ? {} : headers) })
    response.end(code ? script : `<!doctype html><html lang="en"><meta charset="utf-8"><title>t</title><link rel="icon" href="data:,">${body}<script type="module" src="/code.js"></script>`)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return server
}
const pages = await serve(page, '', {}), windows = await serve(approval, '<main></main>', { 'Content-Security-Policy': "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; img-src data:; frame-ancestors 'none'" })
const at = (server: Server, host: string) => `http://${host}:${(server.address() as AddressInfo).port}/`

/** Devices that keep passkeys, for a browser where a test has none: `sessionStorage.device` is the one in hand, `synced` what it says of its copies. */
function madeUp(): void {
  interface Made { readonly id: number; readonly device: string; readonly synced: boolean }
  const all = () => JSON.parse(sessionStorage.getItem('made') ?? '[]') as Made[], device = () => sessionStorage.getItem('device') ?? '1'
  const answer = ({ id, synced }: Made) => {
    const authenticatorData = new Uint8Array(37)
    authenticatorData[32] = synced ? 0x1d : 0x05
    return { rawId: Uint8Array.of(id, 0, 0).buffer, id: btoa(String.fromCharCode(id, 0, 0)), type: 'public-key', response: { clientDataJSON: new ArrayBuffer(1), authenticatorData: authenticatorData.buffer, signature: new ArrayBuffer(1), userHandle: null, getTransports: () => ['internal'] },
      getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: new Uint8Array(32).fill(id).buffer } } }) }
  }
  const names = (list: readonly PublicKeyCredentialDescriptor[] | undefined, { id }: Made) => list?.some(c => new Uint8Array(c.id as ArrayBuffer)[0] === id)
  Object.defineProperty(globalThis, 'PublicKeyCredential', { configurable: true, value: function PublicKeyCredential() { /* only that there is one */ } })
  Object.defineProperty(navigator, 'credentials', { configurable: true, value: {
    create: async ({ publicKey }: { publicKey: PublicKeyCredentialCreationOptions }) => {
      if (all().some(m => m.device === device() && names(publicKey.excludeCredentials, m))) throw new DOMException('there', 'InvalidStateError')
      const made = { id: all().length + 1, device: device(), synced: sessionStorage.getItem('synced') !== null }
      sessionStorage.setItem('made', JSON.stringify([...all(), made]))
      return answer(made)
    },
    get: async ({ publicKey }: { publicKey: PublicKeyCredentialRequestOptions }) => {
      const found = all().find(m => m.device === device() && (publicKey.allowCredentials === undefined || names(publicKey.allowCredentials, m)))
      if (found === undefined) throw new DOMException('none', 'NotAllowedError')
      return answer(found)
    },
  } })
}

async function run(name: keyof typeof engines): Promise<void> {
  const browser = await engines[name].launch({ headless: true }), problems: string[] = []
  try {
    const context = await browser.newContext()
    // What tsx puts around a function's name isn't in a browser
    await context.addInitScript({ content: 'globalThis.__name = value => value' })
    if (name !== 'chromium') await context.addInitScript(madeUp)
    // The window would close itself, and its passkeys with it
    await context.addInitScript(() => { window.close = () => { /* the test keeps it */ } })
    const tab = await context.newPage()
    context.on('page', p => { p.on('pageerror', error => { problems.push(String(error)) }); p.on('console', message => { if (message.type() === 'error') problems.push(message.text()) }) })
    await tab.goto(`${at(pages, '127.0.0.1')}?window=${encodeURIComponent(at(windows, 'localhost'))}`)

    let popup!: Page, cdp: CDPSession | undefined
    const devices: string[] = []
    /** Take another device in hand, with no passkey on it yet. */
    const device = async (synced = false): Promise<void> => {
      if (cdp === undefined) return popup.evaluate(([n, synced]) => { sessionStorage.setItem('device', n!); if (synced === '') sessionStorage.removeItem('synced'); else sessionStorage.setItem('synced', '1') }, [String(devices.push('made up')), synced ? '1' : ''])
      for (const authenticatorId of devices) await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true }).then(() => cdp!.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false }))
      const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: devices.length === 0 ? 'internal' : 'usb', hasResidentKey: true, hasUserVerification: true, hasPrf: true, isUserVerified: true, automaticPresenceSimulation: true, defaultBackupEligibility: synced, defaultBackupState: synced } })
      devices.push(authenticatorId)
    }
    const back = async (n: number): Promise<void> => {
      if (cdp === undefined) return popup.evaluate(n => { sessionStorage.setItem('device', n) }, String(n + 1))
      for (const [i, authenticatorId] of devices.entries()) await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: i === n })
    }
    const ask = async (what: string): Promise<void> => {
      if (popup !== undefined as unknown) { await Promise.all([popup.waitForEvent('load'), tab.click(`#${what}`)]); return }
      [popup] = await Promise.all([tab.waitForEvent('popup'), tab.click(`#${what}`)])
      if (name === 'chromium') { cdp = await context.newCDPSession(popup); await cdp.send('WebAuthn.enable') }
    }
    type Answer = { readonly answer?: { readonly first: unknown; readonly parts: readonly unknown[] | null }; readonly code?: string }
    const answerOf = async (what: string) => (await tab.waitForFunction(name => (window as unknown as { answers: Record<string, unknown> }).answers[name], what, { timeout: 20_000 })).jsonValue() as Promise<Answer>
    /** The screen with this heading, where whoever reads by ear stands now. */
    const on = async (heading: string | RegExp): Promise<void> => {
      await popup.getByRole('heading', { level: 1, name: heading }).first().waitFor({ timeout: 10_000 })
      assert.equal(await popup.evaluate(() => document.activeElement?.tagName), 'H1', `nobody is taken to ${String(heading)}`)
    }
    const press = (button: string): Promise<void> => popup.getByRole('button', { name: button, exact: true }).click()
    const main = async (): Promise<string> => (await popup.locator('main').textContent())!
    const status = (says: string | RegExp): Promise<void> => popup.getByRole('status').filter({ hasText: says }).waitFor({ timeout: 10_000 })

    await ask('key')
    await device()
    await press('Make a passkey for it')
    const passkey = (await answerOf('key')).answer as unknown as string
    assert.match(passkey, /^[0-9a-f]{64}$/u)

    // What they came for, then the offer: this passkey is on one device alone, and the window says so
    await ask('offer')
    await on('Pay 5?')
    await press('Pay 5')
    await on('If you lose this passkey, you lose what is here')
    assert.match(await main(), /on one device alone.*Add a second way in now.*A second passkey.*A recovery code/su)
    assert.equal(await popup.getByRole('button', { name: 'Make a second passkey' }).isDisabled(), true, 'a click meant for the screen before must not count here')
    await press('Make a second passkey')
    await on('Make a second passkey')
    await press('Make the passkey')
    await status(/a passkey for this already/u)
    await device(true)
    await press('Make the passkey')
    await on('Now use the new passkey once')
    await press('Use the new passkey')
    await on('Add another way in as well?')
    assert.match(await main(), /Your second passkey works/u)
    await tab.evaluate(() => { (window as unknown as { meddle: () => void }).meddle() })
    await press('Write down a recovery code')
    await on('Write down this recovery code')
    const groups = await popup.locator('.approval-code li').allTextContents(), code = groups.join(' ')
    assert.match(code, /^(?:[ACDEFGHJKMNPQRTVWXY34679]{4} ){7}[ACDEFGHJKMNPQRTVWXY34679]{4}$/u)
    assert.equal(await popup.locator('.approval-code li').first().getByRole('img').getAttribute('aria-label'), [...groups[0]!].join(', '))
    await press('I wrote it down')
    await on('Type the code from your paper')
    assert.equal((await main()).includes(groups[0]!), false)
    const field = popup.getByLabel('Recovery code')
    assert.deepEqual([await field.getAttribute('spellcheck'), await field.getAttribute('autocomplete')], ['false', 'off'])
    await field.fill(groups.slice(1).join(' '))
    await press('Go on')
    await status('The code has 32 characters, and this has 28.')
    assert.deepEqual([await field.getAttribute('aria-invalid'), await popup.evaluate(() => document.activeElement?.id)], ['true', 'approval-field'])
    await field.fill([...groups.slice(1), groups[0]!].join(' '))
    await press('Go on')
    await status(/Compare each character/u)
    await field.fill(code.toLowerCase())
    await field.press('Enter')
    await on('Change the account?')
    assert.match(await main(), /New passkey, made here.*New recovery code, made here.*Add a second way into this log\?.*This counts from .* any of your passkeys can stop this/su)
    assert.doesNotMatch(await main(), /never seen it/u)
    await press('Add it')
    const { answer: added } = await answerOf('offer') as unknown as { answer: { first: unknown; parts: readonly [{ made: string[]; signers: string[]; held: string[] }, readonly { by: string; along: string[]; askedFrom: string; says: string }[]] } }
    const [account, [step]] = added.parts, [second, paper] = account.made as [string, string]
    assert.deepEqual([added.first, account.held, account.signers], ['paid', [passkey, null], [passkey, second, paper]])
    assert.deepEqual([step!.by, [...step!.along].sort(), step!.askedFrom], [passkey, [second, paper].sort(), new URL(tab.url()).origin])
    for (const id of [passkey, second, paper]) assert.ok(step!.says.includes(id))

    // Not now, and a window that is closed: what they came for was approved all the same
    await back(0)
    await ask('offer')
    await press('Pay 5')
    await press('Not now')
    assert.deepEqual(await answerOf('offer'), { answer: { first: 'paid', parts: null } })
    await ask('broken')
    await press('Pay 5')
    await press('Write down a recovery code')
    await press('I wrote it down')
    await press('Show it again')
    await field.or(popup.locator('.approval-code')).first().waitFor()
    await popup.goto('about:blank')
    assert.deepEqual(await answerOf('broken'), { answer: { first: 'paid', parts: null } })
    await ask('add')
    await press('Not now')
    assert.deepEqual(await answerOf('add'), { code: 'declined' })

    // A passkey with copies is asked about less strongly
    await back(1)
    await ask('add')
    await on('Add a second way in?')
    await press('Use my passkey')
    await on('If you lose this passkey, you lose what is here')
    assert.match(await main(), /Your password manager keeps a copy/u)
    assert.equal(await popup.locator('.approval-warning').count(), 0)
    await press('Not now')
    assert.deepEqual(await answerOf('add'), { code: 'declined' })

    // Back in with the paper alone, on a new device: a date, and who can stop it
    await ask('recover')
    await on('Get back in with your recovery code')
    await device()
    await field.fill(code)
    await press('Go on')
    await on('Make a new passkey')
    await press('Make a new passkey')
    await on('Make a new passkey')
    await press('Make the passkey')
    await on('Now use the new passkey once')
    await press('Use the new passkey')
    await on('Change the account?')
    const year = new Date(Date.now() + 7 * 86_400_000).toLocaleString('en-GB', { dateStyle: 'full' })
    assert.ok((await main()).includes(`The new passkey counts from ${year}`), await main())
    assert.match(await main(), /Until then any of your passkeys can stop this\./u)
    await press('Begin the recovery')
    const recovered = (await answerOf('recover')).answer!.parts![0] as { held: string[]; made: string[]; signers: string[] }
    assert.deepEqual([recovered.held, recovered.signers], [[null, paper], [paper, recovered.made[0]]])
    assert.ok(![passkey, second].includes(recovered.made[0]!))

    // Any passkey that is there stops it
    await back(1)
    await ask('stop')
    await on('Stop a recovery?')
    await press('Use my passkey')
    await on('Stop the change of this account?')
    assert.match(await main(), /somebody has your recovery code/u)
    await press('Stop it')
    assert.deepEqual(((await answerOf('stop')).answer!.parts![0] as { signers: string[] }).signers, [second])

    // With one that they still have it holds at once
    await ask('recover')
    await field.fill(code)
    await press('Go on')
    await press('Use a passkey that I still have')
    await popup.getByText('the new one counts at once').waitFor()
    await press('Don\'t')
    assert.deepEqual(await answerOf('recover'), { code: 'declined' })

    // A page that slips a key of its own in among those that are there
    await back(0)
    await ask('stranger')
    await press('Use my passkey')
    await press('Write down a recovery code')
    const other = (await popup.locator('.approval-code li').allTextContents()).join('')
    await press('I wrote it down')
    await field.fill(code)
    await press('Go on')
    await status(/another code than the one that was shown/u)
    await field.fill(other)
    await press('Go on')
    await press('Go on')
    await on('Change the account?')
    assert.match(await main(), new RegExp(`passkey ${'e'.repeat(64)} counts already\\. This window has never seen it`, 'u'))
    await press('Don\'t')
    assert.deepEqual(await answerOf('stranger'), { code: 'declined' })
    for (const what of ['key2', 'noway', 'nofirst']) {
      await ask(what)
      assert.deepEqual(await answerOf(what), { code: 'unknown' }, what)
      assert.equal(await popup.getByRole('button').count(), 0)
    }

    // Nothing of any code went to the page or stays at the window's address
    const heard = (await tab.evaluate(() => (window as unknown as { heard: string[] }).heard)).join('\n'), kept = await popup.evaluate(() => JSON.stringify({ ...localStorage }))
    for (const said of [code.replaceAll(' ', ''), other]) for (let i = 0; i + 8 <= said.length; i += 4) for (const place of [heard, kept]) assert.ok(!place.replaceAll(' ', '').toUpperCase().includes(said.slice(i, i + 8)), 'a code left the window')
    assert.ok(heard.includes(paper) && kept.includes(paper))
    assert.deepEqual(problems, [])
    console.log(`${name} ${browser.version()}: a second way in, back in, and stopped ok${name === 'chromium' ? ', with passkeys' : ', the passkeys made up'}`)
  } catch (error) {
    console.error(problems.join('\n'))
    for (const p of browser.contexts().flatMap(c => c.pages())) console.error(p.url(), await p.locator('body').innerText().catch(String))
    throw error
  } finally { await browser.close() }
}

let failed = false
for (const name of wanted) await run(name).catch((error: unknown) => { failed = true; console.error(`${name}: FAILED`, error) })
for (const server of [pages, windows]) server.close()
if (failed) process.exitCode = 1
