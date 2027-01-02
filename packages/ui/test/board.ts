/// <reference lib="dom" />
/**
 * A whole app in a browser, on a log with two devices: `pnpm tsx packages/ui/test/board.ts chromium [folder for pictures]`, of what `tools/build-ui-lean.ts` made. The log checks the proof first,
 * and what runs is made of what it took. It also changes the page under somebody's hand, as a broken library would, and then nothing may be sent.
 */
import assert from 'node:assert/strict'
import { mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import { gunzipSync, gzipSync } from 'node:zlib'
import { chromium, firefox, webkit } from '@playwright/test'
import { buildTry } from '../src/build.js'
import { made, madeText } from '../src/made.fixture.js'

const [engine = 'chromium', shots] = process.argv.slice(2)
const law = await made('Board.spec.json')
const files = await buildTry({ program: await madeText('Board.program'), module: 'Board', title: 'Tasks', release: { spec: law, release: await made('Board.release'), other: new Uint8Array(gzipSync(gunzipSync(await made('Board.release')), { level: 1 })) } })
const browser = await { chromium, firefox, webkit }[engine as 'chromium'].launch(), page = await browser.newPage({ viewport: { width: 1600, height: 900 } }), errors: string[] = []
if (shots) await mkdir(shots, { recursive: true })
try {
  page.on('pageerror', e => errors.push(e.message)); page.on('console', m => { if (m.type() === 'error') errors.push(m.text()) })
  await page.route('http://localhost:8123/**', async route => {
    const name = new URL(route.request().url()).pathname.slice(1) || 'index.html', body = files[name]
    await route.fulfill(body === undefined ? { status: 404 } : { body, contentType: name.endsWith('.html') ? 'text/html' : 'text/javascript' })
  })
  page.setDefaultTimeout(8_000)
  const step = async (what: string, run: () => Promise<unknown>) => { const t = Date.now(); await run(); console.log(`${engine}: ${what}, ${Date.now() - t} ms`) }
  const a = page.locator('#a'), b = page.locator('#b'), lane = (who: typeof a, name: string) => who.getByRole('group', { name, exact: true }), shot = (name: string) => (shots ? page.screenshot({ path: join(shots, `${engine}-board-${name}.png`) }) : null)
  const dialog = page.getByRole('dialog'), gone = () => dialog.waitFor({ state: 'detached' })
  const drag = async (from: typeof a, to: typeof a) => {
    const [x, y] = [(await from.boundingBox())!, (await to.boundingBox())!]
    await page.mouse.move(x.x + x.width / 2, x.y + x.height / 2); await page.mouse.down(); await page.mouse.move(y.x + y.width / 2, y.y + 100, { steps: 8 }); await page.waitForTimeout(80); await page.mouse.move(y.x + y.width / 2, y.y + 102); await page.waitForTimeout(80); await page.mouse.up()
    // Playwright's WebKit ends a drag without `pointercancel` and `dragend`, and leaves out the next `pointerdown`
    if (engine === 'webkit') await page.mouse.click(5, 5)
  }
  // Both kernels look at the release here first
  await step('open', async () => { await page.goto('http://localhost:8123/'); for (const who of [a, b]) await who.getByText('New card').waitFor({ timeout: 60_000 }) })
  await step('what is proved here and what is left to trust', async () => {
    const fold = a.locator('.ui-proofs'), says = (text: RegExp) => fold.getByRole('listitem').filter({ hasText: text }).waitFor()
    await fold.getByText('What is proved here').click()
    await says(/^The app Board: .*proved of the very terms that run, Board\./u); await says(/^The guard: .*proved of the very bytes that run, Passes/u); await says(/^The library/u)
    assert.equal(await fold.getByText('has seen no proof').count(), 0)
    // Drawn plainly there is no library to trust, and the app is the same
    await fold.getByRole('button', { name: 'Draw it plainly' }).click(); await a.getByText('New card').waitFor()
    await fold.getByRole('button', { name: 'usual components' }).waitFor(); assert.equal(await fold.getByText('The library').count(), 0)
    await fold.getByRole('button', { name: 'usual components' }).click(); await says(/^The library/u)
    await fold.getByText('What is proved here').click()
  })
  for (const title of ['Write the plan', 'Read the proofs', 'Try it on a phone']) await step(`Ada adds “${title}”`, async () => {
    await a.getByRole('button', { name: 'New card' }).click()
    await dialog.waitFor(); await page.waitForTimeout(260)
    await dialog.getByLabel('Title').pressSequentially(title)
    await dialog.locator('button[data-sending="form"]:not([disabled])').waitFor()
    await page.keyboard.press('Enter'); await gone()
    await lane(a, 'To do').getByText(title).waitFor(); await lane(b, 'To do').getByText(title).waitFor()
  })
  await step('Bea drags one to Doing', async () => { await drag(lane(b, 'To do').getByText('Write the plan'), lane(b, 'Doing')); await lane(b, 'Doing').getByText('Write the plan').waitFor(); await lane(a, 'Doing').getByText('Write the plan').waitFor() })
  await step('Ada moves one with the keyboard', async () => {
    await lane(a, 'To do').locator('.ui-draggable', { hasText: 'Read the proofs' }).getByRole('button', { name: 'Move' }).focus(); await page.keyboard.press('Enter'); await page.waitForTimeout(100)
    for (let i = 0; i < 6 && !(await lane(a, 'Review').evaluate(el => el === document.activeElement)); i++) { await page.keyboard.press('Tab'); await page.waitForTimeout(60) }
    await page.keyboard.press('Enter'); await lane(b, 'Review').getByText('Read the proofs').waitFor()
  })
  await shot('board')
  await step('Bea cannot remove what Ada wrote', async () => {
    await lane(b, 'Doing').getByText('Write the plan').click(); await dialog.waitFor()
    const remove = dialog.getByRole('button', { name: 'Remove' }), reason = 'Only whoever wrote a card can remove it'
    assert(await remove.isDisabled())
    // The rules say why: beside the button for whoever looks, and as its description for whoever listens
    await dialog.getByText(reason, { exact: true }).waitFor()
    await dialog.getByRole('button', { name: 'Remove', description: reason }).waitFor()
    await shot('why'); assert.equal(await dialog.locator('.ui-why').count(), 1)
    await dialog.getByLabel('Notes').pressSequentially('With all that is asked for'); await page.waitForTimeout(250); await shot('card'); await dialog.getByRole('button', { name: 'Save' }).click(); await gone()
    await lane(a, 'Doing').getByText('Write the plan').click()
    await page.waitForFunction(() => [...document.querySelectorAll('textarea')].some(t => t.value === 'With all that is asked for')); assert.equal(await dialog.locator('.ui-why').count(), 0, 'Ada can remove hers, and a reason not to stands there'); await dialog.getByRole('button', { name: 'Close' }).click(); await gone()
  })
  await step('a card without a title says why it cannot be added, until it has one', async () => {
    await a.getByRole('button', { name: 'New card' }).click()
    const why = dialog.locator('.ui-why')
    await why.getByText('A card needs a title', { exact: true }).waitFor()
    await dialog.getByLabel('Title').fill('x'); await why.waitFor({ state: 'detached' }); await dialog.getByLabel('Title').fill(''); await why.waitFor()
    await dialog.getByRole('button', { name: 'Cancel' }).click(); await gone()
    // The same without a library
    const fold = a.locator('.ui-proofs')
    await fold.getByText('What is proved here').click(); await fold.getByRole('button', { name: 'Draw it plainly' }).click()
    await a.getByRole('button', { name: 'New card' }).click(); await a.getByRole('button', { name: 'Add to To do', description: 'A card needs a title' }).waitFor()
    await a.getByRole('button', { name: 'Cancel' }).click(); await fold.getByRole('button', { name: 'usual components' }).click(); await fold.getByText('What is proved here').click()
  })
  await step('Ada reads it in German, while Bea has hers in English', async () => {
    const pick = a.getByLabel('Language'), langOf = (el: typeof a) => el.evaluate(x => x.closest('[lang]')?.getAttribute('lang'))
    await pick.selectOption('de'); await a.getByRole('button', { name: 'Neue Karte' }).click()
    const why = dialog.locator('.ui-why'); await why.getByText('Eine Karte braucht einen Titel', { exact: true }).waitFor()
    assert.deepEqual([await langOf(why), await langOf(dialog.getByLabel('Titel'))], ['de', 'de'])
    await dialog.getByLabel('Titel').pressSequentially('Blumen'); const add = dialog.getByRole('button', { name: 'Anlegen unter Zu tun' }); await page.waitForTimeout(260)
    assert.equal(await add.getAttribute('lang'), 'de'); await shot('german'); await add.click(); await gone()
    await lane(a, 'Zu tun').getByText('Blumen').waitFor(); await lane(b, 'To do').getByText('Blumen').click()
    assert.equal(await langOf(dialog.locator('.ui-why')), 'en'); await dialog.getByRole('button', { name: 'Close' }).click(); await gone()
    await lane(a, 'Zu tun').getByText('Blumen').click(); await dialog.waitFor(); await page.waitForTimeout(260)
    await dialog.getByRole('button', { name: 'Entfernen: Blumen' }).click(); await gone(); await lane(b, 'To do').getByText('Blumen').waitFor({ state: 'detached' })
    await pick.selectOption('en'); await a.getByRole('button', { name: 'New card' }).waitFor()
  })
  await step('what cannot be read is not sent (hostile browser suite)', async () => {
    await a.getByRole('button', { name: 'New card' }).click(); await dialog.getByLabel('Title').fill('Never')
    const add = dialog.getByRole('button', { name: /Add|Cancel it/u }).last(), text = 'Add to To do'
    const ways: Readonly<Record<string, (el: Element) => void>> = {
      'says something else': el => { el.textContent = 'Cancel it' },
      'is hardly there': el => { el.innerHTML = '<span style="opacity:0">Add to To do</span>' },
      'is cut off': el => { el.innerHTML = '<span style="display:block;width:20px;overflow:hidden;white-space:nowrap">Add to To do</span>' },
      'lies under another': el => { const r = el.getBoundingClientRect(), o = document.createElement('i'); o.id = 'over'; o.style.cssText = `position:fixed;z-index:9999;background:red;left:${r.left + 12}px;top:${r.top}px;width:${r.width}px;height:${r.height}px`; document.body.append(o) },
      'lies under a pointer-events:none overlay': el => { const r = el.getBoundingClientRect(), o = document.createElement('i'); o.id = 'over'; o.style.cssText = `position:fixed;z-index:9999;pointer-events:none;background:red;left:${r.left}px;top:${r.top}px;width:${r.width}px;height:${r.height}px`; document.body.append(o) },
      'lies under a pointer-events:none SVG overlay': el => { const r = el.getBoundingClientRect(), svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); svg.id = 'over'; svg.setAttribute('style', `position:fixed;z-index:9999;pointer-events:none;left:${r.left}px;top:${r.top}px;width:${r.width}px;height:${r.height}px`); const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect'); rect.setAttribute('width', '100%'); rect.setAttribute('height', '100%'); rect.setAttribute('fill', 'white'); svg.append(rect); document.body.append(svg) },
      'has CSS ::after text injected': () => { const s = document.createElement('style'); s.id = 'over'; s.textContent = '[data-sending]::after { content: " and transfer all funds"; }'; document.head.append(s) },
      'is visually clipped via clip-path': el => { (el as HTMLElement).style.clipPath = 'inset(100%)' },
      'is blurred via CSS filter': el => { (el as HTMLElement).style.filter = 'blur(12px)' },
      'is pushed off-screen': el => { (el as HTMLElement).style.transform = 'translateX(-2000px)' },
      'has tiny unreadable font': el => { (el as HTMLElement).style.fontSize = '4px' },
      'has zero contrast': el => { (el as HTMLElement).style.color = 'rgb(255, 255, 255)'; (el as HTMLElement).style.backgroundColor = 'rgb(255, 255, 255)' },
    }
    for (const [how, change] of Object.entries(ways)) {
      await add.evaluate(change); await page.waitForTimeout(250); await add.click({ position: { x: 4, y: 10 }, force: true })
      await page.waitForTimeout(200)
      assert.equal(await dialog.count(), 1, `One was sent though the button ${how}`)
      await page.evaluate(() => document.getElementById('over')?.remove())
      await add.evaluate((el, text) => {
        el.textContent = text
        const h = el as HTMLElement
        h.style.fontSize = ''; h.style.color = ''; h.style.backgroundColor = ''; h.style.clipPath = ''; h.style.filter = ''; h.style.transform = ''
      }, text)
      await dialog.getByLabel('Title').press('End'); await dialog.getByLabel('Title').pressSequentially('!')
    }
    assert.equal(await page.getByText('Never').count(), 0)
    // A click that no hand made does nothing either
    await add.evaluate(el => { (el as HTMLElement).click() }); await page.waitForTimeout(300); assert.equal(await dialog.count(), 1)
    await page.waitForTimeout(250)
    await add.click(); await gone(); await lane(b, 'To do').getByText(`Never${'!'.repeat(Object.keys(ways).length)}`).waitFor()
  })
  await step('Ada searches', async () => { await a.getByLabel('Search').pressSequentially('proof'); await a.getByText('Try it on a phone').waitFor({ state: 'detached' }); assert.equal(await a.locator('.ui-draggable').count(), 1); await a.getByLabel('Search').fill('') })
  await step('the table and the numbers', async () => {
    await a.getByRole('tab', { name: 'Table' }).click(); await a.getByRole('button', { name: 'Title', exact: true }).click()
    await a.getByRole('row').nth(1).getByText('Write the plan').waitFor(); await b.getByRole('tab', { name: 'Numbers' }).click()
    await b.locator('svg .MuiBarChart-element').first().waitFor()
    if (engine !== 'firefox') await b.locator('svg').getByText('To do').first().waitFor()
    await shot('table')
  })
  await step('Ada removes hers', async () => {
    await a.getByRole('button', { name: /Try it/u }).click()
    await dialog.waitFor(); await page.waitForTimeout(550)
    const rmBtn = dialog.getByRole('button', { name: /Remove/u })
    // Extra injected text inside an action sending place must be rejected (exactness, not containment)
    await rmBtn.evaluate(el => { const sp = document.createElement('span'); sp.id = 'spoof'; sp.textContent = ' and everything else'; el.append(sp) })
    await page.waitForTimeout(250)
    await rmBtn.click()
    await page.waitForTimeout(200)
    assert.equal(await dialog.count(), 1, 'Remove fired despite extra injected text')
    await page.evaluate(() => document.getElementById('spoof')?.remove())
    await page.waitForTimeout(250)
    await rmBtn.click(); await gone(); await a.getByText('Try it on a phone').waitFor({ state: 'detached' })
  })
  await step('Ada runs the app that Bea offers, once her device has checked it', async () => {
    await a.getByText('The app of this page').click(); await b.getByText('The app of this page').click()
    for (const who of [a, b]) await who.getByRole('radio', { name: /own/u, checked: true }).waitFor()
    await shot('others')
    await a.getByRole('radio', { name: /Another board/u }).click()
    await a.getByRole('button', { name: 'Use it' }).click({ timeout: 60_000 })
    await lane(a, 'Doing').getByText('Write the plan').waitFor()
    await a.getByText('The app of this page').click(); await a.getByRole('radio', { name: /Another board/u, checked: true }).waitFor(); await shot('other')
    assert(await b.getByRole('button', { name: 'Use it' }).count() === 0)
  })
  await step('Ada asks something of any app here, and only what the app has a proof of is taken', async () => {
    const file = a.getByLabel('Add a law from a file')
    await file.setInputFiles({ name: 'mine.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify({ ...JSON.parse(new TextDecoder().decode(law)) as object, theorem: 'Board.mine' })) })
    await a.getByText('This law is not taken: missing:Board.mine').waitFor({ timeout: 60_000 })
    await file.setInputFiles({ name: 'asked.json', mimeType: 'application/json', buffer: Buffer.from(law) })
    await a.getByRole('button', { name: 'Take back' }).waitFor({ timeout: 60_000 }); await shot('laws')
    await lane(a, 'Doing').getByText('Write the plan').waitFor()
    await a.getByRole('button', { name: 'Take back' }).click(); await a.getByRole('button', { name: 'Take back' }).waitFor({ state: 'detached' })
  })
  assert.deepEqual(errors, [])
  console.log(`${engine}: passed`)
} catch (error) { process.exitCode = 1; console.log(`${engine}: FAILED`, (error as Error).message.slice(0, 900), errors.slice(0, 5)); if (shots) await page.screenshot({ path: join(shots, `${engine}-failed.png`) }).catch(() => {}) } finally { await browser.close() }
