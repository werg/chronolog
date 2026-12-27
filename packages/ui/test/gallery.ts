/// <reference lib="dom" />
/**
 * Nearly every element of the libraries in a browser (`lean/Gallery.lean`): `pnpm tsx packages/ui/test/gallery.ts chromium [folder for pictures]`, after `ui take Gallery`. Each gesture there sends
 * something. So the element says what somebody did as the table has it, the app's screen allows it, and the words that Lean says stood there could be read at that moment, or it would not come to be heard.
 */
import assert from 'node:assert/strict'
import { mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium, firefox, webkit, type Locator, type Page } from '@playwright/test'
import { makeApp } from '../src/app.js'
import { buildTry } from '../src/build.js'
import { madeText } from '../src/made.fixture.js'

const [engine = 'chromium', shots] = process.argv.slice(2)
const program = await madeText('Gallery.program'), PICTURE = 'iVBORw0KGgoAAAANSUhEUgAAAAwAAAAMCAIAAADZF8uwAAAAE0lEQVR4nGM4oaFBEDGMKhqMigD4tJ2BxR6lwQAAAABJRU5ErkJggg=='
const files = await buildTry({ program, module: 'Gallery', title: 'Gallery',
  over: { module: fileURLToPath(new URL('./gallery-world.ts', import.meta.url)), files: { rules: new TextEncoder().encode(makeApp(program, 'Gallery').reducer!), picture: new Uint8Array(Buffer.from(PICTURE, 'base64')) } } })
const browser = await { chromium, firefox, webkit }[engine as 'chromium'].launch()
const page = await browser.newPage({ viewport: { width: 1000, height: 900 } })
const errors: string[] = []
const failed: string[] = []
let soon = false
if (shots) await mkdir(shots, { recursive: true })
const a = page.locator('#a'), press = (name: string, role: Parameters<Page['getByRole']>[0] = 'button') => () => a.getByRole(role, { name, exact: true }).click()
const field = (name: string) => a.getByLabel(name, { exact: true })
async function drag(from: Locator, to: Locator) {
  await from.scrollIntoViewIfNeeded()
  const x = (await from.boundingBox())!, y = (await to.boundingBox())!
  await page.mouse.move(x.x + 20, x.y + x.height / 2); await page.mouse.down(); await page.mouse.move(y.x + 60, y.y + 60, { steps: 8 }); await page.waitForTimeout(80); await page.mouse.move(y.x + 62, y.y + 60); await page.waitForTimeout(80); await page.mouse.up()
  if (engine === 'webkit') await page.mouse.click(5, 5)
}
/** What somebody does across all four sending places (action, direct input, drag, and Top-Layer Guard sheet). */
const TRIES: readonly (readonly [heard: string, did: () => Promise<unknown>])[] = [
  ['Button: one', press('One')], ['Button: two', () => a.locator('button', { hasText: 'Two' }).click()], ['IconButton: pressed', press('Refresh')], ['Fab: pressed', press('Float')], ['Chip: pressed', press('Chip')],
  ['CardActionArea: pressed', press('A card to press')],
  // This letter comes without a key, right after a click that sent something: a press of its own
  ['TextField: Ü', () => field('Name').pressSequentially('Ü')], ['TextField: Ünal', async () => { await field('Name').press('End'); await field('Name').pressSequentially('nal') }], ['Long: one two', async () => { await field('Long').pressSequentially('one'); await field('Long').press('Enter'); await field('Long').pressSequentially('two') }],
  ['Day: 2027-01-02', async () => { await field('Day').focus(); if (engine === 'webkit') { await page.keyboard.type('01'); await page.keyboard.press('ArrowRight'); await page.keyboard.type('02'); await page.keyboard.press('ArrowRight'); await page.keyboard.type('2027') } else { await page.keyboard.type('01022027') } }], ['Secret: abc', () => field('Secret').pressSequentially('abc')],
  ['Editor: # Start of it', async () => { await a.locator('.cm-content').click(); await page.keyboard.press('Control+End'); await page.keyboard.type(' of it') }],
  ['Tabs: b', press('Banana', 'tab')], ['Select: c', async () => { await a.getByRole('combobox', { name: 'Fruit' }).click(); await page.waitForTimeout(300); await page.getByRole('option', { name: 'Cherry' }).click() }],
  ['Search: b', async () => { await a.getByRole('combobox', { name: 'Find' }).pressSequentially('nan'); await page.getByText('Banana', { exact: true }).last().click() }],
  ['RadioGroup: b', () => a.getByText('Take Banana').click()], ['ToggleButtonGroup: c', press('Only Cherry')], ['Checkbox: yes', () => a.getByText('Agreed').click()], ['Switch: yes', () => a.getByText('Awake').click()],
  ['Rating: 4', () => a.locator('.MuiRating-root label').nth(3).click()], ['Slider: 31', async () => { await a.getByRole('slider', { name: 'Volume' }).focus(); await page.keyboard.press('ArrowRight') }],
  ['DragArea: it onto right', () => drag(a.locator('.ui-draggable'), a.getByRole('group', { name: 'Right' }))],
  ['Form: Main Street 1', async () => { await field('Street').pressSequentially('Main Street 1'); await a.getByText('By post').click(); await press('Keep it')() }],
  ['Sheet: confirmed', async () => {
    const from = Date.now(), sheet = page.locator('dialog.ui-guard-sheet[open]'), yes = sheet.getByRole('button', { name: 'Confirm sheet', exact: true })
    await press('Confirm sheet')(); await yes.click()
    // Nobody reads it in 200 ms, so a click by then does nothing. A slow computer may be later than that, and then this shows nothing
    if (Date.now() - from < 200) { soon = true; assert.equal(await sheet.count(), 1, 'a click right after the sheet opened counted') }
    if (await sheet.count() > 0) { await page.waitForTimeout(260); if (await sheet.count() > 0) await yes.click() }
    await sheet.waitFor({ state: 'detached' })
  }],
]
try {
  page.on('pageerror', e => errors.push(e.message)); page.on('console', m => { if ((m.type() === 'error' || m.type() === 'warning') && !m.text().includes('microtasks on this page was reordered')) errors.push(m.text()) })
  await page.route('http://localhost:8123/**', async route => {
    const name = new URL(route.request().url()).pathname.slice(1) || 'index.html', body = files[name]
    await route.fulfill(body === undefined ? { status: 404 } : { body, contentType: name.endsWith('.html') ? 'text/html' : 'text/javascript' })
  })
  // A busy computer takes seconds for what is done at once elsewhere
  page.setDefaultTimeout(20_000)
  await page.goto('http://localhost:8123/'); await a.getByText('Nothing yet').waitFor({ timeout: 40_000 })
  // Out of the log's content, and nobody else is asked for it. What isn't there says what it is of
  const picture = a.locator('img[alt="A red square"]')
  await picture.waitFor({ timeout: 40_000 })
  assert.deepEqual(await picture.evaluate(async (el: HTMLImageElement) => { await el.decode(); return [el.naturalWidth, el.src.split(':')[0]] }), [12, 'blob'])
  assert.equal(await a.getByRole('img', { name: 'Nobody has this picture' }).textContent(), 'Nobody has this picture')
  if (shots) await a.screenshot({ path: join(shots, `${engine}-gallery.png`) })
  for (const [heard, did] of TRIES) {
    try { await did(); await a.getByText(heard, { exact: true }).waitFor() } catch (error) {
      const said = await page.locator('.MuiSnackbar-root .MuiAlert-message').allTextContents()
      failed.push(`${heard}: ${said.join() || (error as Error).message.split('\n')[0]}. Heard last: ${await a.locator('p').nth(1).textContent()}`)
      await page.keyboard.press('Escape')
    }
  }
  // What is switched off says nothing
  const count = await a.getByText(/^Heard \d+$/u).textContent()
  await a.getByRole('button', { name: 'Off', exact: true }).click({ force: true }); await page.waitForTimeout(200)
  assert.equal(await a.getByText(/^Heard \d+$/u).textContent(), count)
  assert.deepEqual(failed, []); assert.deepEqual(errors, [])
  console.log(`${engine}: passed, ${TRIES.length} gestures${soon ? '' : '. It was too slow to click a sheet too soon'}`)
} catch (error) { process.exitCode = 1; console.log(`${engine}: FAILED`, (error as Error).message.slice(0, 400), `\n${failed.join('\n')}\n${errors.slice(0, 5).join('\n').slice(0, 1500)}`); if (shots) await page.screenshot({ path: join(shots, `${engine}-gallery-failed.png`) }).catch(() => {}) } finally { await browser.close() }
