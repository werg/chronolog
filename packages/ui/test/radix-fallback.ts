/**
 * In a browser: the second library that is made of its types (`RadixStars`, with the primitives of `@radix-ui/react-*`), and the display without any library that takes its place if it doesn't load.
 *
 * Run: `pnpm tsx packages/ui/test/radix-fallback.ts [chromium|firefox|webkit]`
 */
import assert from 'node:assert/strict'
import { chromium, firefox, webkit } from '@playwright/test'
import { buildTry } from '../src/build.js'
import { made, madeText } from '../src/made.fixture.js'

const [engine = 'chromium'] = process.argv.slice(2)
const radixFiles = await buildTry({
  program: await madeText('RadixStars.program'),
  module: 'RadixStars',
  title: 'Radix Stars',
  release: { spec: await made('RadixStars.spec.json'), release: await made('RadixStars.release') },
})

const browser = await { chromium, firefox, webkit }[engine as 'chromium'].launch()
const errors: string[] = []
try {
  // ---- 1. Radix UI generated library (`RadixStars`)
  {
    const page = await browser.newPage({ viewport: { width: 1600, height: 700 } })
    page.on('pageerror', e => errors.push(`radix:${e.message}`))
    page.on('console', m => { if (m.type() === 'error') errors.push(`radix:${m.text()}`) })
    await page.route('http://localhost:8125/**', async route => {
      const name = new URL(route.request().url()).pathname.slice(1) || 'index.html', body = radixFiles[name]
      await route.fulfill(body === undefined ? { status: 404 } : { body, contentType: name.endsWith('.html') ? 'text/html' : 'text/javascript' })
    })
    page.setDefaultTimeout(20_000)
    const a = page.locator('#a'), b = page.locator('#b')
    await page.goto('http://localhost:8125/')
    // Both kernels look at the release here first
    await a.getByText('How was it? (Radix UI)').waitFor({ timeout: 60_000 })
    await b.getByText('How was it? (Radix UI)').waitFor()
    // Verify real Radix UI elements rendered (and zero Material UI buttons!)
    assert.equal(await a.locator('.MuiButton-root').count(), 0, 'RadixStars should not render MUI buttons')
    assert.ok(await a.locator('.ui-rx-btn').count() > 0, 'RadixStars should render Radix buttons')
    // Toggle Switch ("Show count"), switch Tabs ("Menu"), select "5 stars" from Radix Select, and send via RxButton
    await a.getByRole('switch', { name: 'Show count' }).click()
    await a.getByText('Selected: 0').waitFor()
    await a.getByRole('tab', { name: 'Menu' }).click()
    await a.getByRole('combobox', { name: 'Rating' }).click()
    await page.getByRole('option', { name: '5 stars' }).click()
    await a.getByText('Selected: 5').waitFor()
    const giveBtn = a.getByRole('button', { name: 'Give 5 stars', exact: true })
    await giveBtn.waitFor()
    await page.waitForTimeout(260)
    await giveBtn.click()
    await a.getByText('5 stars from 1').waitFor()
    await b.getByText('5 stars from 1').waitFor()
    // Switch back to Slider tab
    await a.getByRole('tab', { name: 'Slider' }).click()
    await a.getByRole('slider', { name: 'Rating' }).waitFor()
    await page.close()
    console.log(`${engine} RadixStars: passed`)
  }

  // ---- 2. Automatic failover on broken library chunk (NO ?fallback=1 — abort the lazy radix chunk!)
  {
    const radixChunk = Object.entries(radixFiles).find(([name, body]) => name.startsWith('tab-') && typeof body === 'string' && body.includes('ui-rx-btn'))?.[0]
    assert.ok(radixChunk, 'Expected a lazy radix chunk in RadixStars build')
    const page = await browser.newPage({ viewport: { width: 1600, height: 700 } })
    await page.route('http://localhost:8128/**', async route => {
      const name = new URL(route.request().url()).pathname.slice(1) || 'index.html'
      if (name === radixChunk) { await route.abort('failed'); return }
      const body = radixFiles[name]
      await route.fulfill(body === undefined ? { status: 404 } : { body, contentType: name.endsWith('.html') ? 'text/html' : 'text/javascript' })
    })
    page.setDefaultTimeout(20_000)
    const a = page.locator('#a'), b = page.locator('#b')
    await page.goto('http://localhost:8128/')
    // Screen automatically fails over to Fallback Display without ?fallback=1!
    await a.locator('.ui-fb-banner').waitFor({ timeout: 60_000 })
    await a.getByText('How was it? (Radix UI)').waitFor()
    assert.equal(await a.locator('.ui-rx-btn').count(), 0, 'Broken Radix library must fail over cleanly to plain HTML')
    // User can still switch to Menu tab and submit a Guard-verified rating through the fallback controls!
    await a.getByRole('button', { name: 'Menu', exact: true }).click()
    await a.getByRole('button', { name: '4 stars', exact: true }).click()
    const giveBtn = a.getByRole('button', { name: 'Give 4 stars', exact: true })
    await giveBtn.waitFor()
    await page.waitForTimeout(260)
    await giveBtn.click()
    await a.getByText('4 stars from 1').waitFor()
    await b.getByText('4 stars from 1').waitFor()
    await page.close()
    console.log(`${engine} Automatic Library-Failover RadixStars: passed`)
  }

  assert.deepEqual(errors, [])
  console.log(`${engine} radix-fallback: ALL PASSED`)
} catch (error) {
  process.exitCode = 1
  console.log(`${engine} radix-fallback: FAILED`, (error as Error).message.slice(0, 900), errors.slice(0, 5))
} finally {
  await browser.close()
}
