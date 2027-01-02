/// <reference lib="dom" />
/** What the tests in browsers share: the apps as files, a browser, and a page that gets those files from no server. */
import { gunzipSync, gzipSync } from 'node:zlib'
import { fileURLToPath } from 'node:url'
import { chromium, firefox, webkit, type Browser, type ConsoleMessage, type Page } from '@playwright/test'
import { makeApp } from '../src/app.js'
import { buildTry } from '../src/build.js'
import { made, madeText } from '../src/made.fixture.js'

export type Files = Readonly<Record<string, string | Buffer>>

/** `spec`: the law that the log asks for. The second person offers the same app in another file. */
export async function boardFiles(): Promise<{ readonly files: Files; readonly spec: Uint8Array }> {
  const spec = await made('Board.spec.json'), release = await made('Board.release')
  return { spec, files: await buildTry({ program: await madeText('Board.program'), module: 'Board', title: 'Tasks', release: { spec, release, other: new Uint8Array(gzipSync(gunzipSync(release), { level: 1 })) } }) }
}
const PICTURE = 'iVBORw0KGgoAAAANSUhEUgAAAAwAAAAMCAIAAADZF8uwAAAAE0lEQVR4nGM4oaFBEDGMKhqMigD4tJ2BxR6lwQAAAABJRU5ErkJggg=='
export async function galleryFiles(): Promise<Files> {
  const program = await madeText('Gallery.program')
  return await buildTry({ program, module: 'Gallery', title: 'Gallery',
    over: { module: fileURLToPath(new URL('./gallery-world.ts', import.meta.url)), files: { rules: new TextEncoder().encode(makeApp(program, 'Gallery').reducer!), picture: new Uint8Array(Buffer.from(PICTURE, 'base64')) } } })
}
export const radixFiles = async (): Promise<Files> => await buildTry({ program: await madeText('RadixStars.program'), module: 'RadixStars', title: 'Radix Stars', release: { spec: await made('RadixStars.spec.json'), release: await made('RadixStars.release') } })

export const launch = async (engine: string): Promise<Browser> => await { chromium, firefox, webkit }[engine as 'chromium'].launch()

/** Gives the page these files, and its address. `broken`: one that never arrives. */
export async function serve(page: Page, files: Files, { port = 8123, broken }: { readonly port?: number; readonly broken?: string | undefined } = {}): Promise<string> {
  const address = `http://localhost:${port}/`
  await page.route(`${address}**`, async route => {
    const name = new URL(route.request().url()).pathname.slice(1) || 'index.html', body = files[name]
    if (name === broken) await route.abort('failed')
    else await route.fulfill(body === undefined ? { status: 404 } : { body, contentType: name.endsWith('.html') ? 'text/html' : 'text/javascript' })
  })
  return address
}
/** Collects what breaks in a page, and what it says of it. */
export function hearErrors(page: Page, errors: string[], counts: (message: ConsoleMessage) => boolean = m => m.type() === 'error'): void {
  page.on('pageerror', e => errors.push(e.message)); page.on('console', m => { if (counts(m)) errors.push(m.text()) })
}
