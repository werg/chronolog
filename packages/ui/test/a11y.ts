/// <reference lib="dom" />
/**
 * Whether everybody can use an app: `node --import tsx packages/ui/test/a11y.ts chromium|firefox|webkit`. It goes through the board, the gallery, the Radix app and what none of them has (`elements-page.ts`), each
 * with its library and plainly, and looks at every state with axe-core, on a narrow screen, with large text, and with the settings that people make for themselves. Then it does all of it again by
 * keyboard alone, and by presses such as a screen reader makes. It goes on after each finding, tells all of them at the end, and then fails.
 */
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import type { ElementHandle, Locator, Page } from '@playwright/test'
import axe from 'axe-core'
import { inTab } from '../src/build.js'
import { boardFiles, galleryFiles, hearErrors, launch, radixFiles, serve, type Files } from './page.js'

const [engine = 'chromium', only = ''] = process.argv.slice(2), browser = await launch(engine)
/** What WCAG 2.2 asks at levels A and AA. */
const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']
/** Rules of axe-core that aren't asked, each with the reason. */
const OFF: Readonly<Record<string, string>> = {}
const WIDE = { width: 1280, height: 900 }, NARROW = { width: 320, height: 640 }
const TAB = engine === 'webkit' && process.platform === 'darwin' ? 'Alt+Tab' : 'Tab'
/** Longer than a button has to have been there before a press on it counts. */
const DWELL = 300

/** What was found, and where. */
const findings = new Map<string, Set<string>>(), unsure = new Map<string, Set<string>>(), skipped = new Set<string>()
const note = (where: string, what: string, into = findings): void => { into.set(what, (into.get(what) ?? new Set()).add(where)) }
const short = (error: unknown): string => (error instanceof Error ? error.message : String(error)).split('\n').slice(0, 3).join(' ').slice(0, 400)

// ---- what is looked at in each state ----

/** Until nothing moves any more. */
async function settle(page: Page): Promise<void> {
  await page.waitForTimeout(80)
  await page.evaluate(async () => {
    const ends = document.getAnimations().filter(a => Number.isFinite(Number(a.effect?.getComputedTiming().endTime)) && a.playState === 'running').map(async a => { await a.finished.catch(() => {}) })
    await Promise.race([Promise.all(ends), new Promise(resolve => { setTimeout(resolve, 1500) })])
    await new Promise(resolve => { requestAnimationFrame(() => { requestAnimationFrame(resolve) }) })
  })
}
/** What axe-core asked about and couldn't tell. `done`: it was settled here. */
interface Ask { readonly el: Element; readonly id: string; done: boolean; bad: string; rgba: readonly number[]; least: number; text: string; rects: () => DOMRect[] }
interface Asks { __asks: Ask[]; __style?: HTMLStyleElement }
async function rules(page: Page, where: string): Promise<void> {
  const found = await page.evaluate(async ({ tags, off }) => {
    const { violations, incomplete } = await (window as unknown as { axe: typeof axe }).axe.run(document, { runOnly: { type: 'tag', values: tags }, rules: Object.fromEntries(off.map(id => [id, { enabled: false }])), resultTypes: ['violations', 'incomplete'] })
    const of = (all: typeof violations) => all.flatMap(({ id, help, nodes }) => nodes.map(n => ({ id, help, at: String(n.target[0]), html: n.html.slice(0, 160), why: (n.failureSummary ?? '').replace(/\s+/gu, ' ').slice(0, 300) })))
    const open = of(incomplete);
    (window as unknown as Asks).__asks = open.map(({ id, at }) => ({ el: document.querySelector(at) ?? document.body, id, done: false, bad: '', rgba: [], least: 4.5, text: '', rects: () => [] }))
    return { bad: of(violations), open }
  }, { tags: TAGS, off: Object.keys(OFF) })
  // The ids of a page are others each time
  const plain = (html: string) => html.replace(/ (?:id|for|data-ui|aria-\w+by|aria-controls|class)="[^"]*(?:"|$)/gu, '')
  for (const { id, help, html, why } of found.bad) note(where, `axe ${id}: ${help}. ${plain(html)} ${why}`)
  if (found.open.length === 0) return
  await contrast(page); await unfocusable(page)
  const settled = await page.evaluate(() => (window as unknown as Asks).__asks.map(({ done, bad }) => ({ done, bad })))
  for (const [i, { id, html, why }] of found.open.entries()) { const { done, bad } = settled[i]!; if (bad !== '') note(where, bad); else if (!done) note(where, `${id}: ${plain(html)} ${why}`, unsure) }
}
/** axe-core doesn't look at pictures. So this takes one without any text, and holds the colour of each text it asked about against what lies behind it there. */
async function contrast(page: Page): Promise<void> {
  await page.evaluate(() => {
    const on = Object.assign(document.createElement('canvas'), { width: 1, height: 1 }).getContext('2d', { willReadFrequently: true })!, over = [...document.querySelectorAll('dialog:modal')].at(-1)
    const rgba = (css: string) => { on.clearRect(0, 0, 1, 1); on.fillStyle = css; on.fillRect(0, 0, 1, 1); return [...on.getImageData(0, 0, 1, 1).data] }
    for (const ask of (window as unknown as Asks).__asks) {
      const { el } = ask, style = getComputedStyle(el)
      if (ask.id !== 'color-contrast' || el === document.body) continue
      // Nobody reads what lies behind a dialog or a menu, nor an arrow that only decorates
      if (el.closest('[aria-hidden="true"], [inert]') || (over && !over.contains(el))) { ask.done = true; continue }
      const field = el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement, asks = field && el.value === ''
      let color = el instanceof SVGElement ? style.fill : style.color, opacity = 1
      if (asks) { const its = getComputedStyle(el, '::placeholder'); if (el.placeholder === '' || its.opacity === '0') { ask.done = true; continue } color = its.color; opacity = Number(its.opacity) }
      for (let at: Element | null = el; at; at = at.parentElement) opacity *= Number(getComputedStyle(at).opacity)
      const [r = 0, g = 0, b = 0, a = 0] = rgba(color), size = Number.parseFloat(style.fontSize)
      ask.rgba = [r, g, b, a / 255 * opacity]; ask.least = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700) ? 3 : 4.5
      ask.text = (field ? el.value || el.placeholder : el.textContent ?? '').trim().slice(0, 40)
      ask.rects = () => {
        if (field) { const box = el.getBoundingClientRect(), side = (of: string) => Number.parseFloat(style.getPropertyValue(`padding-${of}`)); return [new DOMRect(box.x + side('left'), box.y + side('top'), box.width - side('left') - side('right'), box.height - side('top') - side('bottom'))] }
        const own = [...el.childNodes].filter(n => n instanceof Text && n.data.trim() !== '')
        return (own.length > 0 ? own : [el]).flatMap(n => { const range = document.createRange(); range.selectNodeContents(n); return [...range.getClientRects()] }).filter(box => box.width > 1 && box.height > 1)
      }
    }
    const style = document.createElement('style')
    style.textContent = '*, *::before, *::after, *::placeholder { color: transparent !important; -webkit-text-fill-color: transparent !important; text-shadow: none !important; caret-color: transparent !important; outline-color: transparent !important; transition: none !important } text, tspan { fill: transparent !important }'
    document.head.append(style); (window as unknown as Asks).__style = style
  })
  try {
    for (let i = 0; i < 80; i++) {
      const more = await page.evaluate(() => { const next = (window as unknown as Asks).__asks.find(ask => !ask.done && ask.rgba.length > 0); next?.el.scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: 'instant' }); return next !== undefined })
      if (!more) break
      const picture = (await page.screenshot()).toString('base64')
      await page.evaluate(async picture => {
        const img = new Image(); img.src = `data:image/png;base64,${picture}`; await img.decode()
        const on = Object.assign(document.createElement('canvas'), { width: img.width, height: img.height }).getContext('2d', { willReadFrequently: true })!, scale = img.width / innerWidth
        on.drawImage(img, 0, 0)
        const light = (rgb: readonly number[]) => { const [r = 0, g = 0, b = 0] = rgb.map(x => (x / 255 <= 0.04045 ? x / 255 / 12.92 : ((x / 255 + 0.055) / 1.055) ** 2.4)); return 0.2126 * r + 0.7152 * g + 0.0722 * b }
        let first = true
        for (const ask of (window as unknown as Asks).__asks) {
          if (ask.done || ask.rgba.length === 0) continue
          const must = first; first = false
          // All of it that is in sight, in what scrolls too
          const clips: DOMRect[] = [new DOMRect(0, 0, innerWidth, innerHeight)]
          for (let at = ask.el.parentElement; at && at !== document.body; at = at.parentElement) if (getComputedStyle(at).overflow !== 'visible') clips.push(at.getBoundingClientRect())
          const seen = ask.rects().map(box => { const left = Math.max(box.left, ...clips.map(c => c.left)), top = Math.max(box.top, ...clips.map(c => c.top)); return new DOMRect(left, top, Math.min(box.right, ...clips.map(c => c.right)) - left, Math.min(box.bottom, ...clips.map(c => c.bottom)) - top) }).filter(box => box.width >= 2 && box.height >= 2)
          // Nothing could be seen of it even now, so that it stays open
          if (seen.length === 0) { if (must) ask.rgba = []; continue }
          const colours = new Map<string, number>(), [r = 0, g = 0, b = 0, a = 1] = ask.rgba
          let all = 0, worst = Infinity
          for (const box of seen) { const { data } = on.getImageData(Math.round(box.x * scale), Math.round(box.y * scale), Math.max(1, Math.round(box.width * scale)), Math.max(1, Math.round(box.height * scale))); for (let i = 0; i < data.length; i += 4) { const key = `${data[i]},${data[i + 1]},${data[i + 2]}`; colours.set(key, (colours.get(key) ?? 0) + 1); all++ } }
          const wide = [...colours].filter(([, n]) => n >= all / 20), behind = wide.length > 0 ? wide : [...colours]
          for (const [key] of behind) { const bg = key.split(',').map(Number), one = light([r, g, b].map((x, i) => x * a + bg[i]! * (1 - a))), two = light(bg); worst = Math.min(worst, (Math.max(one, two) + 0.05) / (Math.min(one, two) + 0.05)) }
          ask.done = true
          if (worst < ask.least) ask.bad = `“${ask.text}” has a contrast of ${worst.toFixed(2)}, and needs ${ask.least}: rgba ${[r, g, b, a.toFixed(2)].join(' ')} on ${behind.map(([key]) => key).join(' / ')}`
        }
      }, picture)
    }
  } finally { await page.evaluate(() => { (window as unknown as Asks).__style?.remove(); }); await settle(page) }
}
/** What is hidden behind something open: axe-core can't tell whether the focus can stay there, so this tries it. */
async function unfocusable(page: Page): Promise<void> {
  await page.evaluate(async () => {
    const was = document.activeElement
    // A search with its list open keeps the focus by design, and moving it would close the list: nothing is modal then
    if (was?.getAttribute('role') === 'combobox' && was.getAttribute('aria-expanded') === 'true') return
    for (const ask of (window as unknown as Asks).__asks) {
      if (ask.id !== 'aria-hidden-focus' || !document.querySelector('dialog:modal, [role="dialog"], [role="menu"], [role="listbox"]')) continue
      const to = [ask.el, ...ask.el.querySelectorAll('a[href], button, input, select, textarea, summary, [tabindex]')].find((el): el is HTMLElement => el instanceof HTMLElement && el.tabIndex >= 0 && !el.matches(':disabled') && el.checkVisibility())
      to?.focus(); await new Promise(resolve => { setTimeout(resolve, 200) })
      ask.done = true
      if (to && ask.el.contains(document.activeElement)) ask.bad = `the focus can stay on what is hidden behind something open: ${(to.getAttribute('aria-label') ?? to.textContent ?? '').trim().slice(0, 40)}`
    }
    if (was instanceof HTMLElement && document.activeElement !== was) was.focus()
  })
}
/** Texts that are cut off or lie beside the screen, and a page that scrolls sideways. */
const cut = (page: Page): Promise<string[]> => page.evaluate(() => {
  const out: string[] = [], pen = document.createElement('canvas').getContext('2d')!, root = document.documentElement, hides = (o: string) => o === 'hidden' || o === 'clip', scrolls = (o: string) => o === 'auto' || o === 'scroll'
  if (root.scrollWidth > root.clientWidth + 1) out.push('the page scrolls sideways')
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
  for (let node = walk.nextNode(); node; node = walk.nextNode()) {
    const el = node.parentElement!, text = (node.nodeValue ?? '').trim().slice(0, 40)
    if (text === '' || el.closest('script, style, [aria-hidden="true"]') || !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) continue
    const range = document.createRange()
    range.selectNodeContents(node)
    const box = range.getBoundingClientRect()
    if (box.width <= 1 || box.height <= 1) continue
    // A line is higher than what is drawn in it
    pen.font = getComputedStyle(el).font
    const drawn = pen.measureText(node.nodeValue ?? ''), top = box.top + Math.max(0, drawn.fontBoundingBoxAscent - drawn.actualBoundingBoxAscent), bottom = box.bottom - Math.max(0, drawn.fontBoundingBoxDescent - drawn.actualBoundingBoxDescent)
    let freeX = false, freeY = false, what: string | null = null, meant = false
    for (let at: Element | null = el; at && at !== document.body; at = at.parentElement) {
      const style = getComputedStyle(at), edge = at.getBoundingClientRect()
      // Only for screen readers
      if (edge.width <= 1 || edge.height <= 1 || style.clipPath !== 'none') { meant = true; break }
      freeX ||= scrolls(style.overflowX); freeY ||= scrolls(style.overflowY)
      if ((!freeX && hides(style.overflowX) && (box.left < edge.left - 2 || box.right > edge.right + 2)) || (!freeY && hides(style.overflowY) && (top < edge.top - 2 || bottom > edge.bottom + 2))) what ??= 'is cut off'
      if (style.position === 'fixed') break
    }
    if (!meant && what === null && !freeX && (box.left < -2 || box.right > innerWidth + 2)) what = 'lies beside the screen'
    if (!meant && what !== null) out.push(`“${text}” ${what}`)
  }
  return out
})
/** All that somebody can read or use there. */
const there = (page: Page): Promise<string[]> => page.evaluate(() => {
  const out = new Set<string>(), walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT)
  for (let node = walk.nextNode(); node; node = walk.nextNode()) {
    const el = node instanceof Element ? node : node.parentElement!, box = el.getBoundingClientRect()
    if (el.closest('script, style') || box.width <= 1 || box.height <= 1 || !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) continue
    if (!(node instanceof Element)) { const text = (node.nodeValue ?? '').trim(); if (text !== '') out.add(`“${text.slice(0, 60)}”`) } else if (el.matches('button, input, select, textarea, img, svg, [role]')) out.add(`${el.tagName.toLowerCase()} ${el.getAttribute('role') ?? ''} ${el.getAttribute('aria-label') ?? ''}`.trim())
  }
  return [...out]
})
/** As people see it who have only their text twice as large. */
async function enlarged(page: Page, run: () => Promise<void>): Promise<void> {
  await page.evaluate(() => {
    const all = [...document.body.querySelectorAll<HTMLElement>('*')].filter(el => el instanceof HTMLElement && !el.closest('script, style')).map(el => [el, Number.parseFloat(getComputedStyle(el).fontSize), el.style.fontSize] as const)
    for (const [el, size] of all) el.style.setProperty('font-size', `${size * 2}px`, 'important');
    (window as unknown as { __large?: unknown }).__large = all
  })
  await settle(page); await run()
  await page.evaluate(() => { for (const [el, , was] of (window as unknown as { __large: readonly (readonly [HTMLElement, number, string])[] }).__large) { el.style.removeProperty('font-size'); el.style.fontSize = was } })
  await settle(page)
}
/** `sizes`: not where a library closes what is open as soon as the window has another size. */
async function look(page: Page, where: string, { sizes = true }: { readonly sizes?: boolean } = {}): Promise<void> {
  // All of this moves what scrolls, and nobody did that
  await page.evaluate(() => { (window as unknown as { __scrolled: unknown }).__scrolled = [...document.querySelectorAll('*')].map(el => [el, el.scrollLeft, el.scrollTop] as const) })
  for (const colorScheme of ['dark', 'light'] as const) { await page.emulateMedia({ colorScheme }); await settle(page); await rules(page, `${where}, ${colorScheme}`) }
  const dialogs = page.getByRole('dialog'), named = page.getByRole('dialog', { name: /\S/u })
  if (await dialogs.count() !== await named.count()) note(where, 'a dialog has no name')
  if (await page.evaluate(() => [...document.querySelectorAll('dialog:modal')].at(-1)?.closest('[aria-hidden="true"], [inert]'))) note(where, 'the dialog over all else is hidden from screen readers')
  if (sizes) {
    // A library puts what is open in its place again only a moment after the window has changed
    await page.setViewportSize(NARROW); await page.waitForTimeout(250); await settle(page)
    for (const what of await cut(page)) note(`${where}, ${NARROW.width} pixels wide`, what)
    await page.setViewportSize(WIDE); await page.waitForTimeout(250); await settle(page)
    const before = new Set(await cut(page))
    await enlarged(page, async () => { for (const what of await cut(page)) if (!before.has(what)) note(`${where}, text of 200%`, what) })
  }
  const all = await there(page)
  for (const media of [{ reducedMotion: 'reduce' }, { forcedColors: 'active' }] as const) {
    const [[name, value]] = Object.entries(media) as [[string, string]]
    await page.emulateMedia(media); await settle(page)
    if (name === 'forcedColors' && !await page.evaluate(() => matchMedia('(forced-colors: active)').matches)) skipped.add('forced colours, which Playwright cannot set here')
    else { const now = new Set(await there(page)); for (const what of all) if (!now.has(what)) note(`${where}, ${name}: ${value}`, `${what} is gone`) }
    await page.emulateMedia({ reducedMotion: null, forcedColors: null })
  }
  await page.evaluate(() => { for (const [el, left, top] of (window as unknown as { __scrolled: readonly (readonly [Element, number, number])[] }).__scrolled) if (el.scrollLeft !== left || el.scrollTop !== top) el.scrollTo({ left, top, behavior: 'instant' }) })
  await settle(page)
}

// ---- by keyboard ----

interface Stop { readonly kind: 'stop' | 'same' | 'again' | 'outside' | 'nowhere'; readonly name: string }
const describe = (page: Page): Promise<string> => page.evaluate(() => { const el = document.activeElement; return el ? `<${el.tagName.toLowerCase()}> ${(el.getAttribute('aria-label') ?? el.textContent ?? '').trim().slice(0, 50)}` : 'nothing' })
const has = (target: Locator): Promise<boolean> => target.evaluate(el => el === document.activeElement || el.contains(document.activeElement)).catch(() => false)
/** That it has the focus, or something in it does, within a moment. */
async function focused(page: Page, where: string, target: Locator, what: string): Promise<void> {
  for (let i = 0; i < 20; i++) { if (await has(target)) return; await page.waitForTimeout(50) }
  note(where, `${what} does not have the focus, but ${await describe(page)}`)
}
/** Goes there by Tab, and in a group by the arrows. */
async function reach(page: Page, target: Locator, most = 120): Promise<void> {
  await target.waitFor()
  let back = false
  for (let i = 0; i < most; i++) {
    if (await has(target)) return
    const near = await target.evaluate(el => { const list = el.closest('[role="menu"], [role="listbox"]'); if (list?.contains(document.activeElement)) return 'ArrowDown'; const group = el.closest('[role="tablist"], [role="radiogroup"], [role="group"]'); return (el as HTMLElement).tabIndex < 0 && group?.contains(document.activeElement) ? 'ArrowRight' : null })
    await page.keyboard.press(near ?? (back ? TAB.replace('Tab', 'Shift+Tab') : TAB))
    // At either end of the page Firefox begins again where it was last, and the rest lies the other way
    if (near === null && await page.evaluate(() => document.activeElement === document.body)) back = !back
  }
  throw new Error(`no key gets to ${String(target)}, and the focus is at ${await describe(page)}`)
}
/** A press on what sends, once it has been there for long enough. */
async function push(page: Page, target: Locator, key = 'Enter'): Promise<void> { await reach(page, target); await page.waitForTimeout(DWELL); await page.keyboard.press(key) }

async function shot(page: Page, el: ElementHandle<Element>): Promise<string | null> {
  try {
    await el.scrollIntoViewIfNeeded({ timeout: 1000 })
    const box = await el.boundingBox()
    if (!box) return null
    const x = Math.max(0, box.x - 6), y = Math.max(0, box.y - 6), width = Math.min(WIDE.width - x, box.x + box.width + 6 - x), height = Math.min(WIDE.height - y, box.y + box.height + 6 - y)
    return width < 1 || height < 1 ? null : (await page.screenshot({ clip: { x, y, width, height }, animations: 'disabled' })).toString('base64')
  } catch { return null }
}
/** Whether somebody can see a difference between two pictures. */
const differ = (page: Page, one: string, two: string): Promise<boolean> => page.evaluate(async pictures => {
  const [a, b] = await Promise.all(pictures.map(async data => {
    const img = new Image(); img.src = `data:image/png;base64,${data}`; await img.decode()
    const canvas = Object.assign(document.createElement('canvas'), { width: img.width, height: img.height }), on = canvas.getContext('2d')!
    on.drawImage(img, 0, 0)
    return on.getImageData(0, 0, img.width, img.height)
  }))
  if (a!.width !== b!.width || a!.height !== b!.height) return true
  let count = 0
  for (let i = 0; i < a!.data.length; i += 4) if ([0, 1, 2].some(j => Math.abs(a!.data[i + j]! - b!.data[i + j]!) > 40)) count++
  return count >= 12
}, [one, two])

/** Tab through a part of the page: each control is reached, and shows that it has the focus. `trap`: the focus stays in there. */
async function walk(page: Page, where: string, scope: Locator, trap = false): Promise<void> {
  await page.evaluate(() => { Object.assign(window, { __seen: new WeakSet<Element>(), __on: undefined, __first: null }) })
  const root = (await scope.elementHandle()) as ElementHandle<HTMLElement>
  if (trap) await page.evaluate(() => { (window as unknown as { __first: Element | null }).__first = document.activeElement })
  // From right before it
  if (!trap) await root.evaluate(el => { el.tabIndex = -1; el.focus(); el.removeAttribute('tabindex') })
  let last: { readonly el: ElementHandle<Element>; readonly picture: string | null; readonly name: string } | null = null, nowhere = 0, same = 0
  for (let i = 0; i < 150; i++) {
    await page.keyboard.press(TAB); await page.waitForTimeout(30)
    const stop: Stop = await root.evaluate(root => {
      const el = document.activeElement, seen = (window as unknown as { __seen: WeakSet<Element> }).__seen, name = el ? `<${el.tagName.toLowerCase()}> ${(el.getAttribute('aria-label') ?? (el as HTMLInputElement).labels?.[0]?.textContent ?? el.textContent ?? '').trim().slice(0, 50)}` : ''
      if (!el || el === document.body || el === document.documentElement) return { kind: 'nowhere', name }
      if (!root.contains(el)) return { kind: 'outside', name }
      const on = window as unknown as { __on?: Element }, was = on.__on
      on.__on = el
      if (seen.has(el)) return { kind: was === el ? 'same' : 'again', name }
      seen.add(el)
      return { kind: 'stop', name }
    })
    // A date has several parts, and the focus goes through each
    if (stop.kind === 'same') { if (++same <= 8) continue
      // In a dialog with only one control it has nowhere else to go. If there are more, they are told below
      if (!trap) note(where, `Tab never leaves ${stop.name}`)
      break
    }
    same = 0
    if (last && stop.kind !== 'nowhere') {
      const after = last.picture === null ? null : await shot(page, last.el)
      if (last.picture !== null && after !== null && !await differ(page, last.picture, after)) note(where, `nobody can see that ${last.name} has the focus`)
      last = null
    }
    if (stop.kind === 'outside') { if (trap) note(where, `the focus leaves the dialog, to ${stop.name}`); break }
    if (stop.kind === 'again') break
    // The browser's own controls come between the last one and the first
    if (stop.kind === 'nowhere') { if (!trap || ++nowhere > 2) break; continue }
    const el = (await page.evaluateHandle(() => { const at = document.activeElement!, box = at.getBoundingClientRect(); return box.width > 3 && box.height > 3 ? at : (at as HTMLInputElement).labels?.[0] ?? at.parentElement ?? at }))
    last = { el, picture: await shot(page, el), name: stop.name }
  }
  const missed = await root.evaluate((root, links) => {
    const seen = (window as unknown as { __seen: WeakSet<Element> }).__seen, all = [...root.querySelectorAll<HTMLElement>('a[href], button, input, select, textarea, summary, [tabindex], [contenteditable="true"]')]
    const groups = new Set(all.filter(el => seen.has(el) && el instanceof HTMLInputElement && el.type === 'radio').map(el => (el as HTMLInputElement).name))
    // A group hands the focus on to one in it, which was reached then
    const handsOn = (el: HTMLElement) => { if (!all.some(x => x !== el && el.contains(x) && seen.has(x))) return false; el.focus(); return document.activeElement !== el && el.contains(document.activeElement) }
    // A dialog opens with the focus on one of them
    const { __first: first } = window as unknown as { __first?: Element | null }
    return all.filter(el => !seen.has(el) && el !== first && (el.tabIndex >= 0 || (el.isContentEditable && !el.hasAttribute('tabindex'))) && !el.matches(':disabled') && !el.closest('[aria-hidden="true"], [inert]') && !el.dataset['testid']?.startsWith('sentinel') && el.checkVisibility({ visibilityProperty: true })
      && !(el instanceof HTMLInputElement && el.type === 'radio' && groups.has(el.name)) && (links || !(el instanceof HTMLAnchorElement)) && !handsOn(el)).map(el => `<${el.tagName.toLowerCase()}> ${(el.getAttribute('aria-label') ?? el.textContent ?? '').trim().slice(0, 50)}`)
  }, engine !== 'webkit')
  if (engine === 'webkit') skipped.add('links by Tab, which Safari leaves out unless somebody sets it so')
  for (const name of missed) note(where, `Tab never gets to ${name}`)
}

// ---- what is heard ----

async function heard(page: Page, where: string, text: string): Promise<void> {
  const says = page.waitForFunction(text => [...document.querySelectorAll('[role="alert"], [role="status"], [aria-live]')].some(el => {
    const over = [...document.querySelectorAll('dialog:modal')].at(-1)
    return el.textContent?.includes(text) && !el.closest('[aria-hidden="true"], [inert]') && (!over || over.contains(el)) && el.checkVisibility()
  }), text, { timeout: 3000 })
  await says.catch(() => { note(where, `no screen reader says “${text}”`) })
}
/** A button that can't be pressed says why, also to whoever listens. */
async function says(where: string, within: Page | Locator, name: string, description: string): Promise<void> {
  await within.getByRole('button', { name, exact: true, description }).waitFor({ timeout: 3000 }).catch(() => { note(where, `“${name}” does not say why it can't be pressed`) })
}
/** Events that the page never gets, as if somebody had pressed with a screen reader: it only makes a click. */
const quiet = (page: Page, events: readonly string[] = []): Promise<void> => page.evaluate(events => { (window as unknown as { __quiet: readonly string[] }).__quiet = events }, events)
async function spoken(page: Page, target: Locator): Promise<void> {
  await page.waitForTimeout(DWELL)
  await quiet(page, ['pointerdown', 'pointerup', 'mousedown', 'mouseup'])
  try { await target.click() } finally { await quiet(page) }
}

// ---- the pages ----

type Step = (name: string, run: (where: string) => Promise<unknown>) => Promise<void>
async function app(name: string, files: Files, query: string, run: (page: Page, step: Step) => Promise<void>): Promise<void> {
  if (!name.includes(only)) { skipped.add(name); return }
  const context = await browser.newContext({ viewport: WIDE }), page = await context.newPage(), errors: string[] = [], from = Date.now()
  // `tsx` keeps the names of functions by this, which no page has
  await page.addInitScript({ content: 'globalThis.__name ??= f => f' })
  // Before the page's own code hears anything
  await page.addInitScript(() => { for (const on of ['pointerdown', 'pointerup', 'mousedown', 'mouseup']) addEventListener(on, e => { if ((window as unknown as { __quiet?: readonly string[] }).__quiet?.includes(on)) e.stopImmediatePropagation() }, true) })
  await page.addInitScript({ content: axe.source })
  // Firefox comes to an end where a test asks for the elements that an element is named by. Without these axe-core and Playwright go by the ids in the attributes
  if (engine === 'firefox') await page.addInitScript(() => { for (const name of Object.getOwnPropertyNames(Element.prototype)) if (/^aria\w+Elements?$/u.test(name)) Reflect.deleteProperty(Element.prototype, name) })
  hearErrors(page, errors); page.setDefaultTimeout(10_000)
  try {
    await page.goto(await serve(page, files) + query)
    await run(page, async (what, run) => {
      const where = `${name}: ${what}`
      try { await run(where) } catch (error) {
        const said = await page.locator('.ui-trouble-bar').allInnerTexts().catch(() => [])
        note(where, `it came to an end: ${short(error)}${said.length > 0 ? ` The page said: ${said.join(' ')}` : ''}`)
        // So that the next one can begin
        await quiet(page).catch(() => {}); await page.emulateMedia({ colorScheme: 'light', reducedMotion: null, forcedColors: null }); await page.setViewportSize(WIDE)
        for (let i = 0; i < 3; i++) { await page.keyboard.press('Escape'); await page.waitForTimeout(300) }
      }
    })
    // It also takes the place of a library that fails, and then none of that was tried
    if (!query.includes('fallback') && await page.locator('.ui-fb-banner').count() > 0) note(name, `it was drawn plainly: ${(await page.locator('.ui-fb-banner').first().innerText()).slice(0, 300)}`)
  } catch (error) { note(name, `it came to an end: ${short(error)}`) }
  for (const error of errors) note(name, `the page says: ${error.slice(0, 300)}`)
  await context.close()
  console.log(`${engine}: ${name}, ${Date.now() - from} ms`)
}
const forced = async (page: Page, run: () => Promise<void>): Promise<void> => { await page.emulateMedia({ forcedColors: 'active' }); try { await settle(page); await run() } finally { await page.emulateMedia({ forcedColors: null }) } }
/** What is on or off looks so in forced colours too. */
async function state(page: Page, where: string, target: Locator): Promise<void> {
  await forced(page, async () => {
    const el = (await target.evaluateHandle(el => el.closest('.MuiSwitch-root, .MuiCheckbox-root') ?? el)) as ElementHandle<Element>
    await reach(page, target)
    const before = await shot(page, el)
    await page.keyboard.press(' '); await settle(page)
    const after = await shot(page, el)
    if (before !== null && after !== null && !await differ(page, before, after)) note(where, `in forced colours ${String(target)} looks the same on and off`)
  })
}

const SHEET = 'dialog.ui-guard-sheet[open]', EARLY = 'only just come up'
/** What makes a button look new to the page the moment somebody presses it. */
const shift = (el: Element) => { (el as HTMLElement).style.marginTop = '24px' }

/** What somebody sent, in its fold: each says what became of it, and which one its buttons are for. */
async function sentHere(page: Page, where: string, a: Locator): Promise<void> {
  const fold = a.locator('.ui-sent'), copy = fold.getByRole('button', { name: 'Copy receipt' })
  await push(page, fold.getByText('What you sent from this device')); await copy.first().waitFor()
  const all = fold.getByRole('listitem'), title = await all.first().locator('strong').innerText()
  await all.first().getByRole('button', { name: 'Save receipt', description: title }).waitFor({ timeout: 3000 }).catch(() => { note(where, 'a button for a receipt does not say for which') })
  await push(page, copy.first()); await page.waitForTimeout(200)
  if (!/Copied|lets nothing be copied/u.test(await fold.locator('p[role="status"]').last().innerText())) note(where, 'nobody hears whether a receipt was copied')
}
async function board(page: Page, step: Step): Promise<void> {
  const a = page.locator('#a'), b = page.locator('#b'), dialog = page.getByRole('dialog'), gone = () => dialog.waitFor({ state: 'detached' }), lane = (who: Locator, name: string) => who.getByRole('group', { name, exact: true })
  const add = a.getByRole('button', { name: 'New card' }), sends = dialog.getByRole('button', { name: 'Add to To do' }), card = (who: Locator, title: string) => who.getByRole('button', { name: title, exact: true })
  for (const who of [a, b]) await who.getByText('New card').waitFor({ timeout: 60_000 })
  const write = async (title: string) => { await reach(page, add); await page.keyboard.press('Enter'); await dialog.waitFor(); await reach(page, dialog.getByLabel('Title')); await page.keyboard.type(title) }
  await step('nothing on it', async where => { await look(page, where); await walk(page, where, a) })
  await step('a new card', async where => {
    await reach(page, add); await page.keyboard.press('Enter'); await dialog.waitFor(); await focused(page, where, dialog.getByLabel('Title'), 'the title')
    await says(where, dialog, 'Add to To do', 'A card needs a title'); await look(page, where); await walk(page, where, dialog, true)
    await page.keyboard.press('Escape'); await gone(); await focused(page, where, add, 'what opened the dialog')
  })
  await step('cards added by keyboard', async () => {
    for (const [title, key] of [['Write the plan', ' '], ['Same', 'Enter'], ['Same', 'Enter']] as const) { await write(title); await push(page, sends, key); await gone(); await card(a, title).first().waitFor() }
    await write('By Enter in the field'); await page.waitForTimeout(DWELL); await page.keyboard.press('Enter'); await gone(); await card(a, 'Same').nth(1).waitFor()
  })
  await step('a press that came too soon', async where => {
    await write('Moved'); await reach(page, sends); await page.waitForTimeout(DWELL)
    await sends.evaluate(shift); await page.keyboard.press('Enter')
    await heard(page, where, EARLY); await look(page, where)
    await push(page, sends); await gone(); await card(a, 'Moved').waitFor()
  })
  await step('by a screen reader', async where => {
    await spoken(page, add); await dialog.waitFor(); await dialog.getByLabel('Title').fill('Said'); await spoken(page, sends); await gone(); await card(b, 'Said').waitFor(); await heard(page, where, 'New card Final.')
    if (await card(a, 'Said').count() !== 1) note(where, 'one press added the card more than once')
  })
  await step('drag and drop by keyboard', async where => {
    const handle = a.getByRole('button', { name: /^Move .*Write the plan/u }), to = async (name: string) => { for (let i = 0; i < 8 && !await has(lane(a, name)); i++) { await page.keyboard.press(TAB); await page.waitForTimeout(80) } await focused(page, where, lane(a, name), `the lane ${name}`) }
    await reach(page, handle); await page.keyboard.press('Enter'); await page.waitForTimeout(150); await to('Review'); await look(page, `${where}, while it is dragged`, { sizes: false })
    await page.keyboard.press('Escape'); await focused(page, where, handle, 'what was dragged, once that was given up,')
    await reach(page, handle); await page.keyboard.press(' '); await page.waitForTimeout(150); await to('Review'); await page.keyboard.press('Enter'); await lane(b, 'Review').getByText('Write the plan').waitFor()
  })
  await step('cards on it', async where => { await look(page, where); await forced(page, async () => { await walk(page, `${where}, forced colours`, a) }) })
  const drawer = page.locator('.MuiDrawer-root'), sheet = page.locator(SHEET)
  await step('a card in the drawer, and the sheet over it', async where => {
    const one = card(a, 'Same').first(), remove = drawer.getByRole('button', { name: 'Remove', exact: true })
    await reach(page, one); await page.keyboard.press('Enter'); await drawer.waitFor(); await focused(page, where, drawer, 'the drawer'); await look(page, `${where}, the drawer`); await walk(page, `${where}, the drawer`, drawer, true)
    await push(page, remove); await sheet.waitFor(); await focused(page, where, sheet, 'the sheet'); await look(page, `${where}, the sheet`); await walk(page, `${where}, the sheet`, sheet, true)
    await page.keyboard.press('Escape'); await sheet.waitFor({ state: 'detached' }); await focused(page, where, remove, 'what opened the sheet')
    await push(page, remove); await sheet.waitFor(); await push(page, sheet.getByRole('button', { name: 'Remove', exact: true })); await sheet.waitFor({ state: 'detached' }); await gone()
  })
  await step('a card of somebody else', async where => { await card(b, 'Write the plan').click(); await says(where, drawer, 'Remove', 'Only whoever wrote a card can remove it'); await look(page, where); await page.keyboard.press('Escape'); await gone() })
  await step('in German', async where => {
    const lang = a.getByLabel('Language')
    await reach(page, lang); await lang.selectOption('de'); await a.getByRole('button', { name: 'Neue Karte' }).waitFor(); await look(page, where)
    await push(page, a.getByRole('button', { name: 'Neue Karte' })); await dialog.waitFor(); await says(where, dialog, 'Anlegen unter Zu tun', 'Eine Karte braucht einen Titel'); await look(page, `${where}, a new card`); await page.keyboard.press('Escape'); await gone()
    await push(page, card(a, 'Write the plan')); await drawer.waitFor(); await look(page, `${where}, the drawer`); await page.keyboard.press('Escape'); await gone()
  })
  await a.getByLabel('Language').selectOption('en').catch(() => {})
  await step('the table and the numbers', async where => {
    await push(page, a.getByRole('tab', { name: 'Table' })); await a.getByRole('row').nth(1).waitFor(); await look(page, `${where}, the table`); await walk(page, `${where}, the table`, a)
    await push(page, a.getByRole('tab', { name: 'Numbers' })); await a.locator('svg .MuiBarChart-element').first().waitFor(); await look(page, `${where}, the numbers`)
  })
  await step('what lies below the app', async where => {
    await sentHere(page, where, a); await push(page, a.getByText('What is proved here')); await a.getByText('Proved:').waitFor(); await push(page, a.getByText('The app of this page')); await a.getByRole('radio', { name: /own/u }).waitFor()
    await look(page, where); await walk(page, where, a)
  })
}
async function plainBoard(page: Page, step: Step): Promise<void> {
  const a = page.locator('#a'), dialog = a.getByRole('dialog'), gone = () => dialog.waitFor({ state: 'detached' }), add = a.getByRole('button', { name: 'New card' }), sends = dialog.getByRole('button', { name: 'Add to To do' })
  await add.waitFor({ timeout: 60_000 })
  await step('a new card', async where => {
    await push(page, add); await dialog.waitFor(); await focused(page, where, dialog, 'the dialog'); await says(where, dialog, 'Add to To do', 'A card needs a title'); await look(page, where); await walk(page, where, dialog, true)
    await page.keyboard.press('Escape'); await gone(); await focused(page, where, add, 'what opened the dialog')
  })
  await step('a card added and moved', async where => {
    await push(page, add); await reach(page, dialog.getByLabel('Title')); await page.keyboard.type('Write the plan'); await reach(page, sends); await page.waitForTimeout(DWELL)
    await sends.evaluate(shift); await page.keyboard.press('Enter'); await heard(page, where, EARLY); await push(page, sends); await gone()
    await look(page, where); await walk(page, where, a)
    await push(page, a.getByRole('group', { name: 'Move Write the plan to:' }).getByRole('button', { name: 'Doing' })); await a.locator('.ui-fb-box').filter({ hasText: /^Doing\s*Write the plan/u }).first().waitFor()
  })
  await step('what was sent', async where => { await heard(page, where, 'Move card Final.'); await sentHere(page, where, a); await look(page, where); await walk(page, where, a) })
  await step('the table', async where => { await push(page, a.getByRole('button', { name: 'Table', exact: true })); await a.getByRole('row').nth(1).waitFor(); await look(page, where) })
}

async function gallery(page: Page, step: Step): Promise<void> {
  const a = page.locator('#a'), on = (role: Parameters<Page['getByRole']>[0], name: string) => a.getByRole(role, { name, exact: true }), press = (target: Locator, key?: string) => () => push(page, target, key)
  const type = (target: Locator, text: string) => async () => { await reach(page, target); await page.keyboard.type(text) }, turn = (target: Locator) => async () => { await reach(page, target); await page.keyboard.press('ArrowRight') }
  await a.getByText('Nothing yet').waitFor({ timeout: 60_000 })
  await step('as it opens', async where => { await look(page, where); await walk(page, where, a); await forced(page, async () => { await walk(page, `${where}, forced colours`, a) }) })
  const sheet = page.locator(SHEET), ask = on('button', 'Confirm sheet')
  /** The same gestures as in `gallery.ts`, by keyboard alone. */
  const tries: readonly (readonly [says: string, did: () => Promise<unknown>])[] = [
    ['Button: one', press(on('button', 'One'))], ['Button: two', press(on('button', 'Two'), ' ')], ['IconButton: pressed', press(on('button', 'Refresh'))], ['Fab: pressed', press(on('button', 'Float'))], ['Chip: pressed', press(on('button', 'Chip'))], ['CardActionArea: pressed', press(on('button', 'A card to press'))],
    ['TextField: Ada', type(a.getByLabel('Name', { exact: true }), 'Ada')], ['Long: one two', async () => { await type(a.getByLabel('Long', { exact: true }), 'one')(); await page.keyboard.press('Enter'); await page.keyboard.type('two') }], ['Secret: abc', type(a.getByLabel('Secret', { exact: true }), 'abc')],
    ['Editor: # Start of it', async () => { await reach(page, a.locator('.cm-content')); await page.keyboard.press('Control+End'); await page.keyboard.type(' of it') }],
    ['Tabs: b', press(on('tab', 'Banana'))],
    ['Select: c', async () => {
      const fruit = a.getByRole('combobox', { name: 'Fruit' })
      await reach(page, fruit); await page.keyboard.press('Enter'); await page.getByRole('listbox').waitFor(); await look(page, 'the gallery: a list to choose from'); await page.keyboard.press('ArrowDown'); await page.keyboard.press('ArrowDown'); await page.keyboard.press('Enter')
      await page.getByRole('listbox').waitFor({ state: 'detached' }); await focused(page, 'the gallery: a list to choose from', fruit, 'what opened the list')
    }],
    ['Search: b', async () => { await type(a.getByRole('combobox', { name: 'Find' }), 'nan')(); await page.getByRole('option', { name: 'Banana' }).waitFor(); await look(page, 'the gallery: what a search finds', { sizes: false }); await page.keyboard.press('ArrowDown'); await page.keyboard.press('Enter') }],
    ['RadioGroup: b', turn(a.getByRole('radio', { name: 'Take Apple' }))], ['ToggleButtonGroup: c', press(on('button', 'Only Cherry'))], ['Checkbox: yes', press(a.getByRole('checkbox', { name: 'Agreed' }), ' ')], ['Switch: yes', press(a.getByRole('switch', { name: 'Awake' }).or(a.getByRole('checkbox', { name: 'Awake' })), ' ')],
    ['Rating: 3', turn(a.locator('.MuiRating-root input:checked'))], ['Slider: 31', turn(a.getByRole('slider', { name: 'Volume' }))],
    ['DragArea: it onto right', async () => { await reach(page, a.getByRole('button', { name: /^Move/u })); await page.keyboard.press('Enter'); await page.waitForTimeout(150); const to = a.getByRole('group', { name: 'Right' }); for (let i = 0; i < 4 && !await has(to); i++) { await page.keyboard.press(TAB); await page.waitForTimeout(80) } await page.keyboard.press('Enter') }],
    ['Form: Main Street 1', async () => { await type(a.getByLabel('Street', { exact: true }), 'Main Street 1')(); await push(page, a.getByRole('checkbox', { name: 'By post' }), ' '); await push(page, on('button', 'Keep it')) }],
    ['Sheet: confirmed', async () => { await push(page, ask); await sheet.waitFor(); await look(page, 'the gallery: the sheet'); await push(page, sheet.getByRole('button', { name: 'Confirm sheet' })); await sheet.waitFor({ state: 'detached' }); await focused(page, 'the gallery: the sheet', ask, 'what opened the sheet') }],
  ]
  for (const [says, did] of tries) await step(`by keyboard, ${says}`, async () => { await did(); await a.getByText(says, { exact: true }).waitFor() })
  // One press, one command, also where only clicks come
  for (const name of ['One', 'Two']) await step(`by a screen reader, ${name}`, async () => { await spoken(page, a.locator('button', { hasText: name }).first()); await a.getByText(`Button: ${name.toLowerCase()}`, { exact: true }).waitFor() })
  await step('on and off', async where => { await state(page, where, a.getByRole('checkbox', { name: 'Agreed' })); await state(page, where, a.getByRole('switch', { name: 'Awake' }).or(a.getByRole('checkbox', { name: 'Awake' }))) })
}
async function stars(page: Page, step: Step): Promise<void> {
  const a = page.locator('#a'), option = page.getByRole('option', { name: '4 stars' })
  await a.getByText('How was it? (Radix UI)').waitFor({ timeout: 60_000 })
  await step('as it opens', async where => { await look(page, where); await walk(page, where, a) })
  await step('by keyboard', async where => {
    await push(page, a.getByRole('switch', { name: 'Show count' }), ' '); await a.getByText('Selected: 0').waitFor()
    await push(page, a.getByRole('tab', { name: 'Menu' })); const rating = a.getByRole('combobox', { name: 'Rating' }); await push(page, rating); await option.waitFor(); await look(page, `${where}, the list`, { sizes: false })
    for (let i = 0; i < 6 && !await has(option); i++) { await page.keyboard.press('ArrowDown'); await page.waitForTimeout(50) }
    await page.keyboard.press('Enter'); await a.getByText('Selected: 4').waitFor(); await focused(page, where, rating, 'what opened the list')
    await push(page, a.getByRole('button', { name: 'Give 4 stars', exact: true })); await a.getByText('4 stars from 1').waitFor(); await look(page, `${where}, given`)
  })
}
/** What is only to be looked at, and gone through by Tab: what it does is tried elsewhere. */
const passing = (ready: string) => async (page: Page, step: Step): Promise<void> => { const a = page.locator('#a'); await a.getByText(ready).first().waitFor({ timeout: 60_000 }); await step('as it opens', async where => { await look(page, where); await walk(page, where, a) }) }

const WHY = 'You have 50.00, and this takes 80.00'
const others = (opens: readonly (readonly [name: string, role: 'menu' | 'dialog', trap: boolean])[], on: readonly (readonly ['checkbox' | 'switch', string])[] = []) => async (page: Page, step: Step): Promise<void> => {
  const a = page.locator('#a'), button = (name: string) => a.getByRole('button', { name, exact: true }), sheet = page.locator(SHEET), told = (what: string) => a.getByText(`Heard: ${what}`, { exact: true }).waitFor({ timeout: 4000 })
  await a.getByText('Heard: nothing yet (0 sent)').waitFor()
  await step('as it opens', async where => { await says(where, a, 'Pay', WHY); await look(page, where); await walk(page, where, a); await forced(page, async () => { await walk(page, `${where}, forced colours`, a) }) })
  for (const [name, role, trap] of opens) await step(name, async where => {
    const from = button(name), open = page.getByRole(role)
    await push(page, from); await open.waitFor(); await settle(page); await focused(page, where, open, `the ${role}`); await look(page, where)
    if (trap) await walk(page, where, open, true)
    if (name === 'Open the dialog') {
      await says(where, open, 'Pay here', WHY)
      const ask = open.getByRole('button', { name: 'Ask in here', exact: true })
      await push(page, ask); await sheet.waitFor(); await look(page, `${where}, the sheet over it`); await page.keyboard.press('Escape'); await sheet.waitFor({ state: 'detached' }); await focused(page, where, ask, 'what opened the sheet')
      const sends = open.getByRole('button', { name: 'Send from here', exact: true })
      await reach(page, sends); await page.waitForTimeout(DWELL); await sends.evaluate(shift); await page.keyboard.press('Enter'); await heard(page, where, EARLY)
    }
    if (role === 'menu') { await push(page, open.getByRole('menuitem', { name: 'The second' })); await told('the second (0 sent)'); await push(page, open.getByRole('menuitem', { name: 'The first' }), ' '); await told('the first (0 sent)') }
    await page.keyboard.press('Escape'); await open.waitFor({ state: 'detached' }); await focused(page, where, from, `what opened the ${role}`)
  })
  await step('the sheet, pressed too soon', async where => {
    await reach(page, button('Ask first')); await page.waitForTimeout(DWELL)
    // No time goes by, so this is too soon on any computer
    await page.evaluate(() => { const at = performance.now(); performance.now = () => at })
    try { await page.keyboard.press('Enter'); await sheet.waitFor(); await reach(page, sheet.getByRole('button', { name: 'Ask first' })); await page.keyboard.press('Enter'); await heard(page, where, EARLY) } finally { await page.evaluate(() => { Reflect.deleteProperty(performance, 'now') }) }
    await look(page, where); await push(page, sheet.getByRole('button', { name: 'Ask first' })); await sheet.waitFor({ state: 'detached' }); await told('Ask first (1 sent)')
  })
  await step('pressed out of sight, as a screen reader can', async where => {
    const sends = button('Send it')
    await page.setViewportSize({ width: 1280, height: 400 }); await reach(page, sends); await page.waitForTimeout(DWELL)
    await page.evaluate(() => { scrollTo({ top: document.documentElement.scrollHeight, behavior: 'instant' }) }); await page.waitForTimeout(100)
    await page.keyboard.press('Enter'); await heard(page, where, 'out of sight'); await push(page, sends); await told('Send it (2 sent)'); await page.setViewportSize(WIDE)
  })
  await step('whatever became of what was sent', async where => { await sentHere(page, where, a); await look(page, where); await walk(page, where, a) })
  await step('by a screen reader, twice', async () => { for (const count of [3, 4]) { await spoken(page, button('Send it')); await told(`Send it (${count} sent)`) } })
  if (await button('A line to press').count() > 0) await step('a line of a list', async () => { await push(page, button('A line to press')); await told('a line (4 sent)') })
  for (const [role, name] of on) await step(`${name}, on and off`, async where => { await state(page, where, a.getByRole(role, { name, exact: true })) })
}

async function elements(): Promise<Files> {
  const here = (path: string) => fileURLToPath(new URL(path, import.meta.url)), css = await readFile(here('../src/web/style.css'), 'utf8')
  return { ...await inTab({ page: here('./elements-page.ts') }, '.mjs'), 'index.html': `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Elements</title><style>${css}
body { margin: 0; } #a { background: var(--page); min-height: 100vh; }</style></head><body><div id="a" class="ui"></div><script type="module" src="./page.mjs"></script></body></html>` }
}

try {
  const [{ files: tasks }, all, radix, rest] = await Promise.all([boardFiles(), galleryFiles(), radixFiles(), elements()]), plain = '?fallback=1'
  await app('the board', tasks, '', board); await app('the board, plain', tasks, plain, plainBoard)
  await app('the gallery', all, '', gallery); await app('the gallery, plain', all, plain, passing('Nothing yet'))
  await app('the Radix app', radix, '', stars); await app('the Radix app, plain', radix, plain, passing('How was it?'))
  await app('the rest of Material UI', rest, '', others([['Open the menu', 'menu', false], ['Open the popover', 'dialog', true], ['Open the dialog', 'dialog', true], ['Open the drawer', 'dialog', true]]))
  await app('the rest of Material UI, plain', rest, plain, others([['Open the menu', 'dialog', true], ['Open the dialog', 'dialog', true]]))
  await app('the rest of Radix', rest, '?of=radix', others([['Open the dialog', 'dialog', true]], [['switch', 'Awake'], ['switch', 'Without a label'], ['checkbox', 'Agreed']]))
  await app('the rest of Radix, plain', rest, '?of=radix&fallback=1', others([['Open the dialog', 'dialog', true]], [['checkbox', 'Agreed']]))
} finally { await browser.close() }

const list = (all: ReadonlyMap<string, ReadonlySet<string>>) => { for (const [what, where] of all) console.log(`- ${what}\n    ${[...where].slice(0, 4).join(' | ')}${where.size > 4 ? ` | and ${where.size - 4} more` : ''}`) }
console.log(`\n${engine}: ${Object.keys(OFF).length === 0 ? 'no rule of axe-core is switched off' : `switched off: ${Object.entries(OFF).map(([id, why]) => `${id} (${why})`).join('; ')}`}`)
if (skipped.size > 0) console.log(`Not tried: ${[...skipped].join('; ')}`)
if (unsure.size > 0) { console.log('What axe-core can\'t tell by itself (this fails nothing):'); list(unsure) }
if (findings.size > 0) { process.exitCode = 1; console.log(`${engine}: FAILED, ${findings.size} findings:`); list(findings) } else console.log(`${engine}: passed`)
