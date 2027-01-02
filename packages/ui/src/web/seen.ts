/// <reference lib="dom" />
/// <reference lib="dom.iterable" />
/**
 * What was before somebody's eyes as they acted on a sending place.
 *
 * - Keeps `window.event?.isTrusted` (verified across Chromium, Firefox, Safari including MUI cloned events).
 * - NEVER falls back to `navigator.userActivation.isActive` for commands (`allowDeferred = false`).
 * - Closes `pointer-events: none` opaque overlays — including `<svg>`, `<canvas>`, and `<img>` overlays — during the covering check.
 * - Rejects off-viewport sending places when `clear = true`.
 * - Samples 5 points per text range rect (4 inset corners + center) to prevent partial occlusion.
 * - Rejects CSS-generated text (`::before`/`::after` `content`), untrusted images inside sending places,
 *   `clip-path`, `filter`, `mix-blend-mode`, transparent `-webkit-text-fill-color`, insufficient effective
 *   opacity, unreadable font size (< 10px), and low foreground/background contrast.
 * - Scoped dwell window: tracks each sending place's own text, position, and dynamic mount time (exempting dragging).
 */

/** Events that somebody's hand makes. Others (focus, hover, scroll) come by themselves. */
const HAND = new Set(['click', 'dblclick', 'keydown', 'keyup', 'input', 'change', 'pointerup', 'mouseup', 'touchend', 'pointerdown', 'mousedown', 'touchstart', 'touchmove', 'paste', 'cut', 'drop', 'compositionend',
  // Escape in a dialog, or the gesture that takes its place on a phone. A browser may close it at the second one without asking
  'cancel', 'close'])

/** Single-use trusted drop token recorded synchronously inside a genuine `isTrusted` drop/pointerup/keydown on a trusted `Droppable`. */
let trustedDropAt = 0
export function markTrustedDrop(isTrusted: boolean): void {
  if (isTrusted) trustedDropAt = performance.now()
}
function consumeTrustedDrop(): boolean {
  const ok = trustedDropAt > 0 && (performance.now() - trustedDropAt) < 100
  trustedDropAt = 0
  return ok
}

/**
 * What is pressed and is no `<button>` (a line of a menu, a chip) Material UI clicks by itself once it hears of Enter or Space. That counts only while the browser still tells the page of
 * that very key, and only on what has it: a click that anything else makes is nobody's.
 */
let keyed: KeyboardEvent | null = null
const byKey = (event: globalThis.Event): boolean => event.type === 'click' && keyed !== null && keyed.eventPhase !== keyed.NONE && event.target === keyed.target
const hearKey = (e: KeyboardEvent): void => { if (e.isTrusted) keyed = e.type === (e.key === ' ' ? 'keyup' : 'keydown') && (e.key === ' ' || e.key === 'Enter') ? e : null }

/**
 * Whether a genuine hand gesture is happening right now.
 * `allowDeferred`: true ONLY for non-sending local events (e.g. deferred CodeMirror typing);
 * for anything that sends a command, `allowDeferred` MUST be false (never accepts `userActivation`).
 * `isTyped`: true only for a control that somebody types in.
 * `isDrop`: true ONLY for `moves` (drag-and-drop) where `react-aria` resolves `DataTransfer` in a microtask after a genuine `isTrusted` drop event.
 */
export function byHand(allowDeferred = false, isDrop = false, isTyped = false): boolean {
  const { event } = window
  if (event?.isTrusted && (HAND.has(event.type) || ((event.type === 'mousemove' || event.type === 'pointermove') && (event as MouseEvent).buttons > 0))) return true
  if (event && byKey(event)) return true
  if (isDrop && consumeTrustedDrop()) return true
  // An editor says what somebody typed a moment after the browser did
  if (isTyped && typedAt >= 0 && performance.now() - typedAt < SOON) { typedAt = -1; return true }
  return allowDeferred && navigator.userActivation.isActive
}

/**
 * Which press of somebody's hand this is, counted up: a pointer or a key that goes down, with the click that follows as it comes up. A click without either, as from a screen
 * reader or a voice, is a press of its own, and so is a text that comes without a key, as from dictation, a menu or a keyboard for another script, also right after a click. So is
 * what such a reader sets on a slider, long after the last press. The Guard sends one command for each, however many handlers hear of it.
 */
let presses = 0, downAt = -1, clicked = -1, up = -1, by: 'key' | 'pointer' | null = null, watched = false, typedAt = -1
/** Longer than a browser takes from one event of a press to the next, such as from a label's click to that of its control. */
const SOON = 50, AFTER = 500
export const press = (): number => presses
/** Whether somebody writes there. What a pointer changes (a checkbox, a slider) belongs to its press. */
const WRITTEN = /^(?:text|search|url|tel|email|password|number)$/u
const writes = (at: EventTarget | null): boolean => at instanceof HTMLInputElement ? WRITTEN.test(at.type) : at instanceof HTMLTextAreaElement || (at instanceof HTMLElement && at.isContentEditable)
export function watchPresses(): void {
  if (watched) return
  watched = true
  const down = (e: UIEvent) => { if (e.isTrusted && !(e instanceof KeyboardEvent && e.repeat)) { presses++; downAt = e.timeStamp; clicked = up = -1; by = e instanceof KeyboardEvent ? 'key' : 'pointer' } }
  const rises = (e: UIEvent) => { if (e.isTrusted) up = e.timeStamp }
  addEventListener('keydown', hearKey, true); addEventListener('keyup', hearKey, true)
  addEventListener('pointerdown', down, true); addEventListener('keydown', down, true); addEventListener('pointerup', rises, true); addEventListener('keyup', rises, true)
  addEventListener('click', e => {
    if (!e.isTrusted) return
    // The key may have come up in another window, which this one never hears of
    if (clicked >= 0 ? e.timeStamp - clicked > SOON : presses === 0 || e.timeStamp - Math.max(up, downAt) > AFTER) { presses++; by = 'pointer' }
    clicked = e.timeStamp
  }, true)
  addEventListener('input', e => {
    if (!e.isTrusted) return
    const last = Math.max(up, clicked)
    if (by === null || (by === 'pointer' && (writes(e.target) || (last >= 0 && e.timeStamp - last > AFTER)))) presses++
    by = null; typedAt = performance.now()
  }, true)
}

/** All that the page is laid out in. Where somebody has zoomed in with two fingers, some browsers say of `innerWidth` only what is in sight then. */
const screenSize = (): readonly [width: number, height: number] => [Math.max(innerWidth, document.documentElement.clientWidth), Math.max(innerHeight, document.documentElement.clientHeight)]
/**
 * A screen reader can press what has been scrolled away, and then nobody could have read it there. This scrolls it into sight, and says whether that helped: then another press counts.
 * If it was in sight already, or can't be, this is false.
 */
export function broughtIntoSight(el: Element): boolean {
  const away = (): boolean => {
    // What a control is called may stand over its edge, and has to be read too
    const all = [el, ...el.querySelectorAll('label')].map(x => x.getBoundingClientRect()), r = { left: Math.min(...all.map(b => b.left)), top: Math.min(...all.map(b => b.top)), right: Math.max(...all.map(b => b.right)), bottom: Math.max(...all.map(b => b.bottom)) }, [width, height] = screenSize(), beyond = (left: number, top: number, right: number, bottom: number) => r.left < left - EDGE || r.top < top - EDGE || r.right > right + EDGE || r.bottom > bottom + EDGE
    if (beyond(0, 0, width, height)) return true
    for (let at = el.parentElement; at && at !== document.body; at = at.parentElement) {
      const { overflowX, overflowY } = getComputedStyle(at)
      if (/auto|scroll/u.test(overflowX + overflowY)) { const edge = at.getBoundingClientRect(); if (beyond(edge.left, edge.top, edge.right, edge.bottom)) return true }
    }
    return false
  }
  if (!away()) return false
  el.scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: 'instant' })
  return !away()
}

const plain = (text: string): string => text.replace(/\s+/gu, ' ').trim()
const EDGE = 1.5
const MIN_FONT_PX = 10
const MIN_OPACITY = 0.85
const MIN_CONTRAST = 2.5

interface Rgba { readonly r: number; readonly g: number; readonly b: number; readonly a: number }

function parseColor(css: string): Rgba | null {
  const m = /^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:[,/\s]+([\d.]+))?\s*\)$/u.exec(css.trim())
  if (!m) return null
  return { r: Number(m[1]), g: Number(m[2]), b: Number(m[3]), a: m[4] === undefined ? 1 : Number(m[4]) }
}

function luminance({ r, g, b }: Rgba): number {
  const ch = (v: number) => { const s = v / 255; return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4 }
  return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)
}

function contrast(fg: Rgba, bg: Rgba): number {
  const l1 = luminance(fg), l2 = luminance(bg)
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05)
}

function compositeOver(fg: Rgba, bg: Rgba): Rgba {
  const a = fg.a + bg.a * (1 - fg.a)
  if (a === 0) return { r: 255, g: 255, b: 255, a: 0 }
  return { r: (fg.r * fg.a + bg.r * bg.a * (1 - fg.a)) / a, g: (fg.g * fg.a + bg.g * bg.a * (1 - fg.a)) / a, b: (fg.b * fg.a + bg.b * bg.a * (1 - fg.a)) / a, a }
}

/** Effective background color painted behind `el`. */
function effectiveBg(el: Element, style: (e: Element) => CSSStyleDeclaration): Rgba {
  const layers: Rgba[] = []
  for (let at: Element | null = el; at; at = at.parentElement) {
    const bg = parseColor(style(at).backgroundColor)
    if (bg && bg.a > 0) {
      layers.push(bg)
      if (bg.a >= 0.999) break
    }
  }
  let base: Rgba = { r: 255, g: 255, b: 255, a: 1 }
  for (let i = layers.length - 1; i >= 0; i--) base = compositeOver(layers[i]!, base)
  return base
}

/** Effective accumulated opacity along ancestors. */
function effectiveOpacity(el: Element, style: (e: Element) => CSSStyleDeclaration): number {
  let op = 1
  for (let at: Element | null = el; at && at !== document.documentElement; at = at.parentElement) {
    op *= Number(style(at).opacity || '1')
    if (op < MIN_OPACITY) return op
  }
  return op
}

/** Reject CSS visual obfuscation (`clip-path`, `filter`, `mix-blend-mode`) on `el` or any ancestor. */
function hasVisualObfuscation(el: Element, style: (e: Element) => CSSStyleDeclaration): boolean {
  for (let at: Element | null = el; at && at !== document.documentElement; at = at.parentElement) {
    const st = style(at)
    if (st.clipPath && st.clipPath !== 'none') return true
    if (st.filter && st.filter !== 'none') return true
    if (st.mixBlendMode && st.mixBlendMode !== 'normal') return true
  }
  return false
}

/** Check whether an element or any descendant has visible CSS-generated `::before`/`::after` text content. */
export function hasCssText(root: Element): boolean {
  const check = (el: Element): boolean => {
    for (const pseudo of ['::before', '::after'] as const) {
      const c = getComputedStyle(el, pseudo).content
      if (!c || c === 'none' || c === 'normal') continue
      const inner = c.replace(/^["']|["']$/gu, '').replace(/\u00A0|\u200B|\u200C|\u200D|\uFEFF/gu, ' ').trim()
      if (inner !== '') return true
    }
    return false
  }
  if (check(root)) return true
  for (const el of root.querySelectorAll('*')) if (check(el)) return true
  return false
}

const OPAQUE_MEDIA_TAGS = new Set(['SVG', 'CANVAS', 'IMG', 'VIDEO'])

/**
 * Temporarily force `pointer-events: auto` on any overlay elements (`HTMLElement` OR `SVGElement`,
 * including `<svg>`, `<canvas>`, `<img>`) that currently have `pointer-events: none` so opaque
 * pass-through overlays cannot hide from `elementFromPoint`.
 */
function withPointerOverlaysActive<T>(root: Element, fn: () => T): T {
  const restored: Array<{ readonly el: HTMLElement | SVGElement; readonly prev: string; readonly prio: string }> = []
  for (const node of document.querySelectorAll('*')) {
    if ((!(node instanceof HTMLElement) && !(node instanceof SVGElement)) || root.contains(node) || node.contains(root)) continue
    const st = getComputedStyle(node)
    if (st.pointerEvents === 'none' && st.display !== 'none' && st.visibility !== 'hidden' && Number(st.opacity || '1') > 0.05) {
      const bg = parseColor(st.backgroundColor)
      const opaque = (bg !== null && bg.a > 0.1) || st.backgroundImage !== 'none' || OPAQUE_MEDIA_TAGS.has(node.tagName.toUpperCase())
      if (opaque) {
        restored.push({ el: node, prev: node.style.getPropertyValue('pointer-events'), prio: node.style.getPropertyPriority('pointer-events') })
        node.style.setProperty('pointer-events', 'auto', 'important')
      }
    }
  }
  try { return fn() } finally {
    for (const { el, prev, prio } of restored) {
      if (prev) el.style.setProperty('pointer-events', prev, prio)
      else el.style.removeProperty('pointer-events')
    }
  }
}

/**
 * All texts inside `root` that somebody can read now, as they are and in their order. `strict`: none of them if somebody can see but not read another one there.
 * - Rejects CSS `::before`/`::after` spoof text and arbitrary `<img>` inside a sending place (`strict = true`).
 * - Rejects low opacity, CSS `clip-path`/`filter`/`mix-blend-mode`, tiny font (< 10px), low foreground/background
 *   contrast (including `-webkit-text-fill-color`), overflow clipping, and off-viewport text (`clear = true`).
 * - When `clear = true`, checks 5 sample points (4 inset corners + center) per text box against overlays,
 *   including `pointer-events: none` HTML and SVG overlays.
 */
export function readable(root: Element, clear: boolean, strict = false): string[] {
  if (strict) {
    if (hasCssText(root)) return []
    if (root.querySelector('img')) return []
  }
  // Only what lies over it asks for that
  return (clear ? withPointerOverlaysActive : <T>(_: Element, fn: () => T): T => fn())(root, () => {
    const out: string[] = [], styles = new Map<Element, CSSStyleDeclaration>(), style = (el: Element) => styles.get(el) ?? styles.set(el, getComputedStyle(el)).get(el)!
    const shown = (el: Element, box: DOMRect, textStyle = true): boolean => {
      if (box.width <= 1 || box.height <= 1 || !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false
      if (effectiveOpacity(el, style) < MIN_OPACITY) return false
      if (strict && hasVisualObfuscation(el, style)) return false
      const st = style(el)
      if (textStyle) {
        const fontPx = Number.parseFloat(st.fontSize)
        if (!Number.isFinite(fontPx) || fontPx < MIN_FONT_PX) return false
        const fillCss = st.getPropertyValue('-webkit-text-fill-color')
        const fg = parseColor(fillCss || st.color) ?? parseColor(st.color)
        if (fg) {
          const bg = effectiveBg(el, style)
          if (contrast(compositeOver(fg, bg), bg) < MIN_CONTRAST) return false
        }
      }
      // Not in sight now, but whoever scrolls there sees it
      let away = false
      const middle = { x: box.left + box.width / 2, y: box.top + box.height / 2 }
      for (let at: Element | null = el; at && at !== document.documentElement; at = at.parentElement) {
        const { overflowX, overflowY, position } = style(at), cuts = (o: string) => o === 'hidden' || o === 'clip', scrolls = (o: string) => o === 'auto' || o === 'scroll'
        if (root.contains(at) && scrolls(overflowY)) { const edge = at.getBoundingClientRect(); if (middle.y < edge.top || middle.y > edge.bottom) away = true }
        if (cuts(overflowX) || cuts(overflowY)) {
          const edge = at.getBoundingClientRect()
          if ((cuts(overflowX) && (box.left < edge.left - EDGE || box.right > edge.right + EDGE)) || (cuts(overflowY) && (middle.y < edge.top || middle.y > edge.bottom))) return false
        }
        if (position === 'fixed') break
      }
      if (!clear || away) return true
      // When `clear = true`, off-viewport text is NOT readable!
      const [width, height] = screenSize()
      if (box.left < -EDGE || box.top < -EDGE || box.right > width + EDGE || box.bottom > height + EDGE) return false
      // Sample 5 points (center + 4 inset corners) so partial covering (e.g. hiding "1" in "100.00") is caught
      const dx = Math.min(2, box.width / 4), dy = Math.min(2, box.height / 4)
      const pts: readonly [number, number][] = [
        [middle.x, middle.y],
        [box.left + dx, box.top + dy],
        [box.right - dx, box.top + dy],
        [box.left + dx, box.bottom - dy],
        [box.right - dx, box.bottom - dy],
      ]
      for (const [px, py] of pts) {
        const over = document.elementFromPoint(px, py)
        if (over !== null && !root.contains(over) && !over.contains(el)) return false
      }
      return true
    }
    // Exactly means exactly: if somebody may have seen a part of a text there, then what stood there isn't known
    let half = false
    const read = (text: string, can: boolean): void => { if (text.trim() !== '') { if (can) out.push(text); else half = true } }
    const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT)
    for (let node: Node | null = root; node; node = walk.nextNode()) {
      if ((node instanceof HTMLInputElement && !['password', 'hidden', 'checkbox', 'radio', 'range'].includes(node.type)) || node instanceof HTMLTextAreaElement) {
        // MUI measures its texts in a copy that is hidden from everybody
        if (node.getAttribute('aria-hidden') !== 'true') read(node.value, shown(node, node.getBoundingClientRect()))
      }
      if (node instanceof HTMLElement) { const name = node.getAttribute('aria-label'); if (name) read(name, shown(node, node.getBoundingClientRect(), false)) } else if (node.nodeType === Node.TEXT_NODE) {
        const range = document.createRange()
        range.selectNodeContents(node)
        read(node.nodeValue ?? '', shown(node.parentElement!, range.getBoundingClientRect()))
      }
    }
    return strict && half ? [] : out
  })
}

/**
 * Since when each place that sends has been where it is, with what is on it. A press counts only if that was a while before, so nothing can come up under a finger that is on its way down.
 */
export class DwellTracker {
  readonly #since = new Map<string, { readonly text: string; readonly x: number; readonly y: number; readonly at: number }>()
  constructor(private readonly dwellMs = 200) {}

  observe(place: string, el: Element | null, now = performance.now()): void {
    if (!el) { this.#since.delete(place); return }
    const text = plain(el.textContent ?? ''), r = el.getBoundingClientRect(), x = r.left + window.scrollX, y = r.top + window.scrollY, was = this.#since.get(place)
    if (!was || was.text !== text || Math.abs(was.x - x) > 4 || Math.abs(was.y - y) > 4) this.#since.set(place, { text, x, y, at: now })
  }
  isStable(place: string, el: Element | null, now = performance.now()): boolean {
    this.observe(place, el, now)
    const since = this.#since.get(place)
    return since !== undefined && now - since.at >= this.dwellMs
  }
  forget(place: string): void { this.#since.delete(place) }
}
