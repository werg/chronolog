/// <reference lib="dom" />
/**
 * What a tab has of an app:
 * - Draws only pinned library elements validated against `elements.json`.
 * - Fills sending places directly from the Guard's `means` (`node.sending.sentence`), forbidding
 *   app images, CSS-generated text, and untrusted fonts inside sending places.
 * - Renders Guard confirmation sheets in the browser's native Top Layer (`<dialog>` + `showModal()`).
 * - Checks real hand gestures (`byHand`), multi-point covering (closing `pointer-events: none`),
 *   contrast/font-size/opacity, and scoped dwell stability (exempting dragging).
 */
import * as material from '@mui/material'
import { Component, createElement, Fragment, isValidElement, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore, type ChangeEvent, type ComponentType, type ErrorInfo, type ReactNode } from 'react'
import { createPortal, flushSync } from 'react-dom'
import { createRoot } from 'react-dom/client'
import table from '../../lean/Ui/elements.json' with { type: 'json' }
import radixTable from '../../lean/Ui/radix.json' with { type: 'json' }
import type { HandlerKind, Inside, Node, PlaceKind, Read, Reason, SentenceField, Val } from '../app.js'
import type { Asked, Did, PendingSheet, Others, Shown, ToldOfSent } from '../device.js'
import type { Elements, Kind, Shape, Table } from '../elements.js'
import { proofLines, screenPart, summarize, type Part } from '../proofs.js'
import * as extra from './extra.js'
import { FallbackView } from './fallback.js'
import { Pictures, PicturesOf } from './pictures.js'
import { Approvals, ApprovalSheet } from './approve.js'
import { broughtIntoSight, byHand, DwellTracker, press, readable, watchPresses } from './seen.js'
import { Sent, SentList } from './sent.js'
import { themeOfLibrary, themeVars, type UiTheme } from './theme.js'
import { VarsOf } from './vars.js'

const { elements: muiElements, styles } = table as unknown as Table
const { elements: radixElements } = radixTable as unknown as Table
const elements: Elements = { ...muiElements, ...radixElements }
const LOADED: Record<string, Readonly<Record<string, unknown>>> = { '@mui/material': material, './extra.js': extra }
const LATER: Readonly<Record<string, () => Promise<Readonly<Record<string, unknown>>>>> = {
  './editor.js': () => import('./editor.js'),
  './radix.js': () => import('./radix.js'),
  '@mui/x-charts': () => import('@mui/x-charts'),
  '@mui/x-tree-view': () => import('@mui/x-tree-view'),
}

const no = (what: string): never => { throw new Error(`The app draws what can't be drawn: ${what}`) }
type Plain = boolean | number | string | readonly Plain[] | { readonly [name: string]: Plain }

/** Validates safe `sx` properties. Forbids `pointerEvents`, `content`, negative positioning, and `url(...)`. */
const styled = (name: string, x: Plain): boolean => (
  typeof x === 'object' && !Array.isArray(x)
    ? Object.entries(x).every(([at, y]) => /^(?:xs|sm|md|lg|xl)$/u.test(at) && styled(name, y))
    : typeof x === 'number'
      ? x >= 0
      : typeof x === 'string'
        && !/-\s*[\d.(]|calc|var|env|url/u.test(x)
        && (name === 'display'
          ? /^(?:inline-)?(?:flex|grid|block)$/u.test(x)
          : name.startsWith('overflow')
            ? x === 'auto'
            : /^grid(?:Row|Column)$/u.test(name)
              ? /^span \d+$/u.test(x)
              : /^[\w .,()%#-]*$/u.test(x))
)

const fits = (shape: Shape, x: Plain): boolean => (
  shape === 'flag' ? typeof x === 'boolean'
    : shape === 'num' ? typeof x === 'number'
      : shape === 'text' ? typeof x === 'string'
        : shape === 'style' ? typeof x === 'object' && !Array.isArray(x) && Object.entries(x).every(([name, y]) => styles.includes(name) && styled(name, y))
          : 'one' in shape ? typeof x === 'string' && shape.one.includes(x)
            : 'any' in shape ? shape.any.some(s => fits(s, x))
              : 'list' in shape ? Array.isArray(x) && (x as readonly Plain[]).every(y => fits(shape.list, y))
                : typeof x === 'object' && !Array.isArray(x) && Object.entries(x).every(([name, y]) => Object.hasOwn(shape.has, name) && fits(shape.has[name]!, y))
)

const plain = ([is, x, y]: Val): Plain => (is === 'num' ? Number(x) / 10 ** Number(y) : is === 'list' ? x.map(plain) : is === 'fields' ? Object.fromEntries(x.map(([name, v]) => [name, plain(v)])) : x)

function told(x: unknown): Val | null {
  if (typeof x === 'boolean') return ['flag', x]
  if (typeof x === 'string') return ['text', x.toWellFormed()]
  const digits = typeof x === 'number' ? /^(-?\d+)(?:\.(\d+))?$/u.exec(String(x)) : null
  return digits ? ['num', Number(digits[1] + (digits[2] ?? '')), digits[2]?.length ?? 0] : null
}

/** The same of what the browser holds. */
const setTo = (x: unknown): string => (typeof x === 'string' ? x : JSON.stringify(x) ?? '')
/** What a control is set to, as an owner's sentence says it. */
const valued = (v: Val): string => (v[0] === 'flag' ? (v[1] ? 'on' : 'off') : v[0] === 'text' ? v[1] : JSON.stringify(plain(v)))

/** They take one element and no more. What goes beside that one goes beside them. */
const AROUND_ONE: ReadonlySet<string> = new Set(['Tooltip', 'RxTooltip'])
/** A line of a list, or a whole surface: nothing has a place beside it, so the reason why it can't be pressed stands on it. */
const HOLDS_WHY: ReadonlySet<string> = new Set(['AccordionSummary', 'CardActionArea', 'ListItemButton', 'MenuItem', 'StepButton', 'TableSortLabel'])

const EARLY = 'That had only just come up, so nothing was sent. Press it again.'
const AWAY = 'That was out of sight, so nothing was sent. It is in sight now: press it again.'

const isSendHandler = (h: HandlerKind): boolean => h.startsWith('send')
const baseHandler = (h: HandlerKind): 'here' | 'tells' | 'picks' | 'moves' =>
  h === 'sendHere' ? 'here' : h === 'sendTells' ? 'tells' : h === 'sendPicks' ? 'picks' : h === 'sendMoves' ? 'moves' : h

interface Held { readonly prop: string; readonly value: unknown; readonly after: number }

export interface ScreenCallbacks {
  readonly did: (count: number, did: Did) => void
  readonly confirm?: (count: number, sheetId: string, press: number, read: Read) => void
  readonly cancel?: (sheetId: string) => void
}

export interface ScreenOptions {
  readonly theme?: UiTheme
  /** The address of the approval window, for an app that signs with somebody's passkey. */
  readonly approval?: string | undefined
  /** Start directly in the zero-library plain HTML Fallback Display. */
  readonly fallback?: boolean | undefined
}

/** What is on the screen. A piece is made anew only if it or something in it changed. */
export class Screen {
  readonly id = crypto.randomUUID().slice(0, 8)
  #places = new Map<string, Node>()
  #around = new Map<string, string>()
  #made = new Map<string, ReactNode>()
  #held = new Map<string, Held>()
  #dwell = new DwellTracker(200)
  #top: readonly string[] = []
  #hear = new Set<() => void>()
  #drawn = 0
  #count = 0
  #last: Element | null = null
  #whole: ReactNode = null
  #sheetOpenedAt = 0
  #sheetId: string | null = null
  #fallback: boolean
  #fallbackReason: string | null = null
  sheet: PendingSheet | null = null
  trouble: string | null = null
  /** How often there was some, so that the same words are heard again. */
  troubles = 0
  /** What the Worker said last of it, and as of which count. */
  #heard: string | null = null
  #answered = 0
  newer = false
  /** The language that the app is drawn in, and those that there are. */
  lang = ''
  langs: readonly string[] = []
  readonly #cb: ScreenCallbacks

  constructor(cb: ScreenCallbacks, options: ScreenOptions = {}) {
    this.#cb = cb
    this.#fallback = options.fallback === true
  }

  get isFallback(): boolean { return this.#fallback }

  /** Switch to zero-library Fallback Display (e.g. if a UI library throws or fails to load). */
  useFallback(reason: string | null): void {
    this.#fallback = true
    this.#fallbackReason = reason
    this.#draw()
  }

  /** Attempt to return to the standard component library display. */
  exitFallback(): void {
    this.#fallback = false
    this.#fallbackReason = null
    this.#made.clear()
    this.#draw()
  }

  /** Nothing was drawn yet. */
  get empty(): boolean { return this.#top.length === 0 }
  show({ drawn, answered, top, changed, gone, sheet, lang, langs, trouble, newer }: Omit<Shown, 'tab'>): void {
    this.#drawn = drawn; this.#top = top; this.sheet = sheet ?? null; this.newer = newer; this.langs = langs
    // Each change on the log comes here, and says again what was said already
    if (trouble !== this.#heard || answered > this.#answered) { this.trouble = trouble; if (trouble !== null) this.troubles++ }
    this.#heard = trouble; this.#answered = answered
    if (lang !== this.lang) { this.lang = lang; this.#made.clear() }
    if (this.sheet?.id !== this.#sheetId) {
      this.#sheetId = this.sheet?.id ?? null
      this.#sheetOpenedAt = this.sheet ? performance.now() : 0
    }
    for (const at of gone) { this.#stale(at); this.#places.delete(at); this.#around.delete(at); this.#held.delete(at); this.#dwell.forget(at) }
    for (const [at, node] of Object.entries(changed)) {
      this.#places.set(at, node); this.#stale(at)
      const lies = (all: readonly Inside[]): void => { for (const x of all) if (typeof x === 'string') this.#around.set(x, at); else if ('slot' in x) lies(x.inside) }
      lies(node.inside)
    }
    for (const [at, { after }] of this.#held) if (after <= answered) { this.#held.delete(at); this.#stale(at) }
    this.#draw()
  }

  /** Why a press did nothing. Without a word the page would look broken. */
  #tell(why: string): void { this.trouble = why; this.troubles++; this.#draw() }
  /** They have read it. It may also lie over what they want to press now, which nobody could read then. */
  hush(): void { if (this.trouble === null) return; this.trouble = null; this.#draw() }

  #stale(place: string): void { for (let at: string | undefined = place; at !== undefined; at = this.#around.get(at)) this.#made.delete(at) }
  #draw(): void {
    if (this.#fallback) {
      this.#whole = createElement(FallbackView, {
        id: this.id,
        places: this.#places,
        top: this.#top,
        elements,
        held: this.#held,
        reason: this.#fallbackReason,
        onSay: (at, name, event, sending, sendKind, hold) => this.#say(at, name, event, sending, sendKind, hold ?? null),
        onResumeLibrary: this.#fallbackReason === null ? () => this.exitFallback() : undefined,
      })
    } else {
      try {
        this.#whole = this.#top.flatMap(at => this.#placed(at))
      } catch (error) {
        // Automatic failover to plain HTML Fallback Display if rendering throws
        this.#fallback = true
        this.#fallbackReason = error instanceof Error ? error.message : String(error)
        this.#whole = createElement(FallbackView, {
          id: this.id,
          places: this.#places,
          top: this.#top,
          elements,
          held: this.#held,
          reason: this.#fallbackReason,
          onSay: (at, name, event, sending, sendKind, hold) => this.#say(at, name, event, sending, sendKind, hold ?? null),
        })
      }
    }
    for (const tell of this.#hear) tell()
  }
  /** What sends when it is pressed, and so has the owner's words on it. */
  #sends(node: Node): boolean { return node.on.some(([name, how]) => how === 'sendHere' && name === 'onClick') }
  /** Observe sending places after React commits to the DOM so the dwell clock tracks actual screen changes and dynamic mounts. */
  observeDwell(): void {
    for (const [at, node] of this.#places) if (node.on.some(([, h]) => isSendHandler(h))) this.#dwell.observe(at, this.#at(at))
  }
  whole = (): ReactNode => this.#whole
  on = (tell: () => void): (() => void) => { this.#hear.add(tell); return () => { this.#hear.delete(tell) } }

  /** Confirm the Guard's Top-Layer confirmation sheet after verifying real hand gesture, Top Layer (`:modal`), dwell stability, and readable sheet text. */
  confirmSheet(sheetId: string, dialogEl: Element | null): void {
    if (!byHand(false) || !dialogEl) return
    if (dialogEl instanceof HTMLDialogElement && (!dialogEl.open || !dialogEl.matches(':modal'))) return
    if (this.#sheetOpenedAt > 0 && (performance.now() - this.#sheetOpenedAt) < 200) { this.#tell(EARLY); return }
    const yes = dialogEl.querySelector('.ui-guard-confirm')
    if (yes && broughtIntoSight(yes)) { this.#tell(AWAY); return }
    const words = [dialogEl.querySelector('.ui-guard-said'), dialogEl.querySelector('.ui-guard-confirm')].map(el => (el ? readable(el, true, true) : []))
    // Neither part may be empty, and nothing else lies in a sheet
    this.#cb.confirm?.(++this.#count, sheetId, press(), ['sheet', words.every(w => w.length > 0) ? words.flat() : []])
  }

  cancelSheet(sheetId: string): void { this.#cb.cancel?.(sheetId) }

  /** An element, and beside it why it can't be pressed. */
  #placed(at: string): ReactNode[] { return [this.#make(at), ...this.#beside(at)] }
  #beside(at: string): ReactNode[] {
    const { el, inside, why } = this.#places.get(at)!
    if (AROUND_ONE.has(el)) return inside.flatMap(x => (typeof x === 'string' ? this.#beside(x) : []))
    return why === undefined || HOLDS_WHY.has(el) ? [] : [this.#why(at, why)]
  }
  /** The owner's reason, as plain text. What it is about names it, so that a screen reader says it there too. */
  #why(at: string, { text, lang }: Reason): ReactNode { return createElement('span', { key: `${at} why`, id: `${this.id}${at}-why`, className: 'ui-why', lang }, text) }

  #make(at: string): ReactNode {
    const was = this.#made.get(at)
    if (was !== undefined) return was
    const node = this.#places.get(at)!, kind: Kind = Object.hasOwn(elements, node.el) ? elements[node.el]! : no(node.el), { is } = node, held = this.#held.get(at)
    const props: Record<string, unknown> = { key: at, 'data-ui': this.id + at }, own = is.says.some(([, text]) => text !== '')
    const put = (name: string, value: unknown): void => { if (Object.hasOwn(props, name)) no(`${node.el} with ${name} twice`); props[name] = value }
    for (const [name, text] of is.says) { if (!kind.slots.includes(name) && !(name === 'value' && kind.typed)) no(`${node.el} with the text ${name}`); if (text !== '' || name === 'value') put(name, text) }
    for (const [name, val] of is.looks) {
      const value = plain(val)
      if (name === 'value' && kind.typed) { if (!is.looks.some(([n, v]) => n === 'type' && v[1] === 'password')) no(`${node.el} with a value that isn't said`) }
      else if (!Object.hasOwn(kind.looks, name) || !fits(kind.looks[name]!, value)) no(`${node.el} with ${name} as ${JSON.stringify(value)}`)
      if (name === 'href') { if (typeof value !== 'string' || !/^https:\/\//u.test(value)) no(`a link to ${JSON.stringify(value)}`); put('target', '_blank'); put('rel', 'noopener noreferrer') }
      put(name, value)
    }
    if (is.looks.some(([n, v]) => n === 'type' && v[1] === 'password') && is.says.some(([n]) => n === 'value')) no('a secret that is said')
    if (is.value !== null) put(kind.known ?? no(`${node.el} with a value`), is.value)
    if (is.place !== null) put(kind.place ?? no(`${node.el} as a place`), is.place)
    // What the owner lets nobody send can't be pressed either
    const barred = node.sending === null && this.#sends(node) && kind.off === true
    if (is.off || barred) put(kind.off ? 'disabled' : no(`${node.el} that is off`), true)
    if (node.why !== undefined && !HOLDS_WHY.has(node.el)) put('aria-describedby', `${this.id}${at}-why`)
    // These can lie beside the app's part of the page, where its language isn't known
    if (kind.opens || is.value !== null) put('lang', this.lang)
    if (kind.opens) put(kind.opens, !is.shut); else if (is.shut !== (kind.closed ?? false)) no(`${node.el} that is ${is.shut ? 'shut' : 'open'}`)
    if (Object.hasOwn(kind.looks, 'anchorOrigin') && kind.opens && node.el !== 'Snackbar') put('anchorEl', () => (this.#last?.isConnected ? this.#last : document.body))
    for (const [name, rawHow, sendKind] of node.on) {
      const how = baseHandler(rawHow), sending = isSendHandler(rawHow)
      const says = Object.hasOwn(kind.on, name) ? kind.on[name]! : no(`${node.el} with ${name}`)
      if (how !== (says === 'flag' || says === 'num' || says === 'text' ? 'tells' : says)) no(`${node.el} with ${name} for something else`)
      // What opens is called so as a whole, and nobody presses it
      if (how === 'here' && !kind.opens && props['aria-label'] !== undefined && (own || node.inside.length > 0) && node.el !== 'IconButton' && node.el !== 'RxIconButton') no(`${node.el} with a text and another name`)
      if (name === 'onEnter') put('onKeyDown', (event: React.KeyboardEvent) => { if (event.key === 'Enter' && !event.nativeEvent.isComposing && props['multiline'] !== true) { event.preventDefault(); this.#say(at, name, ['here'], sending, sendKind) } })
      else put(name, (event: unknown, value: unknown) => {
        if (says === 'here') this.#say(at, name, ['here'], sending, sendKind)
        else if (says === 'picks') { if (typeof value === 'string') this.#say(at, name, ['picks', value], sending, sendKind, name === 'onItemExpansionToggle' ? null : [Object.hasOwn(props, 'selectedItems') ? 'selectedItems' : 'value', value]) }
        else if (says === 'moves') this.#say(at, name, ['moves', String(event), String(value)], sending, sendKind)
        else {
          const isVal = says === 'text' && typeof value !== 'string' ? (event as React.ChangeEvent<HTMLInputElement>).target.value : value, val = told(isVal)
          if (val) this.#say(at, name, ['tells', val], sending, sendKind, [says === 'flag' ? 'checked' : 'value', isVal])
        }
      })
    }
    if (held) props[held.prop] = held.value
    // The library's fields take it on the control inside, where Material UI's `TextField` has its own way in
    const mode = props['inputMode']
    if (mode !== undefined && kind.from === '@mui/material') {
      delete props['inputMode']
      if (node.el === 'TextField') props['slotProps'] = { htmlInput: { inputMode: mode } }
      else props['inputProps'] = { inputMode: mode }
    }
    // Material UI puts it on the box around the field, where nobody hears it
    if ((node.el === 'TextField' || node.el === 'Select') && props['aria-label'] !== undefined) { props['slotProps'] = { htmlInput: { ...(props['slotProps'] as { htmlInput?: object } | undefined)?.htmlInput, 'aria-label': props['aria-label'] } }; delete props['aria-label'] }
    this.#name(node, props)
    const lay = (all: readonly Inside[]): ReactNode[] => all.flatMap((x): ReactNode[] => {
      if (typeof x === 'string') return AROUND_ONE.has(node.el) ? [this.#make(x)] : this.#placed(x)
      if ('text' in x) return [x.text]
      if (!kind.slots.includes(x.slot)) no(`${node.el} with something as ${x.slot}`)
      const there = lay(x.inside)
      put(x.slot, there.length === 1 && isValidElement(there[0]) ? there[0] : there)
      return []
    })

    // Only pinned `<Icon>` elements are permitted inside slots/children of a sending place (no text, no `<Img>`, no other elements)
    const layIconsOnly = (all: readonly Inside[]): ReactNode[] => all.flatMap((x): ReactNode[] => {
      if (typeof x === 'string') {
        const child = this.#places.get(x)
        if (!child || child.el !== 'Icon') no(`sending place ${node.el} may not contain ${child?.el ?? 'unknown'} inside an icon slot`)
        return [this.#make(x)]
      }
      if ('text' in x) { no(`sending place ${node.el} may not contain untrusted text in an icon slot`) }
      if (!('slot' in x)) return []
      if (x.slot !== 'startIcon' && x.slot !== 'endIcon') no(`sending place ${node.el} may not populate slot ${x.slot}`)
      const icons = layIconsOnly(x.inside)
      put(x.slot, icons.length === 1 && isValidElement(icons[0]) ? icons[0] : icons)
      return []
    })

    // For ANY static sending place filled by `means`, the renderer owns its exact text!
    let inside: ReactNode[]
    if (node.sending && node.sending.kind !== 'sheet' && this.#sends(node)) {
      const label = node.sending.kind === 'form' ? (node.sending.sentence.confirm ?? node.sending.sentence.title) : node.sending.sentence.title
      props['data-sending'] = node.sending.kind
      props['lang'] = node.sending.sentence.lang
      if (node.el === 'IconButton' || node.el === 'RxIconButton') {
        props['aria-label'] = label
        inside = layIconsOnly(node.inside)
      } else if (node.el === 'Chip') {
        props['label'] = label
        inside = []
      } else if (node.el === 'Button' || node.el === 'Fab' || node.el === 'RxButton') {
        // Refuses whatever is no icon
        void layIconsOnly(node.inside.filter(x => typeof x === 'object' && 'slot' in x))
        inside = [label]
      } else {
        // Any other static sending element (e.g. CardActionArea, MenuItem, ListItemButton) gets exact `means` text only
        inside = [label]
      }
    } else {
      inside = lay(node.inside)
      if (node.why !== undefined && HOLDS_WHY.has(node.el)) inside.push(this.#why(at, node.why))
    }

    const comp = LOADED[kind.from]![node.el]
    const made = createElement(comp as ComponentType, props, ...inside)
    this.#made.set(at, made)
    return made
  }

  /** Material UI puts some names on boxes without a role, where no screen reader says them, and knows of no title in a drawer. */
  #name({ el, inside }: Node, props: Record<string, unknown>): void {
    const called = props['aria-label']
    if (el === 'Rating') {
      if (props['readOnly'] !== true) props['role'] = 'radiogroup'
      else if (typeof called === 'string') props['aria-label'] = `${called}: ${JSON.stringify(props['value'] ?? 0)} / ${JSON.stringify(props['max'] ?? 5)}`
    }
    if (!['Dialog', 'Drawer', 'Menu', 'Popover'].includes(el) || (el === 'Drawer' && (props['variant'] ?? 'temporary') !== 'temporary')) return
    const name = called ?? (el === 'Drawer' || el === 'Popover' ? this.#title(inside) : undefined)
    if (typeof name !== 'string' || name === '') return
    delete props['aria-label']
    props['slotProps'] = el === 'Menu' ? { list: { 'aria-label': name } } : { paper: { 'aria-label': name, ...(el === 'Popover' ? { role: 'dialog' } : {}) } }
  }
  #title(all: readonly Inside[]): string | undefined {
    for (const x of all) {
      const found = typeof x !== 'string' ? ('slot' in x ? this.#title(x.inside) : undefined) : this.#places.get(x)!.el === 'DialogTitle' ? this.#words(x) : this.#title(this.#places.get(x)!.inside)
      if (found !== undefined) return found
    }
    return undefined
  }

  #at(place: string): Element | null { return document.querySelector(`[data-ui="${CSS.escape(this.id + place)}"]`) }

  #find(place: string, by: 'value' | 'place', key: string): string | null {
    const look = (all: readonly Inside[]): string | null => {
      for (const x of all) {
        if (typeof x === 'string') { const { is, inside } = this.#places.get(x)!, found = is[by] === key && !is.off ? x : look(inside); if (found !== null) return found }
        else if ('slot' in x) { const found = look(x.inside); if (found !== null) return found }
      }
      return null
    }
    return look(this.#places.get(place)!.inside)
  }

  #say(at: string, name: string, event: Did['event'], sending: boolean, sendKind?: PlaceKind, hold: readonly [prop: string, value: unknown] | null = null): void {
    // NEVER allow deferred `userActivation` fallback for anything that sends a command
    if (!byHand(!sending && event[0] === 'tells', event[0] === 'moves', event[0] === 'tells' && elements[this.#places.get(at)!.el]!.typed === true)) return
    const root = this.#at(at)
    if (sending && event[0] !== 'moves' && name !== 'onEnter' && root && broughtIntoSight(root)) { this.#tell(AWAY); return }
    // Scoped dwell check: only on click/pointer sending places (exempting dragging, direct inputs, and Enter-to-submit while typing)
    if (sending && event[0] !== 'moves' && sendKind !== 'input' && name !== 'onEnter' && !this.#dwell.isStable(at, root)) { this.#tell(EARLY); return }
    if (event[0] === 'here' && root) this.#last = root
    const count = ++this.#count, { is } = this.#places.get(at)!
    if (hold && [...is.says, ...is.looks].some(([n]) => n === hold[0])) { this.#held.set(at, { prop: hold[0], value: hold[1], after: count }); this.#stale(at); this.#draw() }
    this.#cb.did(count, { at, name, event, drawn: this.#drawn, press: press(), read: sending && root ? this.#read(at, name, event, root) : null })
  }

  /** What stood where somebody acted, in the form that the Guard asks for (`Ui.Read`). */
  #read(at: string, name: string, event: Did['event'], root: Element): Read {
    const texts = (place: string | null, clear: boolean, strict = false): string[] => { const el = place === null ? null : this.#at(place); return el ? readable(el, clear, strict) : [] }
    if (event[0] === 'moves') {
      const onto = this.#find(at, 'place', event[2]), called = onto === null ? [] : this.#places.get(onto)!.is.says.map(([, text]) => text).filter(text => text !== ''), there = texts(onto, false)
      return ['drag', texts(this.#find(at, 'value', event[1]), false), called.length > 0 ? called.filter(text => there.includes(text)) : there]
    }
    if (event[0] === 'picks') return ['control', this.#called(at, texts(at, false)), texts(this.#find(at, 'value', event[1]), true).join(' ')]
    if (event[0] === 'tells') return ['control', this.#called(at, texts(at, true)), valued(event[1])]
    if (this.#places.get(at)!.sending?.kind !== 'form') return ['place', readable(root, true, true)]
    // The smallest part of the page that has all of the form in it
    const { title, fields } = this.#places.get(at)!.sending!.sentence, BUTTON = '[data-sending="form"]'
    let form = root
    for (let el: Element | null = root; el && !el.classList.contains('ui'); el = el.parentElement) {
      form = el
      const there = el.textContent ?? ''
      if ((name !== 'onEnter' || el.querySelector(BUTTON)) && there.includes(title) && fields.every(f => there.includes(f.label) || el.querySelector(`[aria-label="${CSS.escape(f.label)}"]`))) break
    }
    const button = name === 'onEnter' ? form.querySelector(BUTTON) : root
    return ['form', button ? readable(button, true, true) : [], this.#controls(form), readable(form, false)]
  }

  /** What a control is called, if that can be read. */
  #called(at: string, there: readonly string[]): string {
    const { is } = this.#places.get(at)!, called = is.says.find(([name]) => name === 'label')?.[1] ?? is.looks.find(([name]) => name === 'aria-label')?.[1][1]
    return typeof called === 'string' && there.includes(called) ? called : ''
  }

  /** The controls in a part of the page, and what each is set to. */
  #controls(within: Element): SentenceField[] {
    // A checkbox that a label holds is that label's
    const held = new Set([...this.#places.values()].flatMap(({ inside }) => inside.flatMap(x => (typeof x === 'object' && 'slot' in x && x.slot === 'control' ? x.inside.filter(y => typeof y === 'string') : []))))
    return [...this.#places].flatMap(([at, node]) => {
      if (held.has(at)) return []
      const kind = elements[node.el]!, how = kind.on['onChange']
      if (how === undefined || how === 'here' || how === 'moves') return []
      const el = this.#at(at)
      if (!el || !within.contains(el)) return []
      const now = this.#held.get(at)?.value, look = (name: string) => node.is.looks.find(([n]) => n === name)?.[1]
      let value: string
      if (kind.typed) value = el.querySelector<HTMLInputElement | HTMLTextAreaElement>('input, textarea:not([aria-hidden])')?.value ?? (now === undefined ? node.is.says.find(([n]) => n === 'value')?.[1] ?? '' : setTo(now))
      else if (how === 'picks') {
        const v = look('value')
        const key = typeof now === 'string' ? now : (v?.[0] === 'text' ? v[1] : node.is.value)
        const option = key === null ? null : this.#find(at, 'value', key)
        value = option === null ? '' : this.#words(option)
      }
      else if (how === 'flag') value = valued(['flag', el.querySelector<HTMLInputElement>('input[type=checkbox], input[type=radio]')?.checked ?? (typeof now === 'boolean' ? now : look('checked')?.[1] === true)])
      else value = now !== undefined ? setTo(now) : (v => (v ? valued(v) : ''))(look('value'))
      return [{ label: this.#called(at, readable(el, false)), value }]
    })
  }
  /** What an app says on an element, which needn't be on the screen, such as the options of a closed list. */
  #words(place: string): string {
    const all = (at: string): string[] => { const { is, inside } = this.#places.get(at)!; return [...is.says.map(([, text]) => text), ...lies(inside)] }
    const lies = (xs: readonly Inside[]): string[] => xs.flatMap(x => (typeof x === 'string' ? all(x) : 'text' in x ? [x.text] : lies(x.inside)))
    return all(place).filter(text => text !== '').join(' ')
  }
}

async function load(changed: Readonly<Record<string, Node>>): Promise<void> {
  const wanted = new Set(Object.values(changed).flatMap(({ el }) => (Object.hasOwn(elements, el) && !LOADED[elements[el]!.from] ? [elements[el]!.from] : [])))
  await Promise.all([...wanted].map(async from => { LOADED[from] = await LATER[from]!() }))
}

/**
 * Guard-rendered confirmation sheet in the browser's native Top Layer (`<dialog>` + `showModal()`). It lies beside the page, since a library hides all of the page from screen readers
 * while one of its own dialogs is open.
 */
function GuardSheet({ sheet, screen, vars }: { readonly sheet: PendingSheet; readonly screen: Screen; readonly vars: Vars | undefined }): ReactNode {
  const ref = useRef<HTMLDialogElement | null>(null), title = useId()
  useLayoutEffect(() => {
    const d = ref.current
    if (!d) return
    d.showModal()
    // Only what is closed while it is still in the page gives the focus back to where it was. So each sheet is a component of its own, which goes as a whole
    return () => { d.close() }
  }, [])
  const { sentence } = sheet
  return createPortal(createElement('dialog', {
    ref,
    className: 'ui-guard-sheet',
    style: vars,
    'aria-labelledby': title,
    'data-guard-sheet': sheet.id,
    onCancel: (e: Event) => { e.preventDefault(); screen.cancelSheet(sheet.id) },
    onClose: () => { screen.cancelSheet(sheet.id) },
  },
    // A long one scrolls, and keys scroll only what has the focus
    createElement('div', { className: 'ui-guard-said', lang: sentence.lang, role: 'group', 'aria-labelledby': title, tabIndex: 0 },
      createElement('h2', { className: 'ui-guard-title', id: title }, sentence.title),
      sentence.fields.length > 0 && createElement('dl', { className: 'ui-guard-fields' },
        ...sentence.fields.flatMap((f, i) => [createElement('dt', { key: `dt-${i}` }, f.label), createElement('dd', { key: `dd-${i}` }, f.value)]))),
    createElement('div', { className: 'ui-guard-actions' },
      createElement('button', { type: 'button', className: 'ui-guard-cancel', lang: 'en', onClick: () => screen.cancelSheet(sheet.id) }, 'Cancel'),
      createElement('button', { type: 'button', className: 'ui-guard-confirm', lang: sentence.lang, onClick: () => screen.confirmSheet(sheet.id, ref.current) }, sentence.confirm ?? sentence.title),
    ),
  ), document.body)
}

/** Colours and sizes that a page chose, for what lies beside it. */
type Vars = object

/**
 * Why a press did nothing. It is made anew each time, where screen readers hear it: in the dialog that is open over all else, or beside the page. In the page it would be hidden with it
 * while a library's dialog is open.
 */
function Trouble({ text, count }: { readonly text: string | null; readonly count: number }): ReactNode {
  const [into, setInto] = useState<Element | null>(null)
  useLayoutEffect(() => { setInto(text === null ? null : [...document.querySelectorAll('dialog:modal')].at(-1) ?? document.body) })
  return text === null || into === null ? null : createPortal(createElement('div', { key: count, role: 'alert', lang: 'en', className: 'ui-trouble-bar' }, text), into)
}

/** React ErrorBoundary around third-party UI libraries: any render crash immediately fails over to Fallback Display. */
class LibraryErrorBoundary extends Component<{ readonly onCrash: (reason: string) => void; readonly children?: ReactNode }, { readonly crashed: boolean }> {
  override state = { crashed: false }
  static getDerivedStateFromError(): { readonly crashed: boolean } { return { crashed: true } }
  override componentDidCatch(error: Error, _info: ErrorInfo): void { this.props.onCrash(error.message || 'Component library render error') }
  override render(): ReactNode { return this.state.crashed ? null : this.props.children }
}

/** The library's own blue is too light for small text on the page's grey, its red for text on a dark drawer, its focus can hardly be seen on a card, and it moves things for people who asked that nothing moves. */
const LOOKS: material.ThemeOptions = {
  colorSchemes: { light: { palette: { primary: { main: '#1565c0' } } }, dark: { palette: { error: { main: '#ff8a80' } } } }, typography: { button: { textTransform: 'none' }, overline: { textTransform: 'none' } },
  focusVisible: true, motion: { reducedMotion: 'system' },
  // What a field asks for is too pale to be read, and a line of a menu, with the reason on it, is cut off on a narrow screen
  components: { MuiInputBase: { styleOverrides: { input: { '&::placeholder': { opacity: 0.7 } } } }, MuiMenuItem: { styleOverrides: { root: { whiteSpace: 'normal' } } } },
}
/** In one piece: the library takes no `colorSchemes` from a second one. */
const themeOf = (chosen: UiTheme | undefined): material.Theme => {
  const own = chosen ? themeOfLibrary(chosen) : {}
  return material.enhanceHighContrast(material.createTheme({ ...LOOKS, ...own, typography: { ...LOOKS.typography as material.TypographyVariantsOptions, ...own.typography as material.TypographyVariantsOptions | undefined } }))
}

/** Until there is something to show. The first time a device also checks the app's proof, which takes a while. */
function Waiting(): ReactNode {
  const [long, setLong] = useState(false)
  useEffect(() => { const timer = setTimeout(() => { setLong(true) }, 1000); return () => { clearTimeout(timer) } }, [])
  return long ? createElement('p', { role: 'status', lang: 'en', style: { margin: '3rem 1.5rem', textAlign: 'center' } }, 'There is nothing to show yet. This device gets the app from the page\u2019s log, and the first time it also checks its proof.') : null
}

/** What a library lays beside the app's part of the page (menus, lists to choose from) is in the app's language too. */
const inIts = (lang: string, theme: material.Theme): material.Theme => (lang === '' ? theme : { ...theme, components: { ...theme.components,
  MuiPopover: { ...theme.components?.MuiPopover, defaultProps: { ...theme.components?.MuiPopover?.defaultProps, lang } }, MuiPopper: { ...theme.components?.MuiPopper, defaultProps: { ...theme.components?.MuiPopper?.defaultProps, lang } } } })

function Whole({ screen, theme, vars, pictures, container, again }: { readonly screen: Screen; readonly theme: material.Theme; readonly vars: Vars | undefined; readonly pictures: Pictures; readonly container: Element; readonly again: () => void }): ReactNode {
  const all = useSyncExternalStore(screen.on, screen.whole), lang = useSyncExternalStore(screen.on, () => screen.lang), its = useMemo(() => inIts(lang, theme), [lang, theme])
  useEffect(() => { screen.observeDwell() }, [all, screen])
  useEffect(() => {
    // Dialogs and menus lie beside the container, not in it. What changes or moves unnoticed is first noticed when somebody presses it, and that press would be lost
    const page = container.ownerDocument, settle = () => { screen.observeDwell() }, mo = new MutationObserver(settle), how = { capture: true, passive: true }, moves = ['transitionend', 'animationend', 'scroll']
    mo.observe(page.body, { childList: true, characterData: true, subtree: true })
    for (const name of moves) page.addEventListener(name, settle, how)
    page.defaultView?.addEventListener('resize', settle, how)
    return () => {
      mo.disconnect()
      for (const name of moves) page.removeEventListener(name, settle, how)
      page.defaultView?.removeEventListener('resize', settle, how)
    }
  }, [screen, container])
  useEffect(() => {
    // At once, since the same press may be on what lies below it
    const hush = (e: Event) => { if (e.isTrusted && screen.trouble !== null && (!(e instanceof KeyboardEvent) || ['Enter', ' ', 'Escape'].includes(e.key))) flushSync(() => { screen.hush() }) }, on = ['pointerdown', 'keydown', 'click']
    for (const name of on) addEventListener(name, hush, true)
    return () => { for (const name of on) removeEventListener(name, hush, true) }
  }, [screen])
  const content = screen.isFallback
    ? createElement(PicturesOf.Provider, { value: pictures }, all)
    : createElement(LibraryErrorBoundary, { onCrash: reason => screen.useFallback(reason) },
        createElement(material.ThemeProvider, { theme: its }, createElement(VarsOf.Provider, { value: vars }, createElement(PicturesOf.Provider, { value: pictures }, all))))
  return createElement('div', { className: 'ui-shell', lang: lang || undefined }, content,
    screen.empty && screen.trouble === null && createElement(Waiting),
    screen.sheet !== null && createElement(GuardSheet, { key: screen.sheet.id, sheet: screen.sheet, screen, vars }),
    createElement(Trouble, { text: screen.trouble, count: screen.troubles }),
    screen.newer && createElement('div', { role: 'status', lang: 'en', className: 'ui-newer-bar' }, 'There is a newer version. ', createElement('button', { type: 'button', onClick: again }, 'Use it')))
}

/**
 * The apps that people offer for this page beside its own, and what this person asks of whichever runs. It is the page's and no app's, so no app can speak for another one or for itself.
 * What somebody picks or asks for, their device checks before it runs.
 */
function OtherApps({ call }: { readonly call: (name: 'app.others' | 'app.choose' | 'app.ask', args: unknown[]) => Promise<unknown> }) {
  const [{ others, chosen, laws }, setOthers] = useState<Others>({ others: {}, chosen: null }), [says, setSays] = useState<string | null>(null)
  const group = useId(), busy = says?.endsWith('\u2026') === true
  const look = () => { call('app.others', []).then(it => { setOthers(it as Others) }).catch(() => {}) }
  useEffect(look, [])
  const list = Object.entries(others), gone = chosen !== null && !Object.hasOwn(others, chosen)
  if (laws === undefined && list.length === 0 && chosen === null) return null
  const does = (checks: boolean, no: string, name: 'app.choose' | 'app.ask', it: unknown) => {
    setSays(checks ? 'This device checks the proofs\u2026' : null)
    call(name, [it]).then(() => { setSays(null); look() }).catch((error: unknown) => { setSays(`${no}: ${error instanceof Error ? error.message : String(error)}`) })
  }
  const choice = (release: string | null, title: ReactNode, by: string | null) => createElement('li', { key: release ?? '' }, createElement('label', null,
    createElement('input', { type: 'radio', name: group, checked: chosen === release, disabled: busy, onChange: () => { does(release !== null, 'It is not used', 'app.choose', release) } }), ' ', title, by !== null && createElement('small', null, ` by ${by.slice(0, 8)}`)))
  const add = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (file) void file.arrayBuffer().then(bytes => { does(true, 'This law is not taken', 'app.ask', new Uint8Array(bytes)) })
  }
  return createElement('details', { className: 'ui-other-apps', lang: 'en', onToggle: look }, createElement('summary', null, 'The app of this page'),
    createElement('ul', null, choice(null, 'The page\u2019s own', null), ...list.map(([release, { title, by }]) => choice(release, createElement('bdi', null, `\u201c${title}\u201d`), by)), gone && choice(chosen, 'One that nobody offers any more', null)),
    laws !== undefined && createElement(Fragment, null, createElement('p', null, 'What you ask of any app here, beside what the page asks:'),
      createElement('ul', null, ...laws.map(law => createElement('li', { key: law }, createElement('code', null, law), ' ',
        createElement('button', { type: 'button', disabled: busy, onClick: () => { does(false, 'It stays', 'app.ask', law) } }, 'Take back'))),
        createElement('li', { key: '' }, createElement('label', null, 'Add a law from a file ', createElement('input', { type: 'file', accept: '.json', disabled: busy, onChange: add }))))),
    says !== null && createElement('p', { role: 'status' }, says))
}

/** What is proved of what runs here and what somebody has to trust, folded up. Like the list of apps it is the page's, so no app can say anything in it. */
function Proofs({ screen, call }: { readonly screen: Screen; readonly call: () => Promise<readonly Part[]> }) {
  const [parts, setParts] = useState<readonly Part[] | null>(null), [failed, setFailed] = useState<string | null>(null), [plain, setPlain] = useState(screen.isFallback)
  useEffect(() => screen.on(() => { setPlain(screen.isFallback) }), [screen])
  const look = () => { call().then(is => { setParts(is); setFailed(null) }).catch((error: unknown) => { setFailed(error instanceof Error ? error.message : String(error)) }) }
  const lines = parts && proofLines(summarize([...parts, screenPart(plain)])), list = (title: string, all: readonly string[]) => createElement(Fragment, null, createElement('p', null, title), createElement('ul', null, ...all.map(line => createElement('li', { key: line }, line))))
  return createElement('details', { className: 'ui-proofs', lang: 'en', onToggle: look }, createElement('summary', null, 'What is proved here, and what you have to trust'),
    lines && list('Proved:', lines.proved), lines && list('Trusted:', lines.trusted), failed !== null && createElement('p', { role: 'status' }, failed),
    createElement('button', { type: 'button', onClick: () => { if (plain) screen.exitFallback(); else screen.useFallback(null) } }, plain ? 'Draw it with the usual components' : 'Draw it plainly, without a library'))
}

const PICKED = 'chronolog-ui-lang'
/** The languages that somebody reads, best first: what they picked here, and then what their browser says. */
function reads(picked: string | null = null): readonly string[] {
  try { if (picked === null) picked = localStorage.getItem(PICKED); else localStorage.setItem(PICKED, picked) } catch { /* A page that may keep nothing asks the browser each time */ }
  return [...picked === null ? [] : [picked], ...navigator.languages]
}
/** What a language calls itself. */
const nameOf = (lang: string): string => { try { return new Intl.DisplayNames([lang], { type: 'language' }).of(lang) ?? lang } catch { return lang } }
/** Where somebody picks another language, if the owner has words in several. It is the page's and no app's. The Guard alone says what then stands on anything that sends. */
function Languages({ screen, pick }: { readonly screen: Screen; readonly pick: (lang: string) => void }): ReactNode {
  const lang = useSyncExternalStore(screen.on, () => screen.lang), langs = useSyncExternalStore(screen.on, () => screen.langs)
  if (langs.length < 2) return null
  return createElement('label', { className: 'ui-languages', lang: 'en' }, 'Language ',
    createElement('select', { value: lang, onChange: (e: ChangeEvent<HTMLSelectElement>) => { pick(e.target.value) } }, ...langs.map(l => createElement('option', { key: l, value: l, lang: l }, nameOf(l)))))
}

export interface Session { readonly extensions: { call(name: string, args: unknown[]): Promise<unknown>; subscribe(tell: (message: unknown) => void): () => void } }

/** Show the app that the page's Guard Worker serves (`provedApp`) in an element. */
export async function show(element: Element, session: Session, options: ScreenOptions = {}): Promise<() => void> {
  const { theme: chosen, fallback, approval } = options
  const theme = themeOf(chosen), vars = chosen && themeVars(chosen)
  if (vars && element instanceof HTMLElement) for (const [name, value] of Object.entries(vars)) element.style.setProperty(name, value)
  watchPresses()
  let closed = false, generation = 0
  let close = await start()
  async function start(): Promise<() => void> {
    const myGen = ++generation
    const tab = crypto.randomUUID(), screen = new Screen({
      did: (count, did) => { session.extensions.call('app.did', [tab, count, did]).catch((error: unknown) => console.error(error)) },
      confirm: (count, sheetId, press, read) => { session.extensions.call('app.confirm', [tab, count, sheetId, press, read]).catch((error: unknown) => console.error(error)) },
      cancel: sheetId => { session.extensions.call('app.cancel', [tab, sheetId]).catch((error: unknown) => console.error(error)) },
    }, { fallback }), root = createRoot(element), pictures = new Pictures(async hash => await session.extensions.call('app.picture', [tab, hash]) as Uint8Array | null)
    const sent = new SentList(most => session.extensions.call('app.sent', [tab, most]))
    const approvals = new Approvals((name, args) => session.extensions.call(name, args), tab, approval)
    let last = Promise.resolve()
    const deaf = session.extensions.subscribe(message => {
      if ((message as Partial<Asked> | null)?.askedOf === tab) { approvals.asked(message as Asked); return }
      if ((message as Partial<ToldOfSent> | null)?.sentOf === tab) { sent.take(message as ToldOfSent); return }
      const shown = message as Shown
      if ((message as Partial<Shown> | null)?.tab === tab) last = last.then(async () => {
        if (!screen.isFallback) {
          try { await load(shown.changed) } catch (error) { screen.useFallback(`Library chunk failed to load: ${error instanceof Error ? error.message : String(error)}`) }
        }
        screen.show(shown)
        pictures.again()
      }).catch((error: unknown) => console.error(error))
    })
    const cleanup = () => { deaf(); approvals.close(); root.unmount(); pictures.close(); session.extensions.call('app.close', [tab]).catch(() => {}) }
    const reload = () => {
      if (closed) return
      close()
      // It counts itself up at once, so this is the number of the one that starts here
      const next = start(), mine = generation
      next.then(
        end => { if (closed || mine !== generation) end(); else close = end },
        (error: unknown) => { console.error(error); if (!closed && mine === generation) element.textContent = `The app did not start again: ${error instanceof Error ? error.message : String(error)}. Load this page anew.` },
      )
    }
      element.classList.add('ui')
    // What is sent is what stood there, so nothing may put other words in their place. Dialogs and menus lie beside the element
    element.ownerDocument.body.setAttribute('translate', 'no')
    root.render([createElement(Whole, { key: 'app', screen, theme, vars, pictures, container: element, again: reload }), createElement(ApprovalSheet, { key: 'approval', approvals, vars }),
      createElement(Sent, { key: 'sent', list: sent }), createElement(Languages, { key: 'languages', screen, pick: lang => { session.extensions.call('app.speak', [tab, reads(lang)]).catch((error: unknown) => console.error(error)) } }), createElement(OtherApps, { key: 'others', call: (name, args) => session.extensions.call(name, args) }),
      createElement(Proofs, { key: 'proofs', screen, call: async () => await session.extensions.call('app.proofs', [tab]) as readonly Part[] })])
    try {
      // Before there is an app, which may not come
      await sent.ask(1)
      await session.extensions.call('app.open', [tab, reads()])
      await approvals.passkey()
    } catch (error) {
      cleanup()
      throw error
    }
    if (closed || myGen !== generation) {
      cleanup()
      return () => {}
    }
    return cleanup
  }
  return () => { if (closed) return; closed = true; close() }
}
