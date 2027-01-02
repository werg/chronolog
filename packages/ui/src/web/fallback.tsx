/// <reference lib="dom" />
/**
 * Zero-library plain HTML Fallback Display.
 *
 * Rendered automatically if a UI library throws during render, fails to load a lazy chunk, or is
 * manually bypassed (`{ fallback: true }` / `?fallback=1`). Uses ZERO third-party UI libraries so a
 * broken or revoked component library can NEVER trap user funds, offers, or pool exits (`wayOut`).
 * Every sending place is still filled directly from the Guard's `means` and checked by `seen.ts`,
 * `Ui.Sentence.unread`, and `guard.wasm`.
 */
import { createElement, Fragment, useId, useLayoutEffect, useRef, type ReactNode } from 'react'
import type { Event, HandlerKind, Inside, Node, PlaceKind, Val } from '../app.js'
import type { Elements, Kind } from '../elements.js'
import { Icon, Img } from './extra.js'

export interface FallbackContext {
  readonly id: string
  readonly places: ReadonlyMap<string, Node>
  readonly top: readonly string[]
  readonly elements: Elements
  readonly held: ReadonlyMap<string, { readonly prop: string; readonly value: unknown }>
  readonly reason: string | null
  readonly onSay: (at: string, name: string, event: Event, sending: boolean, sendKind?: PlaceKind, hold?: readonly [prop: string, value: unknown] | null) => void
  readonly onResumeLibrary?: (() => void) | undefined
}

const isSend = (h: HandlerKind): boolean => h.startsWith('send')
const baseOf = (h: HandlerKind): 'here' | 'tells' | 'picks' | 'moves' =>
  h === 'sendHere' ? 'here' : h === 'sendTells' ? 'tells' : h === 'sendPicks' ? 'picks' : h === 'sendMoves' ? 'moves' : h

function toldVal(x: unknown): Val | null {
  if (typeof x === 'boolean') return ['flag', x]
  if (typeof x === 'string') return ['text', x.toWellFormed()]
  const m = typeof x === 'number' ? /^(-?\d+)(?:\.(\d+))?$/u.exec(String(x)) : null
  return m ? ['num', Number(m[1] + (m[2] ?? '')), m[2]?.length ?? 0] : null
}

/** What the browser holds, as a text. */
const setTo = (x: unknown): string => (typeof x === 'string' ? x : JSON.stringify(x) ?? '')
function lookVal(node: Node, name: string): string | number | boolean | undefined {
  const found = node.is.looks.find(([n]) => n === name)?.[1]
  if (!found) return undefined
  if (found[0] === 'num') return Number(found[1]) / 10 ** Number(found[2])
  return found[0] === 'list' || found[0] === 'fields' ? undefined : found[1]
}

function sayVal(node: Node, name: string): string | undefined {
  return node.is.says.find(([n]) => n === name)?.[1]
}

function textOfNode(places: ReadonlyMap<string, Node>, at: string): string {
  const n = places.get(at)
  if (!n) return ''
  const parts: string[] = [...n.is.says.map(([, t]) => t).filter(Boolean)]
  const walk = (xs: readonly Inside[]): void => {
    for (const x of xs) {
      if (typeof x === 'string') parts.push(textOfNode(places, x))
      else if ('text' in x) parts.push(x.text)
      else walk(x.inside)
    }
  }
  walk(n.inside)
  return parts.join(' ').trim()
}

function titleIn(places: ReadonlyMap<string, Node>, all: readonly Inside[]): string | undefined {
  for (const x of all) {
    const node = typeof x === 'string' ? places.get(x) : undefined
    const found = typeof x === 'string' ? (node?.el === 'DialogTitle' ? textOfNode(places, x) : node && titleIn(places, node.inside)) : 'slot' in x ? titleIn(places, x.inside) : undefined
    if (found !== undefined) return found
  }
  return undefined
}

/** What a table is made of. Without a library each of these is only a box, and its role says what it is. */
const ROLES: Readonly<Record<string, string>> = { Table: 'table', TableHead: 'rowgroup', TableBody: 'rowgroup', TableRow: 'row', TableCell: 'cell', RxTable: 'table', RxTableRow: 'row', RxTableCell: 'cell' }

/** Over the page: nothing behind it can be reached, Escape closes it, and the focus then goes back to where it was. */
function FallbackModal({ uiKey, name, onClose, children }: { readonly uiKey: string; readonly name: string; readonly onClose?: (() => void) | undefined; readonly children?: ReactNode }): ReactNode {
  const ref = useRef<HTMLDialogElement | null>(null)
  useLayoutEffect(() => {
    const d = ref.current
    if (!d) return
    d.showModal()
    return () => { d.close() }
  }, [])
  return (
    <dialog ref={ref} data-ui={uiKey} aria-label={name || undefined} className="ui-fb-modal" onCancel={e => { e.preventDefault(); onClose?.() }} onClose={() => { if (onClose) onClose(); else ref.current?.showModal() }}>
      {onClose && <div className="ui-fb-modal-bar"><button type="button" lang="en" className="ui-fb-btn" onClick={onClose}>Close</button></div>}
      {children}
    </dialog>
  )
}

function FallbackField({ label, value, type, multiline, disabled, onChange, onEnter, uiKey }: {
  readonly label: string
  readonly value: string
  readonly type: string
  readonly multiline: boolean
  readonly disabled: boolean
  readonly onChange?: (v: string) => void
  readonly onEnter?: (() => void) | undefined
  readonly uiKey: string
}): ReactNode {
  const inputId = useId()
  return (
    <div className="ui-fb-field" data-ui={uiKey}>
      {label !== '' && <label htmlFor={inputId} className="ui-fb-label">{label}</label>}
      {multiline
        ? <textarea id={inputId} className="ui-fb-input" rows={4} value={value} disabled={disabled} onChange={e => onChange?.(e.target.value)} />
        : <input id={inputId} className="ui-fb-input" type={type} value={value} disabled={disabled} onChange={e => onChange?.(e.target.value)} onKeyDown={e => { if (e.key === 'Enter' && !e.nativeEvent.isComposing && onEnter) { e.preventDefault(); onEnter() } }} />}
    </div>
  )
}

export function FallbackView(ctx: FallbackContext): ReactNode {
  const { id, places, top, elements, held, reason, onSay, onResumeLibrary } = ctx

  const renderNode = (at: string): ReactNode => {
    const node = places.get(at)
    if (!node) return null
    const kind: Kind | undefined = Object.hasOwn(elements, node.el) ? elements[node.el] : undefined
    const uiKey = id + at
    const is = node.is
    const h = held.get(at)

    // Closed modals/drawers/popovers/menus are hidden. Of what folds up its first line stays, by which it opens
    const folds = node.el === 'Accordion'
    if (kind?.opens && is.shut && !folds) return null

    const clickHandler = node.on.find(([n]) => n === 'onClick')
    const changeHandler = node.on.find(([n]) => n === 'onChange')
    const enterHandler = node.on.find(([n]) => n === 'onEnter')
    const closeHandler = node.on.find(([n]) => n === 'onClose')
    const moveHandler = node.on.find(([n]) => n === 'onMove')

    const renderInside = (xs: readonly Inside[]): ReactNode[] => xs.flatMap((x, i): ReactNode[] => {
      if (typeof x === 'string') return [renderNode(x)]
      if ('text' in x) return [x.text]
      return [createElement('span', { key: `slot-${i}`, className: 'ui-fb-slot' }, ...renderInside(x.inside))]
    })

    if (folds) {
      const [first, ...others] = node.inside, text = typeof first === 'string' ? textOfNode(places, first) : ''
      return (
        <section key={at} data-ui={uiKey} className="ui-fb-section">
          <button type="button" className="ui-fb-btn" aria-expanded={!is.shut} disabled={is.off || !changeHandler} onClick={() => { if (changeHandler) onSay(at, 'onChange', ['tells', ['flag', is.shut]], isSend(changeHandler[1]), changeHandler[2]) }}>{text || 'More'}</button>
          {!is.shut && renderInside(others)}
        </section>
      )
    }

    // 1. Pinned `<Icon>` and CAS `<Img>`
    if (node.el === 'Icon') {
      const sym = (lookVal(node, 'symbol') as 'shield') ?? 'shield'
      return <Icon key={at} symbol={sym} />
    }
    if (node.el === 'Img') {
      return <Img key={at} cas={String(lookVal(node, 'cas') ?? '')} alt={String(lookVal(node, 'alt') ?? '')} />
    }

    // 2. Safe outbound `<Link>` / `<RxLink>`
    const href = lookVal(node, 'href')
    if (typeof href === 'string' && /^https:\/\//u.test(href)) {
      return <a key={at} data-ui={uiKey} className="ui-fb-link" href={href} target="_blank" rel="noopener noreferrer">{renderInside(node.inside)}</a>
    }

    // 3. Static sending button (filled strictly from the Guard's `means` when not a confirmation sheet!)
    if (clickHandler && isSend(clickHandler[1])) {
      const sending = node.sending
      const disabled = is.off || sending === null
      const label = sending && sending.kind !== 'sheet'
        ? (sending.kind === 'form' ? (sending.sentence.confirm ?? sending.sentence.title) : sending.sentence.title)
        : (sayVal(node, 'label') ?? (renderInside(node.inside) as unknown as string))
      return (
        <Fragment key={at}>
          <button
            type="button"
            data-ui={uiKey}
            lang={sending && sending.kind !== 'sheet' ? sending.sentence.lang : undefined}
            data-sending={sending && sending.kind !== 'sheet' ? sending.kind : undefined}
            disabled={disabled}
            aria-describedby={node.why === undefined ? undefined : `${uiKey}-why`}
            className="ui-fb-btn ui-fb-btn-send"
            onClick={() => onSay(at, 'onClick', ['here'], true, clickHandler[2])}
          >
            {typeof label === 'string' && label !== '' ? label : textOfNode(places, at) || 'Continue'}
          </button>
          {node.why !== undefined && <span id={`${uiKey}-why`} lang={node.why.lang} className="ui-why">{node.why.text}</span>}
        </Fragment>
      )
    }

    // 4. Local clickable buttons/tabs/list items
    if (clickHandler && !changeHandler) {
      const lbl = sayVal(node, 'label'), called = lookVal(node, 'aria-label'), bare = !lbl && typeof called === 'string' && textOfNode(places, at) === ''
      return (
        <button
          key={at}
          type="button"
          data-ui={uiKey}
          disabled={is.off}
          className="ui-fb-btn"
          onClick={() => onSay(at, 'onClick', ['here'], false)}
        >
          {lbl ?? renderInside(node.inside)}{bare && called}
        </button>
      )
    }

    // 5. Typed text/date/password input (`TextField`, `Editor`, `RxTextField`)
    if (kind?.typed && changeHandler) {
      const label = sayVal(node, 'label') ?? String(lookVal(node, 'aria-label') ?? '')
      const val = h ? setTo(h.value) : (sayVal(node, 'value') ?? String(lookVal(node, 'value') ?? ''))
      const inputType = String(lookVal(node, 'type') ?? 'text')
      const multiline = lookVal(node, 'multiline') === true || node.el === 'Editor'
      const sending = isSend(changeHandler[1])
      return (
        <FallbackField
          key={at}
          uiKey={uiKey}
          label={label}
          value={val}
          type={inputType}
          multiline={multiline}
          disabled={is.off}
          onChange={next => {
            const v = toldVal(next)
            if (v) onSay(at, 'onChange', ['tells', v], sending, changeHandler[2], ['value', next])
          }}
          onEnter={enterHandler ? () => onSay(at, 'onEnter', ['here'], isSend(enterHandler[1]), enterHandler[2]) : undefined}
        />
      )
    }

    // 6. Checkbox / Switch (`flag`)
    if (changeHandler && kind?.on['onChange'] === 'flag') {
      const label = sayVal(node, 'label') ?? String(lookVal(node, 'aria-label') ?? '')
      const checked = h ? Boolean(h.value) : lookVal(node, 'checked') === true
      const sending = isSend(changeHandler[1])
      return (
        <label key={at} data-ui={uiKey} className="ui-fb-check">
          <input
            type="checkbox"
            checked={checked}
            disabled={is.off}
            onChange={e => onSay(at, 'onChange', ['tells', ['flag', e.target.checked]], sending, changeHandler[2], ['checked', e.target.checked])}
          />
          <span>{label}</span>
        </label>
      )
    }

    // 7. Numeric input (`Slider`, `Rating`, `RxSlider`)
    if (changeHandler && kind?.on['onChange'] === 'num') {
      const label = sayVal(node, 'label') ?? String(lookVal(node, 'aria-label') ?? 'Value')
      const cur = h ? Number(h.value) : Number(lookVal(node, 'value') ?? 0)
      const sending = isSend(changeHandler[1])
      return (
        <label key={at} data-ui={uiKey} className="ui-fb-field">
          <span className="ui-fb-label">{label}</span>
          <input
            type="number"
            className="ui-fb-input"
            value={Number.isFinite(cur) ? cur : 0}
            disabled={is.off}
            onChange={e => {
              const v = toldVal(Number(e.target.value))
              if (v) onSay(at, 'onChange', ['tells', v], sending, changeHandler[2], ['value', Number(e.target.value)])
            }}
          />
        </label>
      )
    }

    // 8. Pickers (`Tabs`, `Select`, `Search`, `RadioGroup`, `ToggleButtonGroup`, `RxTabs`, `RxSelect`)
    if (changeHandler && baseOf(changeHandler[1]) === 'picks') {
      const label = sayVal(node, 'label') ?? String(lookVal(node, 'aria-label') ?? '')
      const cur = h ? setTo(h.value) : (is.value ?? String(lookVal(node, 'value') ?? ''))
      const sending = isSend(changeHandler[1])
      const options: Array<{ readonly at: string; readonly key: string; readonly label: string; readonly disabled: boolean }> = []
      const collect = (xs: readonly Inside[]): void => {
        for (const x of xs) {
          if (typeof x === 'string') {
            const child = places.get(x)
            if (child?.is.value !== null && child?.is.value !== undefined) {
              options.push({ at: x, key: child.is.value, label: textOfNode(places, x) || child.is.value, disabled: child.is.off })
            } else if (child) {
              collect(child.inside)
            }
          } else if ('slot' in x) collect(x.inside)
        }
      }
      collect(node.inside)
      return (
        <div key={at} data-ui={uiKey} className="ui-fb-picker" role="group" aria-label={label || undefined}>
          {label !== '' && <span className="ui-fb-label">{label}</span>}
          <div className="ui-fb-row">
            {options.map(opt => (
              <button
                key={opt.at}
                type="button"
                data-ui={id + opt.at}
                disabled={is.off || opt.disabled}
                aria-pressed={cur === opt.key}
                className={`ui-fb-btn ${cur === opt.key ? 'ui-fb-btn-active' : ''}`}
                onClick={() => onSay(at, 'onChange', ['picks', opt.key], sending, changeHandler[2], ['value', opt.key])}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      )
    }

    // 9. Accessible plain fallback for `DragArea` (`onMove`): buttons to move any item to any lane
    if (moveHandler) {
      const sending = isSend(moveHandler[1])
      const items: Array<{ readonly at: string; readonly key: string; readonly label: string }> = []
      const lanes: Array<{ readonly at: string; readonly key: string; readonly label: string }> = []
      const scan = (xs: readonly Inside[]): void => {
        for (const x of xs) {
          if (typeof x === 'string') {
            const c = places.get(x)
            if (!c) continue
            if (c.is.place !== null) lanes.push({ at: x, key: c.is.place, label: sayVal(c, 'label') ?? c.is.place })
            if (c.is.value !== null) items.push({ at: x, key: c.is.value, label: textOfNode(places, x) || c.is.value })
            scan(c.inside)
          } else if ('slot' in x) scan(x.inside)
        }
      }
      scan(node.inside)
      return (
        <section key={at} data-ui={uiKey} className="ui-fb-section">
          {renderInside(node.inside)}
          {items.length > 0 && lanes.length > 0 && (
            <div className="ui-fb-moves">
              {items.map(it => (
                <div key={it.at} className="ui-fb-row" role="group" aria-labelledby={`${id}${it.at}-move`}>
                  <span id={`${id}${it.at}-move`}><span lang="en">Move</span> <strong>{it.label}</strong> <span lang="en">to:</span></span>
                  {lanes.map(ln => (
                    <button key={ln.at} type="button" className="ui-fb-btn" onClick={() => onSay(at, 'onMove', ['moves', it.key, ln.key], sending, moveHandler[2])}>
                      {ln.label}
                    </button>
                  ))}
                </div>
              ))}
            </div>
          )}
        </section>
      )
    }

    // 10. Open modal / drawer (rendered as a top-layer modal `<dialog>` so background siblings are inert)
    if (is.modal && !is.shut) {
      return (
        <FallbackModal key={at} uiKey={uiKey} name={String(lookVal(node, 'aria-label') ?? sayVal(node, 'title') ?? titleIn(places, node.inside) ?? textOfNode(places, at)).slice(0, 120)}
          onClose={closeHandler ? () => onSay(at, 'onClose', ['here'], false) : undefined}>
          {sayVal(node, 'title') && <h2 className="ui-fb-heading">{sayVal(node, 'title')}</h2>}
          {renderInside(node.inside)}
        </FallbackModal>
      )
    }

    // 11. Generic container / text / alert / divider — render EVERY `is.says` text prop so nothing is ever lost
    if (node.el === 'Divider' || node.el === 'RxSeparator') return <hr key={at} data-ui={uiKey} className="ui-fb-hr" />
    const title = sayVal(node, 'title')
    const sub = sayVal(node, 'subheader')
    const extraSays = is.says.filter(([k, v]) => k !== 'title' && k !== 'subheader' && v !== '')
    const isAlert = node.el === 'Alert' || node.el === 'RxAlert'
    const heads = node.el === 'DialogTitle' || /^h[1-6]$/u.test(String(lookVal(node, 'variant') ?? '')), role = isAlert ? 'alert' : heads ? 'heading' : ROLES[node.el]
    return (
      <div key={at} data-ui={uiKey} role={role} aria-level={heads && !isAlert ? 2 : undefined} className={isAlert ? 'ui-fb-alert' : 'ui-fb-box'}>
        {title && <h3 className="ui-fb-heading">{title}</h3>}
        {sub && <p className="ui-fb-sub">{sub}</p>}
        {extraSays.map(([k, v], i) => <span key={`${k}-${i}`} className="ui-fb-chip">{v}</span>)}
        {renderInside(node.inside)}
        {closeHandler && (
          <button type="button" lang="en" className="ui-fb-btn" aria-label="Close" onClick={() => onSay(at, 'onClose', ['here'], false)}>Close</button>
        )}
      </div>
    )
  }

  return (
    <main className="ui-fb-root" data-fallback="true">
      <div role="status" lang="en" className="ui-fb-banner">
        <strong>Plain fallback display</strong>
        <span>{reason ? ` — ${reason}. All Guard checks remain active.` : ' — zero-library mode active; all Guard checks remain enforced.'}</span>
        {onResumeLibrary && (
          <button type="button" className="ui-fb-btn" onClick={onResumeLibrary}>Try standard display</button>
        )}
      </div>
      {top.map(renderNode)}
    </main>
  )
}
