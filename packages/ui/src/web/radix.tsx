/// <reference lib="dom" />
/**
 * Second generated UI library: official Radix UI primitives (`@radix-ui/react-*`) + Tailwind-style
 * design tokens.
 *
 * Its component table (`lean/Ui/radix.json`) is generated automatically from these TypeScript
 * `.d.ts` declarations by the exact same `elements.ts` extractor that generates Material UI's
 * `elements.json`. Any Lean app can write JSX with these `Rx*` components under the exact same
 * `CommandGuard`, `Ui.Sentence.unread`, `guard.wasm`, `seen.ts`, and origin-less `apart.ts` Worker.
 */
import * as RxCheckboxPrim from '@radix-ui/react-checkbox'
import * as RxDialogPrim from '@radix-ui/react-dialog'
import * as RxSelectPrim from '@radix-ui/react-select'
import * as RxSeparatorPrim from '@radix-ui/react-separator'
import * as RxSliderPrim from '@radix-ui/react-slider'
import * as RxSwitchPrim from '@radix-ui/react-switch'
import * as RxTabsPrim from '@radix-ui/react-tabs'
import { Children, isValidElement, useContext, useId, useLayoutEffect, useRef, useState, type CSSProperties, type ReactElement, type ReactNode } from 'react'
import { VarsOf } from './vars.js'

export interface RxLayoutProps {
  sx?: Record<string, unknown>
  children?: ReactNode
}

const sxToStyle = (sx?: Record<string, unknown>): CSSProperties | undefined => {
  if (!sx) return undefined
  const out: Record<string, unknown> = {}
  const unwrap = (v: unknown): unknown => {
    if (v !== null && typeof v === 'object' && !Array.isArray(v)) {
      const r = v as Record<string, unknown>
      return r['md'] ?? r['sm'] ?? r['xs'] ?? r['lg'] ?? Object.values(r)[0]
    }
    return v
  }
  const sp = (v: unknown) => { const u = unwrap(v); return typeof u === 'number' ? `${u * 8}px` : u }
  for (const [k, raw] of Object.entries(sx)) {
    const v = unwrap(raw)
    if (k === 'p') out['padding'] = sp(v)
    else if (k === 'px') { out['paddingLeft'] = sp(v); out['paddingRight'] = sp(v) }
    else if (k === 'py') { out['paddingTop'] = sp(v); out['paddingBottom'] = sp(v) }
    else if (k === 'pt') out['paddingTop'] = sp(v)
    else if (k === 'pb') out['paddingBottom'] = sp(v)
    else if (k === 'pl') out['paddingLeft'] = sp(v)
    else if (k === 'pr') out['paddingRight'] = sp(v)
    else if (k === 'm') out['margin'] = sp(v)
    else if (k === 'mx') { out['marginLeft'] = sp(v); out['marginRight'] = sp(v) }
    else if (k === 'my') { out['marginTop'] = sp(v); out['marginBottom'] = sp(v) }
    else if (k === 'mt') out['marginTop'] = sp(v)
    else if (k === 'mb') out['marginBottom'] = sp(v)
    else if (k === 'ml') out['marginLeft'] = sp(v)
    else if (k === 'mr') out['marginRight'] = sp(v)
    else if (k === 'gap') out['gap'] = sp(v)
    else if (k === 'rowGap') out['rowGap'] = sp(v)
    else if (k === 'columnGap') out['columnGap'] = sp(v)
    else if (k === 'bgcolor') out['backgroundColor'] = v
    else out[k] = v
  }
  return out
}

/** The name that an app gives a control, for what of it has a role, and the rest for the box around it. */
function named(props: object): readonly [called: string | undefined, rest: object] {
  const { 'aria-label': called, ...rest } = props as { readonly 'aria-label'?: string }
  return [called, rest]
}

export interface RxBoxProps extends RxLayoutProps { maxWidth?: 'xs' | 'sm' | 'md' | 'lg' }
export function RxBox({ maxWidth, sx, children, ...rest }: RxBoxProps) {
  const max = maxWidth === 'xs' ? 444 : maxWidth === 'sm' ? 600 : maxWidth === 'md' ? 900 : maxWidth === 'lg' ? 1200 : undefined
  return <div {...rest} className="ui-rx-box" style={{ ...(max ? { maxWidth: max, margin: '0 auto', padding: '0 16px' } : {}), ...sxToStyle(sx) }}>{children}</div>
}

export interface RxStackProps extends RxLayoutProps { direction?: 'row' | 'column'; spacing?: number }
export function RxStack({ direction = 'column', spacing = 2, sx, children, ...rest }: RxStackProps) {
  return <div {...rest} className="ui-rx-stack" style={{ display: 'flex', flexDirection: direction, gap: `${spacing * 8}px`, ...sxToStyle(sx) }}>{children}</div>
}

export interface RxCardProps extends RxLayoutProps { title?: ReactNode; subheader?: ReactNode }
export function RxCard({ title, subheader, sx, children, ...rest }: RxCardProps) {
  return (
    <section {...rest} className="ui-rx-card" style={sxToStyle(sx)}>
      {(title !== undefined || subheader !== undefined) && (
        <header className="ui-rx-card-header">
          {title !== undefined && <h3 className="ui-rx-card-title">{title}</h3>}
          {subheader !== undefined && <p className="ui-rx-card-sub">{subheader}</p>}
        </header>
      )}
      <div className="ui-rx-card-content">{children}</div>
    </section>
  )
}

export interface RxTextProps extends RxLayoutProps { variant?: 'h4' | 'h5' | 'h6' | 'body1' | 'body2' | 'overline'; muted?: boolean }
export function RxText({ variant = 'body1', muted = false, sx, children, ...rest }: RxTextProps) {
  const cls = `ui-rx-typo ui-rx-typo-${variant} ${muted ? 'ui-rx-muted' : ''}`.trim()
  if (variant === 'h4') return <h2 {...rest} className={cls} style={sxToStyle(sx)}>{children}</h2>
  if (variant === 'h5') return <h3 {...rest} className={cls} style={sxToStyle(sx)}>{children}</h3>
  if (variant === 'h6') return <h4 {...rest} className={cls} style={sxToStyle(sx)}>{children}</h4>
  return <p {...rest} className={cls} style={sxToStyle(sx)}>{children}</p>
}

export interface RxButtonProps {
  variant?: 'contained' | 'outlined' | 'text'
  tone?: 'primary' | 'error' | 'neutral'
  disabled?: boolean
  startIcon?: ReactNode
  endIcon?: ReactNode
  sx?: Record<string, unknown>
  children?: ReactNode
  onClick?: () => void
}
export function RxButton({ variant = 'contained', tone = 'primary', disabled = false, startIcon, endIcon, sx, children, onClick, ...rest }: RxButtonProps) {
  return (
    <button {...rest} type="button" disabled={disabled} onClick={onClick} className={`ui-rx-btn ui-rx-btn-${variant} ui-rx-btn-${tone}`} style={sxToStyle(sx)}>
      {startIcon}{children}{endIcon}
    </button>
  )
}

export interface RxIconButtonProps {
  disabled?: boolean
  sx?: Record<string, unknown>
  children?: ReactNode
  onClick?: () => void
}
export function RxIconButton({ disabled = false, sx, children, onClick, ...rest }: RxIconButtonProps) {
  return <button {...rest} type="button" disabled={disabled} onClick={onClick} className="ui-rx-icon-btn" style={sxToStyle(sx)}>{children}</button>
}

export interface RxTextFieldProps {
  label?: ReactNode
  helperText?: ReactNode
  value?: string
  placeholder?: string
  type?: 'text' | 'search' | 'email' | 'url' | 'tel' | 'number' | 'date' | 'time' | 'password'
  multiline?: boolean
  disabled?: boolean
  error?: boolean
  sx?: Record<string, unknown>
  onChange?: (event: unknown, value: string) => void
  onEnter?: () => void
}
export function RxTextField({ label, helperText, value = '', placeholder, type = 'text', multiline = false, disabled = false, error = false, sx, onChange, ...rest }: RxTextFieldProps) {
  const id = useId()
  // These are for the control inside, and say nothing on the box around it
  const { onKeyDown, inputMode, 'aria-label': called, 'aria-describedby': why, ...outer } = rest as Record<string, unknown>
  const control = { inputMode, 'aria-label': called, 'aria-invalid': error || undefined, 'aria-describedby': [helperText === undefined ? undefined : `${id}-help`, why].filter(Boolean).join(' ') || undefined } as object
  return (
    <div {...outer} className={`ui-rx-field ${error ? 'ui-rx-field-err' : ''}`} style={sxToStyle(sx)}>
      {label !== undefined && <label htmlFor={id} className="ui-rx-label">{label}</label>}
      {multiline
        ? <textarea {...control} id={id} className="ui-rx-input" rows={4} value={value} placeholder={placeholder} disabled={disabled} onChange={e => onChange?.(e, e.target.value)} />
        : <input {...control} id={id} className="ui-rx-input" type={type} value={value} placeholder={placeholder} disabled={disabled} onChange={e => onChange?.(e, e.target.value)} onKeyDown={onKeyDown as never} />}
      {helperText !== undefined && <span id={`${id}-help`} className="ui-rx-helper">{helperText}</span>}
    </div>
  )
}

export interface RxTabsProps {
  value?: string
  children?: ReactNode
  onChange?: (event: unknown, value: string) => void
}
export function RxTabs({ value, onChange, children, ...all }: RxTabsProps) {
  const [called, rest] = named(all)
  return (
    <RxTabsPrim.Root {...rest} value={value} onValueChange={v => onChange?.(null, v)} className="ui-rx-tabs-root">
      <RxTabsPrim.List aria-label={called} className="ui-rx-tabs">{children}</RxTabsPrim.List>
    </RxTabsPrim.Root>
  )
}

export interface RxTabProps {
  value: string
  label?: ReactNode
  disabled?: boolean
}
export function RxTab({ value, label, disabled = false, ...rest }: RxTabProps) {
  // What a tab shows lies anywhere in the app, and not in the part that the library would name here
  return <RxTabsPrim.Trigger {...rest} aria-controls={undefined} value={value} disabled={disabled} className="ui-rx-tab">{label}</RxTabsPrim.Trigger>
}

export interface RxDialogProps {
  open?: boolean
  title?: ReactNode
  children?: ReactNode
  onClose?: () => void
}
export function RxDialog({ open = false, title, onClose, children, ...rest }: RxDialogProps) {
  const vars = useContext(VarsOf), from = useRef<Element | null>(null)
  const preventIfGuardSheet = (event: { preventDefault(): void; target?: EventTarget | null }) => {
    const t = event.target instanceof Element ? event.target : null
    if (t?.closest('dialog.ui-guard-sheet') || document.querySelector('dialog.ui-guard-sheet[open]')) {
      event.preventDefault()
    }
  }
  // The library hears it first, and would close this dialog and not the sheet over it. Once it is held back the browser closes nothing either
  const escape = (event: KeyboardEvent) => {
    const sheet = [...document.querySelectorAll('dialog.ui-guard-sheet[open]')].at(-1)
    if (sheet) { event.preventDefault(); sheet.dispatchEvent(new Event('cancel', { cancelable: true })) }
  }
  return (
    <RxDialogPrim.Root open={open} onOpenChange={next => { if (!next) onClose?.() }}>
      <RxDialogPrim.Portal>
        <RxDialogPrim.Overlay className="ui-rx-modal-backdrop" />
        <RxDialogPrim.Content aria-describedby={undefined} {...rest} style={vars} className="ui-rx-modal" onPointerDownOutside={preventIfGuardSheet} onInteractOutside={preventIfGuardSheet} onEscapeKeyDown={escape}
          // The library gives the focus back only to a button of its own
          onOpenAutoFocus={() => { from.current = document.activeElement }} onCloseAutoFocus={event => { event.preventDefault(); if (from.current instanceof HTMLElement) from.current.focus() }}>
          {title !== undefined && <RxDialogPrim.Title className="ui-rx-modal-title">{title}</RxDialogPrim.Title>}
          {children}
        </RxDialogPrim.Content>
      </RxDialogPrim.Portal>
    </RxDialogPrim.Root>
  )
}

export interface RxCheckboxProps {
  label?: ReactNode
  checked?: boolean
  disabled?: boolean
  onChange?: (event: unknown, checked: boolean) => void
}
export function RxCheckbox({ label, checked = false, disabled = false, onChange, ...all }: RxCheckboxProps) {
  const id = useId(), [called, rest] = named(all)
  return (
    <div {...rest} className="ui-rx-check-row">
      <RxCheckboxPrim.Root id={id} aria-label={called} className="ui-rx-check-box" checked={checked} disabled={disabled} onCheckedChange={v => onChange?.(null, v === true)}>
        <RxCheckboxPrim.Indicator className="ui-rx-check-ind">✓</RxCheckboxPrim.Indicator>
      </RxCheckboxPrim.Root>
      {label !== undefined && <label htmlFor={id} className="ui-rx-check-label">{label}</label>}
    </div>
  )
}

export interface RxSwitchProps {
  label?: ReactNode
  checked?: boolean
  disabled?: boolean
  onChange?: (event: unknown, checked: boolean) => void
}
export function RxSwitch({ label, checked = false, disabled = false, onChange, ...all }: RxSwitchProps) {
  const id = useId(), [called, rest] = named(all)
  return (
    <div {...rest} className="ui-rx-check-row">
      <RxSwitchPrim.Root id={id} aria-label={called} className="ui-rx-switch-root" checked={checked} disabled={disabled} onCheckedChange={v => onChange?.(null, v)}>
        <RxSwitchPrim.Thumb className="ui-rx-switch-thumb" />
      </RxSwitchPrim.Root>
      {label !== undefined && <label htmlFor={id} className="ui-rx-check-label">{label}</label>}
    </div>
  )
}

export interface RxSliderProps {
  label?: ReactNode
  value?: number
  min?: number
  max?: number
  step?: number
  disabled?: boolean
  onChange?: (event: unknown, value: number) => void
}
export function RxSlider({ label, value = 0, min = 0, max = 100, step = 1, disabled = false, onChange, ...all }: RxSliderProps) {
  const [called, rest] = named(all), lbl = called ?? (typeof label === 'string' ? label : undefined)
  return (
    <div {...rest} className="ui-rx-slider-wrap">
      {label !== undefined && <span className="ui-rx-label">{label}</span>}
      <RxSliderPrim.Root className="ui-rx-slider-root" value={[value]} min={min} max={max} step={step} disabled={disabled} onValueChange={v => { if (v[0] !== undefined) onChange?.(null, v[0]) }}>
        <RxSliderPrim.Track className="ui-rx-slider-track">
          <RxSliderPrim.Range className="ui-rx-slider-range" />
        </RxSliderPrim.Track>
        <RxSliderPrim.Thumb className="ui-rx-slider-thumb" aria-label={lbl} />
      </RxSliderPrim.Root>
    </div>
  )
}

export interface RxOptionProps { value: string; disabled?: boolean; children?: ReactNode }
export function RxOption({ value, disabled = false, children, ...rest }: RxOptionProps) {
  return (
    <RxSelectPrim.Item {...rest} value={value} disabled={disabled} className="ui-rx-select-item">
      <RxSelectPrim.ItemText>{children}</RxSelectPrim.ItemText>
    </RxSelectPrim.Item>
  )
}

export interface RxSelectProps {
  /** Of its list too, which lies beside the page. */
  lang?: string
  label?: ReactNode
  value?: string
  placeholder?: string
  disabled?: boolean
  children?: ReactNode
  onChange?: (event: unknown, value: string) => void
}
export function RxSelect({ label, value = '', placeholder = 'Choose…', disabled = false, children, onChange, lang, ...all }: RxSelectProps) {
  const id = useId(), [called, rest] = named(all), vars = useContext(VarsOf), [open, setOpen] = useState(false)
  // The library hides the rest of the page from screen readers while the list is open, but leaves all of it to be focused there
  useLayoutEffect(() => {
    if (!open) return
    const behind = [...document.body.children].filter((el): el is HTMLElement => el instanceof HTMLElement && !el.inert && el.querySelector('.ui-rx-select-content') === null)
    for (const el of behind) el.inert = true
    return () => { for (const el of behind) el.inert = false }
  }, [open])
  const items = Children.toArray(children).filter((c): c is ReactElement<RxOptionProps> => isValidElement(c))
  return (
    <div {...rest} lang={lang} className="ui-rx-field">
      {label !== undefined && <label htmlFor={id} className="ui-rx-label">{label}</label>}
      <RxSelectPrim.Root open={open} onOpenChange={setOpen} value={value} disabled={disabled} onValueChange={v => onChange?.(null, v)}>
        <RxSelectPrim.Trigger id={id} className="ui-rx-select-trigger" aria-label={called ?? (typeof label === 'string' ? label : undefined)}>
          <RxSelectPrim.Value placeholder={placeholder} />
          <RxSelectPrim.Icon>▾</RxSelectPrim.Icon>
        </RxSelectPrim.Trigger>
        <RxSelectPrim.Portal>
          <RxSelectPrim.Content lang={lang} style={vars} className="ui-rx-select-content" position="popper">
            <RxSelectPrim.Viewport>{items}</RxSelectPrim.Viewport>
          </RxSelectPrim.Content>
        </RxSelectPrim.Portal>
      </RxSelectPrim.Root>
    </div>
  )
}

export interface RxAlertProps {
  severity?: 'info' | 'success' | 'warning' | 'error'
  title?: ReactNode
  children?: ReactNode
  onClose?: () => void
}
export function RxAlert({ severity = 'info', title, onClose, children, ...rest }: RxAlertProps) {
  return (
    <div {...rest} role="alert" className={`ui-rx-alert ui-rx-alert-${severity}`}>
      <div className="ui-rx-alert-body">
        {title !== undefined && <strong className="ui-rx-alert-title">{title}</strong>}
        <div>{children}</div>
      </div>
      {onClose && <button type="button" className="ui-rx-alert-close" aria-label="Close" onClick={onClose}>×</button>}
    </div>
  )
}

export interface RxSeparatorProps { orientation?: 'horizontal' | 'vertical' }
export function RxSeparator({ orientation = 'horizontal', ...rest }: RxSeparatorProps) {
  return <RxSeparatorPrim.Root {...rest} orientation={orientation} className="ui-rx-divider" />
}

export interface RxLinkProps { href?: string; children?: ReactNode }
export function RxLink({ href, children, ...rest }: RxLinkProps) {
  return <a {...rest} href={href} className="ui-rx-link">{children}</a>
}

export interface RxBadgeProps { tone?: 'neutral' | 'primary' | 'success' | 'warning' | 'error'; children?: ReactNode }
export function RxBadge({ tone = 'neutral', children, ...rest }: RxBadgeProps) {
  return <span {...rest} className={`ui-rx-badge ui-rx-badge-${tone}`}>{children}</span>
}

export interface RxChipProps { label?: ReactNode; tone?: 'neutral' | 'primary' | 'success' | 'warning' | 'error'; onDelete?: () => void }
export function RxChip({ label, tone = 'neutral', onDelete, ...rest }: RxChipProps) {
  return (
    <span {...rest} className={`ui-rx-chip ui-rx-chip-${tone}`}>
      <span>{label}</span>
      {onDelete && <button type="button" className="ui-rx-chip-delete" aria-label="Remove" onClick={onDelete}>×</button>}
    </span>
  )
}

export interface RxProgressProps { value?: number; max?: number; label?: ReactNode }
export function RxProgress({ value = 0, max = 100, label, ...all }: RxProgressProps) {
  const id = useId(), [called, rest] = named(all)
  const pct = max > 0 ? Math.max(0, Math.min(100, Math.round((value / max) * 100))) : 0
  return (
    <div {...rest} className="ui-rx-progress-wrap">
      {label !== undefined && <span id={id} className="ui-rx-label">{label}</span>}
      <div role="progressbar" aria-label={called} aria-labelledby={label === undefined ? undefined : id} aria-valuenow={value} aria-valuemin={0} aria-valuemax={max} className="ui-rx-progress-track">
        <div className="ui-rx-progress-fill" style={{ width: `${pct}%` }} />
      </div>
    </div>
  )
}

export interface RxTableProps { children?: ReactNode }
export function RxTable({ children, ...rest }: RxTableProps) {
  return <table {...rest} className="ui-rx-table"><tbody>{children}</tbody></table>
}

export interface RxTableRowProps { children?: ReactNode }
export function RxTableRow({ children, ...rest }: RxTableRowProps) {
  return <tr {...rest} className="ui-rx-table-row">{children}</tr>
}

export interface RxTableCellProps { align?: 'left' | 'right' | 'center'; header?: boolean; children?: ReactNode }
export function RxTableCell({ align = 'left', header = false, children, ...rest }: RxTableCellProps) {
  return header
    ? <th {...rest} style={{ textAlign: align }} className="ui-rx-table-cell ui-rx-table-header">{children}</th>
    : <td {...rest} style={{ textAlign: align }} className="ui-rx-table-cell">{children}</td>
}

export interface RxAccordionProps { title?: ReactNode; open?: boolean; children?: ReactNode }
export function RxAccordion({ title, open = false, children, ...rest }: RxAccordionProps) {
  return (
    <details {...rest} open={open} className="ui-rx-accordion">
      {title !== undefined && <summary className="ui-rx-accordion-summary">{title}</summary>}
      <div className="ui-rx-accordion-body">{children}</div>
    </details>
  )
}

export interface RxTooltipProps { title?: string; children?: ReactNode }
export function RxTooltip({ title, children, ...rest }: RxTooltipProps) {
  return <span {...rest} title={title} className="ui-rx-tooltip">{children}</span>
}
