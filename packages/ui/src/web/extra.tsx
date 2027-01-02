/// <reference lib="dom" />
/**
 * Glue for what a library has only as hooks or render props (`Select`, `Search`, `DragArea`, `Draggable`, `Droppable`), with `<Img>` for pictures from the log and a few `<Icon>`s that
 * may stand beside the owner's words on what sends.
 */
import { Autocomplete, TextField } from '@mui/material'
import { Children, createContext, isValidElement, useContext, useEffect, useId, useRef, useSyncExternalStore, type ReactElement, type ReactNode } from 'react'
import { useButton, useDrag, useDrop, useFocusRing } from 'react-aria'
import { PicturesOf } from './pictures.js'
import { markTrustedDrop } from './seen.js'

type Option = ReactElement<{ readonly 'data-ui'?: string; readonly value?: unknown; readonly children?: ReactNode }>
const textOf = (node: ReactNode): string => Children.toArray(node).map(n => (isValidElement<{ children?: ReactNode }>(n) ? textOf(n.props.children) : typeof n === 'string' || typeof n === 'number' || typeof n === 'bigint' ? String(n) : '')).join('')
const MOST = 200

export interface SelectProps { label?: ReactNode; helperText?: ReactNode; value?: string; disabled?: boolean; error?: boolean; required?: boolean; size?: 'small' | 'medium'; variant?: 'outlined' | 'filled' | 'standard'; fullWidth?: boolean; sx?: Record<string, unknown>; children?: ReactNode; onChange?: (event: unknown, value: string) => void }
export const Select = ({ value = '', onChange, children, ...rest }: SelectProps) => <TextField {...rest} select value={value} onChange={event => onChange?.(event, event.target.value)}>{children}</TextField>

export interface SearchProps { 'aria-label'?: string; label?: ReactNode; helperText?: ReactNode; value?: string; placeholder?: string; disabled?: boolean; error?: boolean; size?: 'small' | 'medium'; variant?: 'outlined' | 'filled' | 'standard'; fullWidth?: boolean; sx?: Record<string, unknown>; children?: ReactNode; onChange?: (event: unknown, value: unknown) => void }
export function Search({ 'aria-label': called, label, helperText, value, placeholder, error = false, children, onChange, ...rest }: SearchProps) {
  const options = Children.toArray(children).filter((c): c is Option => isValidElement(c))
  return <Autocomplete {...rest} options={options} value={options.find(o => o.props.value === value) ?? null} getOptionLabel={o => textOf(o.props.children)} getOptionKey={o => String(o.props.value)} isOptionEqualToValue={(a, b) => a.props.value === b.props.value}
    filterOptions={(all, { inputValue, getOptionLabel }) => all.filter(o => getOptionLabel(o).toLowerCase().includes(inputValue.trim().toLowerCase())).slice(0, MOST)} onChange={(event, o) => { if (o) onChange?.(event, o.props.value) }}
    renderOption={({ key, ...props }, o) => <li key={key} {...props} data-ui={o.props['data-ui']}>{o.props.children}</li>} renderInput={params => <TextField {...params} {...(called === undefined ? {} : { slotProps: { ...params.slotProps, htmlInput: { ...params.slotProps.htmlInput, 'aria-label': called } } })} label={label} helperText={helperText} error={error} {...(placeholder === undefined ? {} : { placeholder })} />} />
}

const Dragging = createContext<{ from: string | null; drop(onto: string): void }>({ from: null, drop() {} })
export interface DragAreaProps { children?: ReactNode; onMove?: (what: string, onto: string) => void }
export function DragArea({ children, onMove, ...rest }: DragAreaProps) {
  const now = useRef({ onMove }), area = useRef({ from: null as string | null, drop(onto: string) { const { from } = area.current; area.current.from = null; if (from !== null && from !== onto) now.current.onMove?.(from, onto) } })
  now.current = { onMove }
  return <Dragging.Provider value={area.current}><div {...rest} className="ui-area">{children}</div></Dragging.Provider>
}
export interface DraggableProps { value: string; disabled?: boolean; children?: ReactNode }
export function Draggable({ value, disabled = false, children, ...rest }: DraggableProps) {
  const area = useContext(Dragging), btn = useRef<HTMLButtonElement>(null)
  const { dragProps, dragButtonProps, isDragging } = useDrag({ isDisabled: disabled, hasDragButton: true, getItems: () => [{ 'text/plain': '' }], getAllowedDropOperations: () => ['move'], onDragStart() { area.from = value } })
  const { buttonProps } = useButton({ ...dragButtonProps, 'aria-label': `Move ${textOf(children).trim()}`.trim(), isDisabled: disabled }, btn)
  const { focusProps, isFocusVisible } = useFocusRing()
  return (
    <div {...rest} {...dragProps} onFocus={focusProps.onFocus} onBlur={focusProps.onBlur} className="ui-draggable" data-dragging={isDragging || undefined} data-focus={isFocusVisible || undefined}>
      {children}
      {!disabled && <button type="button" ref={btn} lang="en" className="ui-handle" {...buttonProps}><svg aria-hidden viewBox="0 0 8 14"><path d="M2 2h.01M6 2h.01M2 7h.01M6 7h.01M2 12h.01M6 12h.01" /></svg></button>}
    </div>
  )
}
export interface DroppableProps { value: string; label?: ReactNode; disabled?: boolean; children?: ReactNode }
export function Droppable({ value, label, disabled = false, children, ...rest }: DroppableProps) {
  const area = useContext(Dragging), box = useRef<HTMLDivElement>(null), id = useId(), { dropProps, isDropTarget } = useDrop({ ref: box, isDisabled: disabled, getDropOperation: () => 'move', onDrop() { area.drop(value) } })
  const note = (e: { readonly nativeEvent: Event }) => { markTrustedDrop(e.nativeEvent.isTrusted) }
  return <div {...rest} {...dropProps} onDropCapture={note} onPointerUpCapture={note} onMouseUpCapture={note} onKeyDownCapture={note} ref={box} role="group" tabIndex={-1} {...(label === undefined ? {} : { 'aria-labelledby': id })} className="ui-droppable" data-over={isDropTarget || undefined}>{label !== undefined && <div id={id} className="ui-droppable-label">{label}</div>}{children}</div>
}

/** Pinned vector icon symbols (safe beside renderer-filled sending text; zero arbitrary SVG/HTML). */
const ICONS: Readonly<Record<string, string>> = {
  add: 'M12 5v14M5 12h14',
  check: 'M5 13l4 4L19 7',
  close: 'M6 6l12 12M18 6L6 18',
  delete: 'M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14',
  edit: 'M11 4H4v16h16v-7M18.5 2.5a2.12 2.12 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z',
  refresh: 'M21 12a9 9 0 1 1-2.64-6.36L21 8M21 3v5h-5',
  search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.35-4.35',
  send: 'M22 2L11 13M22 2l-7 20-4-9-9-4 20-7z',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
  warning: 'M12 9v4M12 17h.01M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z',
}
export interface IconProps { symbol: 'add' | 'check' | 'close' | 'delete' | 'edit' | 'refresh' | 'search' | 'send' | 'shield' | 'warning'; size?: number }
export function Icon({ symbol, size = 18 }: IconProps) {
  const d = ICONS[symbol] ?? ICONS['shield']!
  return <svg aria-hidden width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round"><path d={d} /></svg>
}

/** A picture from the log's public content, by its hash. Until it is here, or if it isn't there, it shows what it is of. */
export interface ImgProps { cas: string; alt: string; width?: number; height?: number }
export function Img({ cas, alt, width, height, ...rest }: ImgProps) {
  const pictures = useContext(PicturesOf), url = useSyncExternalStore(pictures.on, () => pictures.url(cas))
  useEffect(() => { void pictures.load(cas) }, [pictures, cas])
  return url === null ? <span {...rest} role="img" aria-label={alt}>{alt}</span> : <img {...rest} src={url} alt={alt} width={width} height={height} decoding="async" />
}
