/**
 * What the libraries' own types say of their elements, as a table: `tools/build-ui-lean.ts --update` writes it to lean/Ui/elements.json. By it Lean knows what an app may write (`Ui/Jsx.lean`), and a tab what it
 * may draw (`web/screen.ts`). It has what is plain: numbers, texts, choices, and what somebody can do. All else a library has, such as functions, references and pieces of HTML, isn't in it, so an app can't reach it.
 */
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

/** What a plain value may be. `text`: any text; `style`: see `STYLES`. */
export type Shape = 'flag' | 'num' | 'text' | 'style' | { readonly one: readonly string[] } | { readonly list: Shape } | { readonly has: Readonly<Record<string, Shape>> } | { readonly any: readonly Shape[] }
/**
 * What somebody did, and what the library says with it.
 *   here     nothing that counts
 *   flag, num, text   what is set there now
 *   picks    which of those in it
 *   moves    which of those in it, and over which other
 */
export type Says = 'here' | 'flag' | 'num' | 'text' | 'picks' | 'moves'
export interface Kind {
  readonly from: string
  readonly looks: Readonly<Record<string, Shape>>
  /** Where others can stand in it, beside `children`: what stands there can be read. */
  readonly slots: readonly string[]
  readonly on: Readonly<Record<string, Says>>
  /** It can be switched off, by `disabled`. */
  readonly off?: true
  /** By this prop it shows what lies in it. */
  readonly opens?: string
  /** Whether this element masks background siblings when open. */
  readonly modal?: true
  /** It shows what lies in it only while somebody chooses. */
  readonly closed?: true
  /** The prop that says which one it is among others. */
  readonly known?: string
  /** The prop that says which place it is, for others to be put there. */
  readonly place?: string
  /** `value` is what somebody has typed there. */
  readonly typed?: true
}
export type Elements = Readonly<Record<string, Kind>>
/** What elements.json holds. */
export interface Table { readonly styles: readonly string[]; readonly elements: Elements }

/** Beside these files each library is taken as a whole. A name that two have is the first one's. */
export const LIBRARIES = ['./extra.js', './editor.js', '@mui/material', '@mui/x-charts', '@mui/x-tree-view'] as const
/** Second generated library: official Radix UI primitives (`@radix-ui/react-*`) + Tailwind-style tokens. */
export const RADIX_LIBRARIES = ['./radix.js'] as const

// ---- What the types don't say

/** No elements to be seen, or parts of others that nobody uses by themselves, or not to be used without a function. */
const OUT = /^(?:Unstable_|Experimental_|unstable_)|(?:Root|Context|Provider|Script|Styles|Baseline)$|^(?:Backdrop|Badge(?:Mark)|ButtonBase|ButtonGroupButtonContext|Charts\w*|ClickAwayListener|Fade|Grow|Slide|Zoom|InputBase|MenuPaper|Modal|NoSsr|PaginationItem|Popper|Portal|Slider\w+|PopoverPaper|TabScrollButton|TablePaginationActions|TextareaAutosize|NativeSelect|Icon|SvgIcon|StepIcon|SpeedDial\w*|SwipeableDrawer|TreeItem\w+|TreeView\w+|RichTreeView\w*|ToolbarButton)$/u
/** Of the charts these, and not the pieces that they are made of. */
const CHARTS = /^(?:\w+Chart|Gauge)$/u
/** One of these is chosen in what lies around it. */
const KNOWN: Readonly<Record<string, string>> = { Tab: 'value', MenuItem: 'value', ToggleButton: 'value', Radio: 'value', FormControlLabel: 'value', BottomNavigationAction: 'value', TreeItem: 'itemId', Draggable: 'value', RxTab: 'value', RxOption: 'value' }
/** And here something is put. */
const PLACE: Readonly<Record<string, string>> = { Droppable: 'value' }
const CLOSED = new Set(['Select', 'Search', 'TreeItem', 'RxSelect'])
/** What the library makes of a text that it doesn't show, or only to some. */
const UNSEEN = new Set(['Tooltip.title'])
const OPENS: Readonly<Record<string, string>> = { Accordion: 'expanded', Collapse: 'in', Dialog: 'open', Drawer: 'open', Menu: 'open', Popover: 'open', Snackbar: 'open', RxDialog: 'open' }
const MODALS = new Set(['Dialog', 'Drawer', 'Menu', 'Popover', 'RxDialog'])
/** By these an app would get past what is plain: to the page's own elements and names, or to looks that hide what is said. */
const NEVER = /^(?:children|key|ref|\w*Style|initial[A-Z]\w*|showToolbar|id|name|sx|style|className|classes|slots|slotProps|component|components|componentsProps|theme|action|href|src|srcSet|target|rel|type|disabled|disablePortal|keepMounted|hidden|role|tabIndex|form\w*|default[A-Z]\w*|aria-labelledby|aria-describedby|\w*(?:Ripple|ClassName|Classes|Overrides)|absolute|anchor(?:Position|Reference)|arcLabel\w*|aria-modal|checkboxSelection|componentName|disable(?:AutoFocus|EnforceFocus|InjectingGlobalStyles|ItemFocus|PrefersReducedMotion|RestoreFocus|ScrollLock|Selection|SelectionOnClick|Swap|WindowBlurListener)|disableAutoFocusItem|disable\w*Listener|easing|enter|exit|focused|hiddenLabel|hideBackdrop|htmlColor|iconMapping|variantMapping|image|LinkComponent|localeText|marginThreshold|multiSelect|nativeButton|noWrap|invisible|sizes|scope|shapeRendering|skipFocusWhenDisabled|unstable_\w+|transitionDuration|timeout|skipAnimation|apiRef|experimentalFeatures|itemChildrenIndentation|autoHideDuration|resumeHideDuration|select|SelectDisplayProps|inputProps|open|expanded|in)$/u
/** These come by themselves, or say nothing that somebody would have meant. */
const QUIET = /^on(?:Transition|Focus|Blur|Highlight|Input|Invalid|Key|Mouse|Pointer|Touch|Animation|Load|Error|Enter|Exit|Scroll|ChangeActive|ExpandedItems|Item(?:Focus|Selection|Click)|Tooltip|Hidden|Zoom|\w*(?:Area|Axis|Item|Mark|Line|Arc|Series)Click)/u
/** What `sx` may say: layout, sizing, and validated visual styling. Forbids `pointerEvents`, `content`, `zIndex`, `position`, `opacity`, and `transform`. */
const STYLES = ['alignContent', 'alignItems', 'alignSelf', 'backgroundColor', 'bgcolor', 'border', 'borderColor', 'borderRadius', 'boxShadow', 'color', 'columnGap', 'display', 'flex', 'flexBasis', 'flexDirection', 'flexGrow', 'flexShrink', 'flexWrap', 'fontWeight', 'gap', 'gridAutoColumns', 'gridAutoFlow', 'gridAutoRows', 'gridColumn', 'gridRow',
  'gridTemplateColumns', 'gridTemplateRows', 'height', 'justifyContent', 'justifyItems', 'justifySelf', 'letterSpacing', 'lineHeight', 'm', 'maxHeight', 'maxWidth', 'mb', 'minHeight', 'minWidth', 'ml', 'mr', 'mt', 'mx', 'my', 'overflowX', 'overflowY', 'p', 'pb', 'pl', 'pr', 'pt', 'px', 'py',
  'rowGap', 'textAlign', 'transition', 'whiteSpace', 'width']
/** What an element may be given beside what its library says of it. */
const ALSO: Readonly<Record<string, Shape>> = { 'aria-label': 'text' }
const TYPES: Shape = { one: ['text', 'search', 'email', 'url', 'tel', 'number', 'date', 'time', 'datetime-local', 'month', 'week', 'password'] }
/** Which keys a phone offers for a field. `decimal` has the sign of the device's own for what comes after the whole. */
const KEYS: Shape = { one: ['decimal', 'numeric', 'tel', 'email', 'url', 'search'] }

/** What may be one of these. Where a library names some texts and takes any, only those that it names are sure to look as it means them to. */
function either(all: readonly Shape[]): Shape | null {
  const flat = all.flatMap(x => (typeof x === 'object' && 'any' in x ? x.any : [x])), out: Shape[] = [], fields = new Map<string, Shape[]>()
  const one = flat.flatMap(x => (typeof x === 'object' && 'one' in x ? x.one : [])), lists = flat.flatMap(x => (typeof x === 'object' && 'list' in x ? [x.list] : []))
  for (const x of flat) {
    if (typeof x === 'string') { if (!out.includes(x) && !(x === 'text' && one.length > 0)) out.push(x) }
    else if ('has' in x) for (const [name, of] of Object.entries(x.has)) fields.set(name, [...fields.get(name) ?? [], of])
  }
  if (one.length > 0) out.unshift({ one: [...new Set(one)].sort() })
  if (lists.length > 0) out.push({ list: either(lists)! })
  if (fields.size > 0) out.push({ has: Object.fromEntries([...fields].map(([name, of]) => [name, either(of)!])) })
  return out.length === 0 ? null : out.length === 1 ? out[0]! : { any: out }
}

/** Reads the types for `libraries` (defaults to Material UI + extras). It takes some seconds. */
export function tableOf(libraries: readonly string[] = LIBRARIES): Table {
  const here = (path: string) => fileURLToPath(new URL(path, import.meta.url)), file = here('./web/__elements.tsx'), read = ts.getParsedCommandLineOfConfigFile(here('../../../tsconfig.json'), {}, { ...ts.sys, onUnRecoverableConfigFileDiagnostic: d => { throw new Error(ts.flattenDiagnosticMessageText(d.messageText, ' ')) } })!
  const text = `import type { ComponentProps, ElementType } from 'react'\n${libraries.map((l, i) => `import * as L${i} from '${l}'\ntype P${i} = { [K in keyof typeof L${i}]: (typeof L${i})[K] extends ElementType ? ComponentProps<(typeof L${i})[K]> : never }\nexport declare const l${i}: P${i}`).join('\n')}\n`
  const host = ts.createCompilerHost(read.options), plainHost = { ...host }
  host.fileExists = p => p === file || plainHost.fileExists(p); host.readFile = p => (p === file ? text : plainHost.readFile(p))
  host.getSourceFile = (p, ...rest) => (p === file ? ts.createSourceFile(p, text, rest[0], true) : plainHost.getSourceFile(p, ...rest))
  const program = ts.createProgram([file], read.options, host), types = program.getTypeChecker(), source = program.getSourceFile(file)!, wrong = program.getSemanticDiagnostics(source)[0]
  if (wrong) throw new Error(ts.flattenDiagnosticMessageText(wrong.messageText, ' '))
  const is = (t: ts.Type, flag: ts.TypeFlags) => (t.flags & flag) !== 0, called = (t: ts.Type) => t.aliasSymbol?.name ?? t.symbol?.name
  const own = (p: ts.Symbol) => (p.declarations ?? []).some(d => !/@types\/react|typescript\/lib/u.test(d.getSourceFile().fileName))

  /** What is plain of a type, or null. */
  const shape = (t: ts.Type, deep = 0): Shape | null => {
    if (is(t, ts.TypeFlags.BooleanLike)) return 'flag'
    if (is(t, ts.TypeFlags.NumberLike)) return 'num'
    if (t.isStringLiteral()) return { one: [t.value] }
    if (is(t, ts.TypeFlags.StringLike)) return 'text'
    if (t.isIntersection() && t.types.some(x => is(x, ts.TypeFlags.String))) return 'text'
    if (t.isUnion()) {
      return either(t.types.filter(x => !is(x, ts.TypeFlags.Undefined | ts.TypeFlags.Null)).map(x => shape(x, deep)).filter(x => x !== null))
    }
    if (deep > 0 && is(t, ts.TypeFlags.Any)) return { any: ['num', 'text'] }
    if (deep > 3 || t.getCallSignatures().length > 0 || !is(t, ts.TypeFlags.Object | ts.TypeFlags.Intersection)) return null
    if (types.isArrayType(t) || types.isTupleType(t)) { const of = types.getTypeArguments(t as ts.TypeReference)[0], s = of && shape(of, deep + 1); return s ? { list: s } : null }
    if (/Element|Event|^Date$|^Ref|Map$|^Set$/u.test(called(t) ?? '') || t.getStringIndexType()) return null
    const has = Object.fromEntries(types.getPropertiesOfType(t).filter(p => (p.name === 'id' || !NEVER.test(p.name)) && (own(p) || !p.declarations?.length)).flatMap(p => { const s = shape(types.getTypeOfSymbol(p), deep + 1); return s ? [[p.name, s]] : [] }))
    return Object.keys(has).length > 0 ? { has } : null
  }
  /** What a handler of the library's is told. */
  const says = (name: string, prop: string, t: ts.Type): Says | null => {
    const sign = types.getNonNullableType(t).getCallSignatures()[0]
    if (!sign) return null
    const [first, second] = sign.parameters.map(p => types.getTypeOfSymbol(p)), told = second && types.getNonNullableType(second), each = told ? (told.isUnion() ? told.types : [told]) : []
    if (prop === 'onMove') return 'moves'
    if (name === 'RadioGroup' || name === 'SimpleTreeView' || name === 'Select' || name === 'Search' || name === 'RxSelect' || name === 'RxTabs') return 'picks'
    if (told && is(told, ts.TypeFlags.Any)) return 'picks'
    if (each.some(x => is(x, ts.TypeFlags.BooleanLike))) return 'flag'
    if (each.some(x => is(x, ts.TypeFlags.NumberLike))) return 'num'
    if (each.some(x => is(x, ts.TypeFlags.String))) return 'text'
    if (prop === 'onChange' || prop.endsWith('PageChange')) return first && /ChangeEvent/u.test(types.typeToString(first)) ? 'text' : null
    return 'here'
  }
  const out: Record<string, Kind> = {}
  libraries.forEach((from, i) => {
    const all = types.getTypeOfSymbol(types.getExportsOfModule(types.getSymbolAtLocation(source)!).find(s => s.name === `l${i}`)!)
    for (const c of types.getPropertiesOfType(all)) {
      const name = c.name, props = types.getTypeOfSymbol(c)
      if (!/^[A-Z]/u.test(name) || (from !== './extra.js' && from !== './radix.js' && OUT.test(name)) || Object.hasOwn(out, name) || (from === '@mui/x-charts' && !CHARTS.test(name)) || is(props, ts.TypeFlags.Never | ts.TypeFlags.Any)) continue
      const looks: Record<string, Shape> = {}, slots: string[] = [], on: Record<string, Says> = {}, list = types.getPropertiesOfType(props), has = (n: string) => list.some(p => p.name === n)
      const known = KNOWN[name], place = PLACE[name], pressed = from === './radix.js' ? has('onClick') : list.some(p => p.name === 'focusRipple' || (p.name === 'onDelete' && own(p)))
      let short = ''
      for (const p of list) {
        const t = types.getTypeOfSymbol(p), mine = own(p), plain = types.getNonNullableType(t)
        if (p.name === known || p.name === place) continue
        if (p.name === 'onClick' ? pressed && (known === undefined || name === 'MenuItem') : /^on[A-Z]/u.test(p.name) && mine && !QUIET.test(p.name) && (known === undefined || name === 'FormControlLabel')) { const s = says(name, p.name, t); if (s) on[p.name] = s; continue }
        if (!mine && !['placeholder', 'checked', 'readOnly', 'required', 'colSpan', 'rowSpan'].includes(p.name)) continue
        if (NEVER.test(p.name) || /^on[A-Z]|Props$|Component$|Ref$/u.test(p.name)) continue
        const words = types.typeToString(plain)
        if (/ReactNode|ReactElement/u.test(called(t) ?? called(plain) ?? words) && !(plain.isUnion() ? plain.types : [plain]).some(x => x.getCallSignatures().length > 0)) { if (UNSEEN.has(`${name}.${p.name}`)) looks[p.name] = 'text'; else slots.push(p.name); continue }
        const s = p.name === 'value' && is(plain, ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.Object) ? 'text' : shape(t)
        if (s) looks[p.name] = s
        // What has to be there and can't be said
        else if ((p.flags & ts.SymbolFlags.Optional) === 0) short += ` ${p.name}: ${words}`
      }
      if (short) { if (process.env['SHORT']) console.error(name, short); continue }
      const opens = OPENS[name], closed = CLOSED.has(name), typed = !closed && on['onChange'] === 'text' && has('value')
      if (has('sx')) looks['sx'] = 'style'
      // A tooltip comes and goes with the pointer
      if (name === 'Tooltip') for (const h of Object.keys(on)) delete on[h]
      if (on['onChange'] !== undefined) delete on['onClick']
      if (typed) { looks['inputMode'] = KEYS; looks['type'] = TYPES; delete looks['value']; on['onEnter'] = 'here' }
      if (name === 'Link' || name === 'RxLink' || (pressed && has('href'))) looks['href'] = 'text'
      out[name] = { from, looks: Object.fromEntries(Object.entries({ ...ALSO, ...looks }).sort(([a], [b]) => (a < b ? -1 : 1))), slots, on, ...(has('disabled') && name !== 'Radio' ? { off: true } : {}), ...(opens ? { opens } : {}), ...(MODALS.has(name) ? { modal: true } : {}), ...(closed ? { closed: true } : {}), ...(known ? { known } : {}), ...(place ? { place } : {}), ...(typed ? { typed: true } : {}) }
    }
  })
  return { styles: STYLES, elements: out }
}
/** Reads the types of the second generated library (`radix.json`: Radix UI primitives + Tailwind tokens). */
export const radixTableOf = (): Table => tableOf(RADIX_LIBRARIES)
/** One line for each, so that a change of a library can be read. */
export const written = ({ styles, elements }: Table): string => `{"styles": ${JSON.stringify(styles)},\n"elements": {\n${Object.entries(elements).map(([name, kind]) => `${JSON.stringify(name)}: ${JSON.stringify(kind)}`).join(',\n')}\n}}\n`
