/// <reference lib="dom" />
/**
 * What no app in `lean` has on its screen, for `a11y.ts`: the other elements of both libraries, and menus, popovers and dialogs of each. They are drawn by the page's own code (`show`). Behind it there is no
 * Worker and no proof: the session here is made up, and takes what was read only if it is what stands on the button.
 */
import table from '../lean/Ui/elements.json' with { type: 'json' }
import radix from '../lean/Ui/radix.json' with { type: 'json' }
import type { HandlerKind, Inside, Node, PlaceKind, Sentence, Val } from '../src/app.js'
import type { Did, PendingSheet, Shown } from '../src/device.js'
import type { Kind } from '../src/elements.js'
import type { Outcome, SentPage } from '../src/sent.js'
import { show } from '../src/web/index.js'

const kinds = { ...table.elements, ...radix.elements } as unknown as Readonly<Record<string, Kind>>
type Model = Readonly<Record<string, string>>
/** What an element does when somebody uses it: sets this to that, or to what they set. */
interface Does { readonly set: string; readonly to?: string }
interface Given {
  readonly says?: Readonly<Record<string, string>>
  readonly looks?: Readonly<Record<string, string | number | boolean>>
  readonly value?: string
  readonly off?: boolean
  readonly open?: boolean
  readonly on?: Readonly<Record<string, Does>> | undefined
  /** The owner's words on what sends. Null: nobody can send it now, because of `why`. */
  readonly sends?: string | null
  readonly sheet?: readonly (readonly [label: string, value: string])[]
  readonly why?: string
}
interface Tree { readonly el: string; readonly given: Given; readonly inside: readonly (Tree | string)[] }
const h = (el: string, given: Given = {}, ...inside: (Tree | string)[]): Tree => ({ el, given, inside })

const val = (x: string | number | boolean): Val => (typeof x === 'boolean' ? ['flag', x] : typeof x === 'number' ? ['num', x, 0] : ['text', x])
const sentence = (kind: PlaceKind, title: string, fields: Given['sheet'] = []): Sentence => ({ kind, title, fields: fields.map(([label, value]) => ({ label, value })), confirm: null, lang: 'en' })
/** Flat, as a tab is told of it, with what each place does. */
function flat(roots: readonly Tree[]): { readonly places: Record<string, Node>; readonly top: string[]; readonly does: Map<string, Given> } {
  const places: Record<string, Node> = {}, does = new Map<string, Given>()
  const put = (tree: Tree, at: string): string => {
    const { el, given } = tree, kind = kinds[el]!, sends = given.sends !== undefined || given.sheet !== undefined, how: PlaceKind = given.sheet ? 'sheet' : 'action'
    const inside: Inside[] = tree.inside.map((x, i) => (typeof x === 'string' ? { text: x } : put(x, `${at}.${i}`)))
    places[at] = {
      el, inside,
      is: { says: Object.entries(given.says ?? {}), looks: Object.entries(given.looks ?? {}).map(([name, x]) => [name, val(x)] as const), value: given.value ?? null, place: null, off: given.off === true, shut: kind.opens ? given.open !== true : kind.closed === true, modal: kind.modal === true, cas: null, link: null },
      on: [...Object.keys(given.on ?? {}).map(name => [name, { here: 'here', picks: 'picks', moves: 'moves', flag: 'tells', num: 'tells', text: 'tells' }[kind.on[name]!] as HandlerKind] as const), ...sends ? [['onClick', 'sendHere', how] as const] : []],
      ...sends ? { sending: given.sends === null ? null : { kind: how, sentence: sentence(how, given.sends ?? 'Ask', given.sheet) } } : {},
      ...given.why === undefined ? {} : { why: { text: given.why, lang: 'en' } },
    }
    does.set(at, given)
    return at
  }
  const top = roots.map((tree, i) => put(tree, String(i)))
  return { places, top, does }
}

const opens = (what: string): Given['on'] => ({ onClick: { set: 'open', to: what } }), shuts: Given['on'] = { onClose: { set: 'open', to: '' } }
const LONG = 'This one goes on for a while, so that it has to take more than one line wherever there is little room for it'
const WHY = 'You have 50.00, and this takes 80.00'
const SHEET = [['What', 'All of it'], ['To', 'Somebody with a rather long name who lives elsewhere'], ['Number', 'f3a9c1'.repeat(12)]] as const

function materials(m: Model): Tree[] {
  return [h('Container', { looks: { maxWidth: 'sm' } },
    h('Typography', { looks: { variant: 'h4' } }, 'Material UI'), h('Typography', { looks: { variant: 'body2', color: 'textSecondary' } }, LONG),
    h('Stack', { looks: { spacing: 2 } },
      h('Button', { sends: 'Send it', looks: { variant: 'contained' } }), h('Button', { sends: 'Ask first', sheet: SHEET }, 'Ask first'), h('Button', { sends: null, why: WHY }, 'Pay'),
      h('Button', { on: opens('menu') }, 'Open the menu'), h('Button', { on: opens('popover') }, 'Open the popover'), h('Button', { on: opens('dialog') }, 'Open the dialog'), h('Button', { on: opens('drawer') }, 'Open the drawer'),
      h('Alert', { looks: { severity: 'info' } }, LONG), h('Alert', { looks: { severity: 'warning' } }, 'Look out'), h('Alert', { looks: { severity: 'success' } }, 'It is done'),
      h('Accordion', { open: m['fold'] === 'true', on: { onChange: { set: 'fold' } } }, h('AccordionSummary', {}, 'More of it'), h('AccordionDetails', {}, h('Typography', {}, 'What was folded up'))),
      h('List', {}, h('ListItem', {}, h('ListItemButton', { on: { onClick: { set: 'heard', to: 'a line' } } }, h('ListItemText', { says: { primary: 'A line to press' } }))), h('ListItem', {}, h('ListItemButton', { sends: null, off: true, why: WHY }, 'A line that is off'))),
      h('TableContainer', {}, h('Table', { looks: { 'aria-label': 'Who has what' } }, h('TableHead', {}, h('TableRow', {}, h('TableCell', {}, 'Who'), h('TableCell', {}, 'How much'))), h('TableBody', {}, h('TableRow', {}, h('TableCell', {}, 'Ada'), h('TableCell', {}, '50.00'))))),
      h('LinearProgress', { looks: { 'aria-label': 'How far it is', variant: 'determinate', value: 40 } }), h('Rating', { looks: { 'aria-label': 'What others say', value: 4, readOnly: true } }),
      h('Pagination', { looks: { 'aria-label': 'Pages', count: 5, page: Number(m['page'] ?? 1) }, on: { onChange: { set: 'page' } } }))),
  h('Menu', { open: m['open'] === 'menu', looks: { 'aria-label': 'What to do' }, on: shuts }, h('MenuItem', { on: { onClick: { set: 'heard', to: 'the first' } } }, 'The first'), h('MenuItem', { on: { onClick: { set: 'heard', to: 'the second' } } }, 'The second'), h('MenuItem', { sends: null, off: true, why: WHY }, 'The third')),
  h('Popover', { open: m['open'] === 'popover', looks: { 'aria-label': 'About it' }, on: shuts }, h('Box', {}, h('Typography', {}, LONG), h('Button', { on: { onClick: { set: 'open', to: '' } } }, 'I see'))),
  h('Dialog', { open: m['open'] === 'dialog', on: shuts }, h('DialogTitle', {}, 'A dialog'), h('DialogContent', {}, h('DialogContentText', {}, LONG), h('TextField', { says: { label: 'A word', value: m['word'] ?? '' }, looks: { margin: 'dense' }, on: { onChange: { set: 'word' } } })),
    h('DialogActions', {}, h('Button', { on: { onClick: { set: 'open', to: '' } } }, 'Leave it'), h('Button', { sends: 'Ask in here', sheet: SHEET }, 'Ask in here'), h('Button', { sends: null, why: WHY }, 'Pay here'), h('Button', { sends: 'Send from here' }))),
  h('Drawer', { open: m['open'] === 'drawer', looks: { anchor: 'right' }, on: shuts }, h('DialogTitle', {}, 'A drawer'), h('DialogContent', {}, h('Typography', {}, LONG)), h('DialogActions', {}, h('Button', { on: { onClick: { set: 'open', to: '' } } }, 'Leave it')))]
}
function radixes(m: Model): Tree[] {
  const on = (set: string): Given['on'] => ({ onChange: { set } }), is = (name: string) => m[name] === 'true'
  return [h('RxBox', { looks: { maxWidth: 'sm' } },
    h('RxText', { looks: { variant: 'h4' } }, 'Radix'), h('RxText', { looks: { muted: true } }, LONG),
    h('RxCard', { says: { title: 'A card', subheader: 'And what is below it' } }, h('RxStack', { looks: { spacing: 2 } },
      h('RxButton', { sends: 'Send it' }), h('RxButton', { sends: 'Ask first', sheet: SHEET, looks: { variant: 'outlined' } }, 'Ask first'), h('RxButton', { sends: null, why: WHY }, 'Pay'), h('RxButton', { on: { onClick: { set: 'heard', to: 'gone' } }, looks: { tone: 'error' } }, 'Take it away'),
      h('RxButton', { on: opens('dialog'), looks: { variant: 'text' } }, 'Open the dialog'), h('RxIconButton', { on: { onClick: { set: 'heard', to: 'anew' } }, looks: { 'aria-label': 'Look again' } }, h('Icon', { looks: { symbol: 'refresh' } })),
      h('RxTextField', { says: { label: 'Name', helperText: 'As others know you', value: m['name'] ?? '' }, on: on('name') }), h('RxTextField', { says: { label: 'How much', helperText: 'That is no number', value: m['much'] ?? 'x' }, looks: { error: true, inputMode: 'decimal' }, on: on('much') }),
      h('RxTextField', { says: { value: m['find'] ?? '' }, looks: { 'aria-label': 'Find', type: 'search' }, on: on('find') }),
      h('RxTabs', { looks: { 'aria-label': 'Kind', value: m['tab'] ?? 'a' }, on: on('tab') }, h('RxTab', { value: 'a', says: { label: 'Apple' } }), h('RxTab', { value: 'b', says: { label: 'Banana' } })),
      h('RxCheckbox', { says: { label: 'Agreed' }, looks: { checked: is('agreed') }, on: on('agreed') }), h('RxSwitch', { says: { label: 'Awake' }, looks: { checked: is('awake') }, on: on('awake') }), h('RxSwitch', { looks: { 'aria-label': 'Without a label', checked: is('bare') }, on: on('bare') }),
      h('RxSlider', { says: { label: 'Volume' }, looks: { value: Number(m['volume'] ?? 30) }, on: on('volume') }),
      h('RxSelect', { says: { label: 'Fruit' }, looks: { value: m['fruit'] ?? 'a' }, on: on('fruit') }, h('RxOption', { value: 'a' }, 'Apple'), h('RxOption', { value: 'b' }, 'Banana')),
      ...(['info', 'success', 'warning', 'error'] as const).map(severity => h('RxAlert', { says: { title: severity }, looks: { severity }, ...severity === 'info' ? { on: { onClose: { set: 'heard', to: 'closed' } } } : {} }, LONG)),
      h('RxLink', { looks: { href: 'https://example.com/a' } }, 'A place elsewhere'), h('RxBadge', {}, 'New'), h('RxChip', { says: { label: 'A chip' }, on: { onDelete: { set: 'heard', to: 'no chip' } } }), h('RxProgress', { says: { label: 'How far it is' }, looks: { value: 40, max: 100 } }),
      h('RxTable', { looks: { 'aria-label': 'Who has what' } }, h('RxTableRow', {}, h('RxTableCell', { looks: { header: true } }, 'Who'), h('RxTableCell', { looks: { header: true } }, 'How much')), h('RxTableRow', {}, h('RxTableCell', {}, 'Ada'), h('RxTableCell', {}, '50.00'))),
      h('RxAccordion', { says: { title: 'More of it' } }, 'What was folded up'), h('RxSeparator')))),
  h('RxDialog', { open: m['open'] === 'dialog', says: { title: 'A dialog' }, on: shuts }, h('RxText', {}, LONG), h('RxTextField', { says: { label: 'A word', value: m['word'] ?? '' }, on: on('word') }), h('RxButton', { sends: 'Ask in here', sheet: SHEET }, 'Ask in here'), h('RxButton', { sends: null, why: WHY }, 'Pay here'), h('RxButton', { sends: 'Send from here' }))]
}

/** One of each that can become of something. */
const ENTRY = { fact: 'f3a9c1d0'.repeat(8), before: [], dated: 0 }, OUTCOMES: readonly Outcome[] = [
  { is: 'sending' }, { is: 'unknown' }, { is: 'not', why: 'Somebody isn\u2019t there any more' }, { is: 'elsewhere', why: null }, { is: 'elsewhere', why: 'All but one' }, { ...ENTRY, is: 'pending' }, { ...ENTRY, is: 'undetermined' }, { ...ENTRY, is: 'taken', ends: true }, { ...ENTRY, is: 'taken', ends: false },
  { ...ENTRY, is: 'final' }, { ...ENTRY, is: 'refused', final: false, ends: true, why: WHY }, { ...ENTRY, is: 'refused', final: true, ends: true, why: WHY },
]
const SENT: SentPage = { turn: 1, log: 'log', by: 'key', more: true, lasting: false, entries: OUTCOMES.map((outcome, i) => {
  const why = 'why' in outcome ? outcome.why : null
  return { id: String(i), at: i * 1e9, outcome, why: why === null ? null : { text: why, lang: i % 2 === 0 ? 'en' : '' }, sentence: { ...sentence('form', `Number ${i}`, i === 0 ? [['What', `${LONG}. `.repeat(20)]] : SHEET), confirm: i % 2 === 0 ? 'Send' : null } }
}) }

const which = new URLSearchParams(location.search), view = which.get('of') === 'radix' ? radixes : materials
let model: Model = {}, sheet: PendingSheet | null = null, sheetOf = '', drawn = 0, trouble: string | null = null, tab = '', tell: (message: unknown) => void = () => {}, was: readonly string[] = [], used = 0, sent = 0
const now = () => flat([...view(model), h('Typography', {}, `Heard: ${model['heard'] ?? 'nothing yet'} (${sent} sent)`)])
function draw(answered: number): void {
  const { places, top } = now(), gone = was.filter(at => !Object.hasOwn(places, at))
  was = Object.keys(places)
  tell({ tab, drawn: ++drawn, answered, top, changed: places, gone, sheet, lang: 'en', langs: ['en'], trouble, newer: false } satisfies Shown)
}
/** What was read, without regard to how its lines were broken. */
const same = (read: Did['read'], kind: 'place' | 'sheet', words: readonly string[]): boolean => read?.[0] === kind && read[1].join('').replace(/\s/gu, '') === words.join('').replace(/\s/gu, '')
/** One press sends once, as the Guard has it, which says nothing of a second. */
const fresh = (press: number): boolean => { if (press <= used) return false; used = press; sent++; return true }
function did(count: number, { at, name, event, press, read }: Did): void {
  const given = now().does.get(at), does = given?.on?.[name]
  trouble = null
  if (does) model = { ...model, [does.set]: does.to ?? (event[0] === 'tells' ? String(event[1][1]) : event[0] === 'picks' ? event[1] : '') }
  else if (given?.sheet) { sheetOf = given.sends ?? 'Ask'; sheet = { id: crypto.randomUUID(), sentence: sentence('sheet', sheetOf, given.sheet) } }
  else if (given?.sends) { if (!same(read, 'place', [given.sends])) trouble = `Nothing was sent, because this could not be read there: ${given.sends}`; else if (fresh(press)) model = { ...model, heard: given.sends } }
  draw(count)
}
function confirm(count: number, press: number, read: Did['read']): void {
  const words = [sheetOf, ...SHEET.flat(), sheetOf]
  trouble = same(read, 'sheet', words) ? null : `Nothing was sent, because this could not be read there: ${sheetOf}`
  if (trouble === null && fresh(press)) model = { ...model, heard: sheetOf }
  sheet = null; draw(count)
}
await show(document.getElementById('a')!, { extensions: {
  async call(name, args) {
    if (name === 'app.open') { tab = args[0] as string; draw(0) }
    if (name === 'app.did') did(args[1] as number, args[2] as Did)
    if (name === 'app.confirm') confirm(args[1] as number, args[3] as number, args[4] as Did['read'])
    if (name === 'app.cancel') { sheet = null; trouble = null; draw(0) }
    return name === 'app.others' ? { others: {}, chosen: null } : name === 'app.proofs' ? [] : name === 'app.sent' ? SENT : null
  },
  subscribe(hear) { tell = hear; return () => {} },
} }, { fallback: which.get('fallback') === '1' })
