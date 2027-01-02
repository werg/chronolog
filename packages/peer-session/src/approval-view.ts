/** What the approval window shows, and how: plain elements with class names, so whoever serves the window styles them. */

/** This can't be shown, so it can't be approved. The message is for the person. */
export class NotShown extends Error {}

/** One file, or one part, that would be different. */
export interface ShownChange {
  readonly name: string
  readonly how: 'added' | 'changed' | 'removed'
  /** What stands beside the name. */
  readonly note?: string
  /** Before and after, once somebody opens it; null: there is none. */
  open(): Promise<{ readonly before: Uint8Array | null; readonly after: Uint8Array | null }>
}

/** One thing that would happen. */
export interface ShownWrite {
  readonly title: string
  /** What the window knows itself. */
  readonly facts: readonly (readonly [name: string, value: string])[]
  /** What somebody wrote who is not the window: a commit's message, a page's name for something. */
  readonly words?: readonly { readonly who: string; readonly text: string }[]
  /** What to think of before saying yes. */
  readonly warnings?: readonly string[]
  /** All of it, however much. */
  readonly changes?: readonly ShownChange[]
}

export interface Shown {
  readonly writes: readonly ShownWrite[]
  /** On the button. */
  readonly yes: string
  /** They may not have a passkey yet, so one can be made here. */
  readonly makes?: boolean
}

const el = <K extends keyof HTMLElementTagNameMap>(tag: K, className: string, ...inside: (Node | string)[]): HTMLElementTagNameMap[K] => {
  const node = document.createElement(tag)
  if (className !== '') node.className = className
  node.append(...inside)
  return node
}

/** Text of others with every character that can't be seen, or turns others round, as its number: a name must not look like another. */
export const visible = (text: string, lines = false): string =>
  text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]/gu, c => (lines && (c === '\n' || c === '\t') ? c : `⟨U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}⟩`))

/** Files listed at once; the rest comes by a button of its own, so a long list doesn't stop the window. */
const LISTED = 500

/** Draws `shown` with its two buttons. */
export function drawShown(root: HTMLElement, { origin, shown, settleMs, approve, decline, failed }: {
  readonly origin: string
  readonly shown: Shown
  readonly settleMs: number
  readonly approve: (make: boolean) => Promise<void>
  readonly decline: () => void
  readonly failed: (error: unknown) => void
}): { say(text: string): void; done(problem?: string): void } {
  const { status, button, place } = heldButtons(root, settleMs, failed)
  const all = [
    button(shown.yes, 'approval-yes', () => approve(false)),
    ...(shown.makes === true ? [button('Make a passkey for it', 'approval-make', () => approve(true))] : []),
    button('Don\'t', 'approval-no', () => { place.over(); decline() }),
  ]
  place.put([
    asks(origin), ...shown.writes.map(drawWrite), el('div', 'approval-buttons', ...all),
  ])
  return { say: text => { status.textContent = text }, done: (problem = 'Approved. You can close this window.') => { place.over(); status.textContent = problem } }
}

const asks = (origin: string): HTMLElement => el('p', 'approval-from', el('strong', '', new URL(origin).host), ' asks:')

/** Buttons that work only once they have been there for a moment, in front, and one at a time; and where the person is told what came of it. */
function heldButtons(root: HTMLElement, settleMs: number, failed: (error: unknown) => void) {
  const status = el('p', 'approval-status'), buttons: HTMLButtonElement[] = []
  status.id = 'approval-status'
  status.setAttribute('role', 'status')
  let over = false, busy = false, settled = false, timer: ReturnType<typeof setTimeout> | undefined
  const enable = (): void => { for (const b of buttons) b.disabled = over || busy || !settled }
  const settle = (): void => {
    clearTimeout(timer)
    settled = false
    if (document.visibilityState === 'visible') timer = setTimeout(() => { settled = true; enable() }, settleMs)
    enable()
  }
  const seen = (): void => { if (status.isConnected) settle(); else document.removeEventListener('visibilitychange', seen) }
  return {
    status,
    button: (text: string, className: string, run: () => void | Promise<void>): HTMLButtonElement => {
      const node = el('button', className, text)
      node.type = 'button'
      node.onclick = () => {
        busy = true
        enable()
        // Called in the click itself: a browser asks for a passkey only there
        new Promise<void>(resolve => { resolve(run()) }).catch(failed).finally(() => { busy = false; enable() })
      }
      buttons.push(node)
      return node
    },
    place: {
      /** Put all of it there in place of what was, and take whoever reads with a keyboard or by ear to its heading. */
      put(nodes: readonly Node[]): void {
        root.replaceChildren(...nodes, status)
        document.addEventListener('visibilitychange', seen)
        settle()
        const heading = root.querySelector('h1')
        if (heading === null) return
        heading.tabIndex = -1
        heading.focus()
      },
      over(): void { over = true; enable() },
    },
  }
}

/** One step of several (`approval-ways.ts`). */
export interface ShownStep {
  readonly title: string
  readonly text: readonly string[]
  readonly warnings?: readonly string[]
  /** Shown to be written down, in groups. */
  readonly code?: readonly string[]
  /** What they type, with its label. */
  readonly field?: { readonly label: string; readonly hint: string }
  /** The first one is also what the enter key in the field does. */
  readonly buttons: readonly { readonly text: string; readonly className: string; readonly run: (typed: string) => void | Promise<void> }[]
}

/** Draws one step. What `run` rejects with goes to `failed`, and with a field there the person is taken back to it. */
export function drawStep(root: HTMLElement, { origin, step, settleMs, failed }: { readonly origin: string; readonly step: ShownStep; readonly settleMs: number; readonly failed: (error: unknown) => void }): { say(text: string): void } {
  const input = step.field === undefined ? null : el('input', 'approval-field')
  const { status, button, place } = heldButtons(root, settleMs, error => {
    failed(error)
    if (input === null) return
    input.setAttribute('aria-invalid', 'true')
    input.focus()
  })
  const all = step.buttons.map(({ text, className, run }) => button(text, className, () => run(input?.value ?? '')))
  const fields: Node[] = []
  if (input !== null) {
    const label = el('label', '', step.field!.label), hint = el('p', 'approval-hint', step.field!.hint)
    label.htmlFor = input.id = 'approval-field'
    hint.id = 'approval-hint'
    // Nothing of it goes to a spelling service, a list of earlier entries or a password manager
    Object.assign(input, { type: 'text', autocomplete: 'off', autocapitalize: 'characters', spellcheck: false })
    for (const [name, value] of [['autocorrect', 'off'], ['aria-describedby', 'approval-hint approval-status'], ['translate', 'no']] as const) input.setAttribute(name, value)
    input.oninput = () => { input.removeAttribute('aria-invalid') }
    input.onkeydown = event => { if (event.key === 'Enter' && !event.isComposing) { event.preventDefault(); all[0]?.click() } }
    fields.push(label, input, hint)
  }
  place.put([
    asks(origin),
    el('section', 'approval-step', el('h1', '', step.title), ...(step.warnings ?? []).map(text => el('p', 'approval-warning', text)), ...step.text.map(text => el('p', '', text)),
      ...(step.code === undefined ? [] : [codeList(step.code)]), ...fields),
    el('div', 'approval-buttons', ...all),
  ])
  return { say: text => { status.textContent = text } }
}

/** A code in its groups, in order. By ear each group comes letter by letter, and no translator takes it for words. */
function codeList(groups: readonly string[]): HTMLElement {
  const list = el('ol', 'approval-code', ...groups.map(group => {
    const text = el('span', '', group)
    text.setAttribute('role', 'img')
    text.setAttribute('aria-label', [...group].join(', '))
    return el('li', '', text)
  }))
  list.translate = false
  return list
}

function drawWrite({ title, facts, words = [], warnings = [], changes = [] }: ShownWrite): HTMLElement {
  const list = el('ul', 'approval-changes'), more = el('div', 'approval-more')
  const listFrom = (from: number): void => {
    list.append(...changes.slice(from, from + LISTED).map(changeItem))
    more.replaceChildren()
    const left = changes.length - from - LISTED
    if (left <= 0) return
    const next = el('button', '', `${left} more`)
    next.type = 'button'
    next.onclick = () => { listFrom(from + LISTED) }
    more.append(next)
  }
  listFrom(0)
  return el('section', 'approval-write',
    el('h1', '', visible(title)),
    el('dl', 'approval-facts', ...facts.flatMap(([name, value]) => [el('dt', '', name), el('dd', '', visible(value))])),
    ...warnings.map(text => el('p', 'approval-warning', visible(text))),
    ...(changes.length > 0 ? [el('h2', '', changes.length === 1 ? '1 change' : `${changes.length} changes`), list, more] : []),
    ...words.map(({ who, text }) => el('figure', 'approval-words', el('figcaption', '', visible(who)), el('blockquote', '', visible(text, true)))),
  )
}

function changeItem(change: ShownChange): HTMLLIElement {
  const details = el('details', '', el('summary', '', el('span', `approval-${change.how}`, change.how), ' ', el('code', '', visible(change.name)), ...(change.note === undefined ? [] : [` ${change.note}`])))
  let opened = false
  details.ontoggle = () => {
    if (!details.open || opened) return
    opened = true
    const body = el('div', 'approval-diff', 'Reading…')
    details.append(body)
    change.open().then(({ before, after }) => { body.replaceChildren(...drawChange(before, after)) }, (error: unknown) => {
      opened = false
      body.remove()
      details.append(el('p', 'approval-warning', error instanceof Error ? error.message : 'It couldn\'t be read.'))
    })
  }
  return el('li', '', details)
}

const textOf = (bytes: Uint8Array | null): string | null => {
  if (bytes === null) return ''
  if (bytes.includes(0)) return null
  try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes) } catch { return null }
}

function drawChange(before: Uint8Array | null, after: Uint8Array | null): Node[] {
  const a = textOf(before), b = textOf(after)
  if (a === null || b === null) {
    return [before, after].flatMap((bytes, i) => {
      if (bytes === null) return []
      const link = el('a', '', i === 0 ? 'Save what it was' : 'Save what it becomes')
      link.href = URL.createObjectURL(new Blob([Uint8Array.from(bytes)], { type: 'application/octet-stream' }))
      link.download = i === 0 ? 'before' : 'after'
      return [el('p', '', `${i === 0 ? 'Before' : 'After'}: not text, ${bytes.length.toLocaleString('en')} bytes. `, link)]
    })
  }
  const pre = el('pre', '')
  for (const { how, lines } of diffLines(a, b)) {
    const text = visible(lines.join('\n'), true)
    if (how === 'same') pre.append(...(lines.length <= 2 * CONTEXT + 1 ? [el('span', '', `${prefixed(text, '  ')}\n`)] : [folded(lines)]))
    else pre.append(el(how === 'added' ? 'ins' : 'del', '', `${prefixed(text, how === 'added' ? '+ ' : '- ')}\n`))
  }
  return [pre]
}
const CONTEXT = 3
const prefixed = (text: string, before: string): string => text.split('\n').map(line => before + line).join('\n')
/** Lines that stay, all but those beside a change behind a fold that opens. */
function folded(lines: readonly string[]): HTMLElement {
  const text = (some: readonly string[]) => `${prefixed(visible(some.join('\n'), true), '  ')}\n`
  const rest = lines.slice(CONTEXT, -CONTEXT)
  return el('span', '', text(lines.slice(0, CONTEXT)), el('details', '', el('summary', '', `${rest.length} lines stay`), text(rest)), text(lines.slice(-CONTEXT)))
}

export interface DiffPart { readonly how: 'same' | 'added' | 'removed'; readonly lines: readonly string[] }
/** Steps after which two texts are shown one after the other instead: the search grows with the square of what differs. */
const MAX_DIFF_STEPS = 1500

/** What lines `b` has otherwise than `a`, the fewest (Myers). Joined in order, `same` and `added` are `b`, and `same` and `removed` are `a`. */
export function diffLines(a: string, b: string): DiffPart[] {
  const x = a === '' ? [] : a.split('\n'), y = b === '' ? [] : b.split('\n')
  let start = 0, endX = x.length, endY = y.length
  while (start < endX && start < endY && x[start] === y[start]) start++
  while (endX > start && endY > start && x[endX - 1] === y[endY - 1]) { endX--; endY-- }
  const out: { how: DiffPart['how']; lines: string[] }[] = []
  const put = (how: DiffPart['how'], ...lines: string[]) => { if (lines.length === 0) return; if (out.at(-1)?.how === how) out.at(-1)!.lines.push(...lines); else out.push({ how, lines }) }
  const n = endX - start, m = endY - start, most = Math.min(n + m, MAX_DIFF_STEPS)
  // The furthest place on each diagonal after d steps, kept for each d to walk back
  const trace: Int32Array[] = []
  let v: Int32Array = new Int32Array(2 * most + 3), found = n + m === 0
  for (let d = 0; d <= most && !found; d++) {
    trace.push(v.slice())
    for (let k = -d; k <= d; k += 2) {
      const at = k + most + 1
      let i = k === -d || (k !== d && v[at - 1]! < v[at + 1]!) ? v[at + 1]! : v[at - 1]! + 1
      while (i < n && i - k < m && x[start + i] === y[start + i - k]) i++
      v[at] = i
      if (i >= n && i - k >= m) { found = true; break }
    }
  }
  const middle: [DiffPart['how'], string][] = []
  if (found) {
    let i = n, j = m
    for (let d = trace.length - 1; d >= 0; d--) {
      v = trace[d]!
      const k = i - j, at = k + most + 1, down = k === -d || (k !== d && v[at - 1]! < v[at + 1]!), from = down ? v[at + 1]! : v[at - 1]! + 1
      const stop = d === 0 ? 0 : from
      while (i > stop && j > stop - k) { middle.push(['same', x[start + --i]!]); j-- }
      if (d === 0) break
      if (down) middle.push(['added', y[start + --j]!])
      else middle.push(['removed', x[start + --i]!])
    }
    middle.reverse()
  } else {
    for (let i = start; i < endX; i++) middle.push(['removed', x[i]!])
    for (let j = start; j < endY; j++) middle.push(['added', y[j]!])
  }
  put('same', ...x.slice(0, start))
  for (const [how, line] of middle) put(how, line)
  put('same', ...x.slice(endX))
  return out
}
