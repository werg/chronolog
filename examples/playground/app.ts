interface PeerHistoryEntry {
  readonly id: string
  readonly name: string
  readonly time: number
  readonly outcome: string
}

interface PeerView {
  readonly holder: string | null
  readonly waitlist: readonly string[]
  readonly history: readonly PeerHistoryEntry[]
  readonly root: string
  readonly rule: string
}

interface WorkerReply<T> {
  readonly result?: T
  readonly error?: string
}

const names = ['Alice', 'Bob'] as const

/** A part of this page's own markup, which holds every selector used here. */
const element = (selector: string, root: ParentNode = document): HTMLElement => {
  const found = root.querySelector<HTMLElement>(selector)
  if (!found) throw new Error(`Missing element: ${selector}`)
  return found
}

const control = (selector: string, root?: ParentNode): HTMLInputElement | HTMLButtonElement | HTMLSelectElement =>
  element(selector, root) as HTMLInputElement | HTMLButtonElement | HTMLSelectElement

const status = element('#status')
const cards = names.map(name => {
  const template = element('#peer') as HTMLTemplateElement
  const card = (template.content.cloneNode(true) as DocumentFragment).firstElementChild as HTMLElement
  element('h2', card).textContent = name
  element('.peers').append(card)
  return card
})

const workers = names.map(() => new Worker('./peer.mjs', { type: 'module' }))
const ready = workers.map(worker => new Promise<MessageEvent>((resolve, reject) => {
  worker.onmessage = resolve
  worker.onerror = event => reject(new Error(event.message))
}))

function call<T = unknown>(index: number, action: string, input?: unknown): Promise<T> {
  const worker = workers[index]
  if (!worker) throw new Error(`Missing worker at index ${index}`)
  const { port1, port2 } = new MessageChannel()
  return new Promise<T>((resolve, reject) => {
    port1.onmessage = ({ data }: MessageEvent<WorkerReply<T>>) => {
      port1.close()
      if (data.error) reject(new Error(data.error))
      else resolve(data.result as T)
    }
    worker.postMessage({ action, input, port: port2 }, [port2])
  })
}

const deliver = async (from: number, to: number): Promise<unknown> => call(to, 'merge', await call(from, 'export'))
const policy = control('#policy') as HTMLSelectElement
const buttons = document.querySelectorAll<HTMLButtonElement>('.reserve, .exchange button, #policy')

function el(tag: string, value: string | number): HTMLElement {
  const node = document.createElement(tag)
  node.textContent = String(value)
  return node
}

async function run(action: () => Promise<unknown>): Promise<void> {
  buttons.forEach(button => { button.disabled = true })
  try {
    await action()
    const views = await Promise.all(names.map((_, i) => call<PeerView>(i, 'view', policy.value)))
    views.forEach(({ holder, waitlist, history, root }, i) => {
      const card = cards[i]
      if (!card) return
      const own = history.some(op => op.name === names[i])
      element('.holder', card).textContent = holder ?? 'Available'
      element('.waitlist', card).textContent = waitlist.join(', ') || '—'
      const rows = history.map((op, index) => {
        const tr = document.createElement('tr')
        for (const value of [index + 1, op.name, op.time, op.outcome]) tr.append(el('td', value))
        return tr
      })
      if (!rows.length) {
        const tr = document.createElement('tr')
        const td = el('td', 'No requests yet') as HTMLTableCellElement
        td.colSpan = 4
        tr.append(td)
        rows.push(tr)
      }
      element('tbody', card).replaceChildren(...rows)
      element('.ids', card).replaceChildren(...history.flatMap(op => [el('dt', op.name), el('dd', op.id)]))
      element('.root', card).textContent = root
      control('input', card).disabled = own
      control('.reserve', card).disabled = own
    })
    for (const [index, id] of (['ab', 'ba'] as const).entries()) {
      const current = views[index]
      const other = views[1 - index]
      if (!current || !other) continue
      control('#' + id).disabled = current.history.every(op => other.history.some(o => o.id === op.id))
    }
    policy.disabled = false
    status.textContent = views[0]?.root === views[1]?.root
      ? 'Both replicas have the same state root.'
      : 'The replicas currently have different state roots.'
  } catch (error) {
    status.textContent = String(error)
  }
}

policy.onchange = () => { void run(async () => {}) }
cards.forEach((card, i) => {
  const time = element('input', card) as HTMLInputElement
  time.value = String(10 * (i + 1))
  element('.reserve', card).onclick = () => {
    if (time.reportValidity()) void run(() => call(i, 'reserve', { name: names[i], time: time.valueAsNumber }))
  }
})
element('#restart').onclick = () => { location.reload() }
element('#ab').onclick = () => { void run(() => deliver(0, 1)) }
element('#ba').onclick = () => { void run(() => deliver(1, 0)) }

await run(async () => {
  await Promise.all(ready)
  const bootstrap = await call(0, 'create', await call(1, 'identity'))
  await call(1, 'bootstrap', bootstrap)
  const rules = await Promise.all(['strict', 'waitlist'].map(rule => call<PeerView>(0, 'view', rule)))
  element('#diff').textContent = rules.map(({ rule }, i) => (i ? '+ ' : '− ') + rule).join('\n')
})
