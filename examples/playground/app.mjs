/* global document, Worker, MessageChannel, location */
const names = ['Alice', 'Bob']
/** A part of this page's own markup, which holds every selector used here. */
const element = (selector, root = /** @type {ParentNode} */ (document)) => /** @type {HTMLElement} */ (root.querySelector(selector))
/** @returns {HTMLInputElement | HTMLButtonElement | HTMLSelectElement} */
const control = (selector, root) => /** @type {HTMLInputElement} */ (element(selector, root))
const status = element('#status')
const cards = names.map(name => {
  const template = /** @type {HTMLTemplateElement} */ (element('#peer'))
  const card = /** @type {HTMLElement} */ (/** @type {DocumentFragment} */ (template.content.cloneNode(true)).firstElementChild)
  element('h2', card).textContent = name
  element('.peers').append(card)
  return card
})
const workers = names.map(() => new Worker('./peer.mjs', { type: 'module' }))
const ready = workers.map(worker => new Promise((resolve, reject) => {
  worker.onmessage = resolve
  worker.onerror = event => reject(new Error(event.message))
}))
function call(index, action, input) {
  const { port1, port2 } = new MessageChannel()
  return new Promise((resolve, reject) => {
    port1.onmessage = ({ data }) => {
      port1.close()
      if (data.error) reject(new Error(data.error))
      else resolve(data.result)
    }
    workers[index].postMessage({ action, input, port: port2 }, [port2])
  })
}
const deliver = async (from, to) => call(to, 'merge', await call(from, 'export'))
const policy = control('#policy')
const buttons = /** @type {NodeListOf<HTMLButtonElement>} */ (document.querySelectorAll('.reserve, .exchange button, #policy'))
function el(tag, value) {
  const node = document.createElement(tag)
  node.textContent = value
  return node
}
async function run(action) {
  buttons.forEach(button => { button.disabled = true })
  try {
    await action()
    const views = await Promise.all(names.map((_, i) => call(i, 'view', policy.value)))
    views.forEach(({ holder, waitlist, history, root }, i) => {
      const card = cards[i], own = history.some(op => op.name === names[i])
      element('.holder', card).textContent = holder ?? 'Available'
      element('.waitlist', card).textContent = waitlist.join(', ') || '—'
      const rows = history.map((op, index) => {
        const tr = document.createElement('tr')
        for (const value of [index + 1, op.name, op.time, op.outcome]) tr.append(el('td', value))
        return tr
      })
      if (!rows.length) {
        const tr = document.createElement('tr'), td = el('td', 'No requests yet')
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
    for (const [index, id] of ['ab', 'ba'].entries()) {
      const other = views[1 - index].history
      control('#' + id).disabled = views[index].history.every(op => other.some(o => o.id === op.id))
    }
    policy.disabled = false
    status.textContent = views[0].root === views[1].root ? 'Both replicas have the same state root.' : 'The replicas currently have different state roots.'
  } catch (error) { status.textContent = String(error) }
}
policy.onchange = () => run(async () => {})
cards.forEach((card, i) => {
  const time = /** @type {HTMLInputElement} */ (element('input', card))
  time.value = String(10 * (i + 1))
  element('.reserve', card).onclick = () => {
    if (time.reportValidity()) void run(() => call(i, 'reserve', { name: names[i], time: time.valueAsNumber }))
  }
})
element('#restart').onclick = () => location.reload()
element('#ab').onclick = () => run(() => deliver(0, 1))
element('#ba').onclick = () => run(() => deliver(1, 0))
await run(async () => {
  await Promise.all(ready)
  const bootstrap = await call(0, 'create', await call(1, 'identity'))
  await call(1, 'bootstrap', bootstrap)
  const rules = await Promise.all(['strict', 'waitlist'].map(rule => call(0, 'view', rule)))
  element('#diff').textContent = rules.map(({ rule }, i) => (i ? '+ ' : '− ') + rule).join('\n')
})
