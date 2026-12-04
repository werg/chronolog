/* global document, Worker, MessageChannel, location */
const names = ['Alice', 'Bob']
const status = document.querySelector('#status')
const cards = names.map(name => {
  const card = document.querySelector('#peer').content.cloneNode(true).firstElementChild
  card.querySelector('h2').textContent = name
  document.querySelector('.peers').append(card)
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
const policy = document.querySelector('#policy')
const buttons = [...document.querySelectorAll('.reserve, .exchange button, #policy')]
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
      card.querySelector('.holder').textContent = holder ?? 'Available'
      card.querySelector('.waitlist').textContent = waitlist.join(', ') || '—'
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
      card.querySelector('tbody').replaceChildren(...rows)
      card.querySelector('.ids').replaceChildren(...history.flatMap(op => [el('dt', op.name), el('dd', op.id)]))
      card.querySelector('.root').textContent = root
      card.querySelector('input').disabled = own
      card.querySelector('.reserve').disabled = own
    })
    for (const [index, id] of ['ab', 'ba'].entries()) {
      const other = views[1 - index].history
      document.querySelector('#' + id).disabled = views[index].history.every(op => other.some(o => o.id === op.id))
    }
    policy.disabled = false
    status.textContent = views[0].root === views[1].root ? 'Both replicas have the same state root.' : 'The replicas currently have different state roots.'
  } catch (error) { status.textContent = String(error) }
}
policy.onchange = () => run(async () => {})
cards.forEach((card, i) => {
  const time = card.querySelector('input')
  time.value = String(10 * (i + 1))
  card.querySelector('.reserve').onclick = () => {
    if (time.reportValidity()) void run(() => call(i, 'reserve', { name: names[i], time: time.valueAsNumber }))
  }
})
document.querySelector('#restart').onclick = () => location.reload()
document.querySelector('#ab').onclick = () => run(() => deliver(0, 1))
document.querySelector('#ba').onclick = () => run(() => deliver(1, 0))
await run(async () => {
  await Promise.all(ready)
  const genesis = await call(0, 'genesis', await call(1, 'identity'))
  await Promise.all(names.map((_, i) => call(i, 'open', genesis)))
  await call(1, 'bootstrap', await call(0, 'schema'))
  const rules = await Promise.all(['strict', 'waitlist'].map(rule => call(0, 'view', rule)))
  document.querySelector('#diff').textContent = rules.map(({ rule }, i) => (i ? '+ ' : '− ') + rule).join('\n')
})
