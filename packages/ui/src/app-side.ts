/**
 * The side of an app: it has what the app keeps for a tab, draws it, and says what a gesture asks for. It has no key, no log, and no say in what goes out.
 *
 * In a browser it runs in a Worker of its own that has no origin, so it can't open what the page keeps on the device either (`apart.ts`).
 */
import type { COMES, STATIC_SEND, AppModule, Event, Inside, Is, Node, PlaceKind } from './app.js'
import type { Reading } from './guard.js'
import type { Data, Value } from './translate.js'

/** Raw element tree returned by the isolated App Worker before the Guard stamps `means` into sending places. */
export interface AppRawDrawing {
  readonly places: readonly (readonly [at: string, node: Node])[]
  readonly top: readonly string[]
  /** Candidate static `sendHere` bindings extracted from `Ui.View`; Guard validates and fills `node.sending`. */
  readonly staticSends: readonly { readonly at: string; readonly kind: PlaceKind; readonly command: Data }[]
}

/** Messages from Guard Worker → App Worker. */
export type GuardToApp =
  | { readonly type: 'state'; readonly id: number; readonly rev: number; readonly known: Reading }
  | { readonly type: 'gesture'; readonly id: number; readonly at: string; readonly name: string; readonly event: Event }
  | { readonly type: 'commit'; readonly id: number; readonly pendingId: number }
  | { readonly type: 'discard'; readonly pendingId: number }
  | { readonly type: 'answered'; readonly id: number; readonly command: Data; readonly why: string | null }

/** Messages from App Worker → Guard Worker (NEVER carries signing authority or authoritative state). */
export type AppToGuard =
  | { readonly type: 'failed'; readonly id: number; readonly why: string }
  | { readonly type: 'drawn'; readonly id: number; readonly drawing: AppRawDrawing }
  | { readonly type: 'gesture.none'; readonly id: number }
  | { readonly type: 'gesture.local'; readonly id: number; readonly drawing: AppRawDrawing }
  | { readonly type: 'gesture.send'; readonly id: number; readonly pendingId: number; readonly placeKind: PlaceKind; readonly command: Data }

export type PortLike = Pick<MessagePort, 'postMessage' | 'addEventListener'> & { start?: () => void }

/** What `serveView` has of an app's module. In a browser a Worker hands it over by these names (`apart.ts`), in text that no type check reads. */
export const VIEWS_WITH = ['app', 'roots', 'call', 'now', 'read', 'make', 'items', 'into', 'out'] as const satisfies readonly (keyof AppModule)[]

/** Its text is what that Worker runs, so it uses nothing but what it is given. */
export function serveView(lean: Pick<AppModule, (typeof VIEWS_WITH)[number]>, port: PortLike): void {
  const [, , , start, next, answeredFn, viewFn] = lean.read('Ui.App', lean.roots[lean.app])
  let model: Value = start
  let knownVal: Value = null
  let currentViews = new Map<string, Value>()
  const pendingAfter = new Map<number, Value>()
  let pendingSeq = 0

  const drawRaw = (): AppRawDrawing => {
    if (!knownVal) return { places: [], top: [], staticSends: [] }
    const { read, now, call, out, items, roots } = lean
    const places: [string, Node][] = []
    const views = new Map<string, Value>()
    const staticSends: { readonly at: string; readonly kind: PlaceKind; readonly command: Data }[] = []

    const lay = (view: Value, at: string, into: Inside[]): void => {
      const keys = new Set<string>()
      let i = 0
      for (let [is, a, b] = read('Ui.View', view); ; [is, a, b] = read('Ui.View', view)) {
        one(is === 'both' ? a : view, `${at}/${i++}`, at, keys, into)
        if (is !== 'both') return
        view = b
      }
    }
    const one = (view: Value, at: string, around: string, keys: Set<string>, into: Inside[]): void => {
      const [is, a, b, on, within] = read('Ui.View', view)
      if (is === 'text') into.push({ text: String(now(a)) })
      if (is === 'both') lay(view, at, into)
      if (is === 'slot') { const inside: Inside[] = []; lay(b, at, inside); into.push({ slot: String(now(a)), inside }) }
      if (is === 'named') {
        const key = encodeURIComponent(String(now(a)))
        let mine = key
        for (let n = 2; keys.has(mine); n++) mine = `${key}~${n}`
        keys.add(mine)
        lay(b, `${around}/:${mine}`, into)
      }
      if (is !== 'el') return
      const inside: Inside[] = []
      into.push(at)
      const isPlain = out('is', b) as unknown as Is
      const handlers = items(on).map(o => {
        const [how, name, pk] = read('Ui.On', o)
        const kind = (how).startsWith('send') ? out('placeKind', pk) as PlaceKind : undefined
        return (kind ? [now(name), how, kind] : [now(name), how]) as Node['on'][number]
      })
      const [hasStatic, pair] = read('Option', call(roots['Ui.View.staticSend' satisfies typeof STATIC_SEND], null, null, view))
      if (hasStatic === 'some') {
        const [, pkVal, cmdVal] = read('Prod', pair)
        staticSends.push({ at, kind: out('placeKind', pkVal) as PlaceKind, command: out('command', cmdVal) })
      }
      views.set(at, view)
      places.push([at, { el: String(now(a)), is: isPlain, on: handlers, inside }])
      lay(within, at, inside)
    }

    const top: Inside[] = []
    lay(call(viewFn, knownVal, model), '', top)
    currentViews = views
    return {
      places,
      top: top.map(x => { if (typeof x === 'string') return x; throw new Error('What an app draws has to be in an element') }),
      staticSends,
    }
  }

  const hear = (msg: GuardToApp): void => {
    if (msg.type === 'state') {
      knownVal = lean.make('Ui.Known', 'mk', lean.into('state', msg.known.state), lean.make('Ui.Reader', 'mk', msg.known.me, msg.known.lang))
      port.postMessage({ type: 'drawn', id: msg.id, drawing: drawRaw() } satisfies AppToGuard)
    } else if (msg.type === 'gesture') {
      const there = currentViews.get(msg.at)
      if (!there) { port.postMessage({ type: 'gesture.none', id: msg.id } satisfies AppToGuard); return }
      let comesRes: Value
      try {
        comesRes = lean.call(lean.roots['Ui.View.comes' satisfies typeof COMES], null, null, msg.name, lean.into('event', msg.event), there)
      } catch (error) {
        if ((error as { code?: unknown }).code === 'NOT_OF_ITS_FORM') {
          port.postMessage({ type: 'gesture.none', id: msg.id } satisfies AppToGuard)
          return
        }
        throw error
      }
      const [is, both] = lean.read('Option', comesRes)
      if (is === 'none') { port.postMessage({ type: 'gesture.none', id: msg.id } satisfies AppToGuard); return }
      const [, , outcome] = lean.read('Prod', both)
      const [oKind, a, b, c] = lean.read('Ui.Outcome', outcome)
      if (oKind === 'local_') {
        model = lean.now(lean.call(next, knownVal, model, a))
        port.postMessage({ type: 'gesture.local', id: msg.id, drawing: drawRaw() } satisfies AppToGuard)
      } else {
        const pendingId = ++pendingSeq
        pendingAfter.set(pendingId, c)
        if (pendingAfter.size > 64) {
          const oldest = pendingAfter.keys().next().value
          if (oldest !== undefined) pendingAfter.delete(oldest)
        }
        port.postMessage({
          type: 'gesture.send',
          id: msg.id,
          pendingId,
          placeKind: lean.out('placeKind', a) as PlaceKind,
          command: lean.out('command', b),
        } satisfies AppToGuard)
      }
    } else if (msg.type === 'commit') {
      const afterVal = pendingAfter.get(msg.pendingId) ?? null
      pendingAfter.delete(msg.pendingId)
      if (afterVal && knownVal) {
        const [hasAfter, e] = lean.read('Option', afterVal)
        if (hasAfter === 'some') model = lean.now(lean.call(next, knownVal, model, e))
      }
      port.postMessage({ type: 'drawn', id: msg.id, drawing: drawRaw() } satisfies AppToGuard)
    } else if (msg.type === 'discard') {
      pendingAfter.delete(msg.pendingId)
    } else if (msg.type === 'answered') {
      model = lean.call(
        answeredFn,
        model,
        lean.into('command', msg.command),
        msg.why === null ? lean.make('Option', 'none') : lean.make('Option', 'some', msg.why),
      )
      port.postMessage({ type: 'drawn', id: msg.id, drawing: drawRaw() } satisfies AppToGuard)
    }
  }
  port.addEventListener('message', (event: MessageEvent<GuardToApp>) => {
    const msg = event.data
    try { hear(msg) } catch (error) { if ('id' in msg) port.postMessage({ type: 'failed', id: msg.id, why: error instanceof Error ? error.message : String(error) } satisfies AppToGuard) }
  })
  port.start?.()
}
