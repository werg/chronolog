/**
 * The `chronolog:machine` provider. The bridge itself is small and part of the sandbox; what is
 * heavy is content a binding's derivation descriptor names (the emulator reactor, the device-host
 * package) and the disk and RAM images a run starts from. A page log prefetches the first when a
 * binding declares derivations this device may run, and the second when this device will run the
 * machine soon (docs/PERFORMANCE.md, "Lazy builtins").
 */
import type { BuiltinContent, BuiltinLoadContext, BuiltinProvider, BuiltinUse, MachineBuiltinDriver } from '@chronolog/materializer'
import { MACHINE_BUILTIN_ID } from '@chronolog/materializer/machine-bridge'
import { parseCasRef } from '@chronolog/records'

export interface MachineProviderOptions {
  /** Load the bridge (default: the sandbox's own, `{ builtinId: MACHINE_BUILTIN_ID }`). */
  readonly load?: (context: BuiltinLoadContext) => Promise<MachineBuiltinDriver>
  /** The images to prefetch for a log this device will run the machine on (default `machineImageContent`). */
  readonly content?: (use: BuiltinUse) => readonly BuiltinContent[]
}

const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u
const HEX = /^[0-9a-f]{64}$/u

/** Every CAS root a machine record names: `cas:` references anywhere, and 64-hex values of `…root` / `…Root` fields. */
function machineRoots(value: unknown, out: Set<string>): void {
  if (Array.isArray(value)) { for (const v of value) machineRoots(v, out); return }
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'string' && CAS_REF.test(value)) out.add(parseCasRef(value))
    return
  }
  for (const [key, v] of Object.entries(value)) {
    if (typeof v === 'string' && HEX.test(v) && /root$/iu.test(key)) out.add(v)
    else machineRoots(v, out)
  }
}

/**
 * The images a vm topic's state names for this device: its base `image` and the `machine` record
 * (checkpoint root, `ramRoot`) of each session this device ran (`ranSessions`), in fetch order.
 * A record with a `hotPages` working set (a list of page hashes or `cas:` references, or one
 * manifest node that links its pages) yields that set first, at high priority, then its root nodes alone: every other page is left to
 * the machine's on-demand faults. A record without one yields its roots with everything they link
 * (the bridge would otherwise fault on each page it touches).
 */
export function machineImageContent(use: BuiltinUse): readonly BuiltinContent[] {
  const hot: BuiltinContent[] = []
  const rest: BuiltinContent[] = []
  const seen = new Set<string>()
  const push = (list: BuiltinContent[], item: BuiltinContent): void => {
    if (seen.has(item.root)) return
    seen.add(item.root)
    list.push(item)
  }
  const add = (value: unknown, label: string): void => {
    const record = value !== null && typeof value === 'object' && !Array.isArray(value) ? value as { readonly hotPages?: unknown } : null
    const roots = new Set<string>()
    const { hotPages: pages, ...others } = record ?? { hotPages: undefined }
    machineRoots(record === null ? value : others, roots)
    if (Array.isArray(pages)) {
      for (const page of pages) {
        const hash = typeof page === 'string' ? (CAS_REF.test(page) ? parseCasRef(page) : HEX.test(page) ? page : null) : null
        if (hash !== null) push(hot, { root: hash, label: `${label} (working set)`, closure: false, priority: 'high' })
      }
      for (const root of roots) push(rest, { root, label, closure: false })
    } else if (typeof pages === 'string' && (CAS_REF.test(pages) || HEX.test(pages))) {
      // A working-set manifest node that links its pages: its closure is the hot set
      push(hot, { root: CAS_REF.test(pages) ? parseCasRef(pages) : pages, label: `${label} (working set)`, priority: 'high' })
      for (const root of roots) push(rest, { root, label, closure: false })
    } else {
      for (const root of roots) push(rest, { root, label })
    }
  }
  for (const topic of use.topics) {
    const state = topic.state as { readonly image?: unknown; readonly sessions?: Readonly<Record<string, { readonly machine?: unknown }>> } | null
    if (state === null || typeof state !== 'object') continue
    if (state.image !== undefined) add(state.image, 'Machine image')
    const sessions = state.sessions
    if (sessions === null || typeof sessions !== 'object') continue
    for (const name of topic.ranSessions) {
      const session = Object.hasOwn(sessions, name) ? sessions[name] : undefined
      if (session?.machine !== undefined) add(session.machine, `Machine session ${name}`)
    }
  }
  return [...hot, ...rest]
}

/** The `chronolog:machine` provider (one per device runtime). */
export function machineProvider(options: MachineProviderOptions = {}): BuiltinProvider<'chronolog:machine'> {
  return {
    builtin: 'chronolog:machine',
    id: MACHINE_BUILTIN_ID,
    label: 'Linux machine',
    load: options.load ?? (() => Promise.resolve({ builtinId: MACHINE_BUILTIN_ID })),
    content: options.content ?? machineImageContent,
  }
}
