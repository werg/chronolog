/**
 * Experimental accounting shared by every instance in one machine transition.
 * No scheduler, continuation codec, accepted execution profile or rollback is
 * supplied here. The caller must stage all guest/host changes until success.
 */
export const CONTINUATION_WORK_FORMAT = 'chronolog-continuation-work-prototype/v1'
export const INTERRUPT_WORK_FORMAT = 'chronolog-continuation-interrupt-work/v1'
export const MAX_INTERRUPT_DEPTH = 16

export type WorkKind = 'kernel' | 'user' | 'host' | 'restore' | 'snapshot'
export type FuelPolicy = 'lifetime' | 'per-transition'

export interface ContinuationWorkPolicy {
  readonly fuelPolicy: FuelPolicy
  readonly maxFuel: number
  readonly taskSliceFuel: number
  readonly maxCounterBytes?: number
  readonly maxTasks?: number
}

export interface NormalizedWorkPolicy {
  readonly fuelPolicy: FuelPolicy
  readonly maxFuel: number
  readonly taskSliceFuel: number
  readonly maxCounterBytes: number
  readonly maxTasks: number
}

export interface InterruptReservation {
  readonly eventId: bigint
  readonly userFuel: bigint
}

export interface WorkTaskView {
  readonly id: number
  readonly userFuelUsed: bigint
  readonly sliceFuelUsed: bigint
  readonly completedSlices: bigint
  readonly preemptionRequested: boolean
  readonly reservations?: readonly InterruptReservation[]
}

export interface WorkTaskSnapshot {
  readonly id: number
  readonly userFuelUsed: string
  readonly sliceFuelUsed: string
  readonly completedSlices: string
  readonly reservations?: readonly { readonly eventId: string; readonly userFuel: string }[]
}

export interface ContinuationWorkSnapshot {
  readonly format: typeof CONTINUATION_WORK_FORMAT | typeof INTERRUPT_WORK_FORMAT
  readonly policy: NormalizedWorkPolicy
  readonly transitions: string
  readonly cumulativeFuelUsed: string
  readonly byKind: Record<WorkKind, string>
  readonly tasks: readonly WorkTaskSnapshot[]
}

export interface TransitionSummary {
  readonly transitionIndex: bigint
  readonly fuelUsed: number
  readonly quantumFuelUsed: number
  readonly cumulativeFuelUsed: bigint
  readonly byKind: Record<WorkKind, number>
}

export interface ContinuationWorkMeter {
  beginTransition(suppliedCommand: unknown): void
  debit(suppliedCommand: unknown): { readonly yieldRequested: boolean; readonly taskPreemptionRequested: boolean }
  shouldYield(): boolean
  task(taskId: number): WorkTaskView
  reserveTaskSlice?(taskId: number): InterruptReservation
  acknowledgeTaskSlice(taskId: number, eventId?: bigint): void
  finishTransition(): TransitionSummary
  snapshot(): ContinuationWorkSnapshot
}

export interface InterruptWorkMeter extends ContinuationWorkMeter {
  reserveTaskSlice(taskId: number): InterruptReservation
}

interface StoredTask {
  readonly id: number
  readonly userFuelUsed: bigint
  readonly sliceFuelUsed: bigint
  readonly completedSlices: bigint
  reservations?: InterruptReservation[]
}

interface ActiveTransition {
  readonly quantumFuel: number
  used: bigint
  quantumUsed: bigint
  readonly byKind: Record<WorkKind, bigint>
}

const kinds: readonly WorkKind[] = ['kernel', 'user', 'host', 'restore', 'snapshot']
const policyKeys = ['fuelPolicy', 'maxFuel', 'taskSliceFuel', 'maxCounterBytes', 'maxTasks'] as const
function error(code: string): never { throw new Error(`CONTINUATION_WORK_${code}`) }
const plain = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
  && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
const keysAre = (value: unknown, expected: readonly string[]): value is Record<string, unknown> =>
  plain(value) && Object.keys(value).length === expected.length && expected.every(key => Object.hasOwn(value, key))
const positive = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value > 0
const validTask = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= -1
const zeroKinds = (): Record<WorkKind, bigint> => ({ kernel: 0n, user: 0n, host: 0n, restore: 0n, snapshot: 0n })
const decimalKinds = (values: Record<WorkKind, bigint>): Record<WorkKind, string> => ({
  kernel: values.kernel.toString(),
  user: values.user.toString(),
  host: values.host.toString(),
  restore: values.restore.toString(),
  snapshot: values.snapshot.toString(),
})

/**
 * Policy fields are immutable across restoration; quantumFuel is chosen per
 * transition. A checkpoint is conditional accounting state, not ancestry proof.
 * Restore/snapshot work consumes the hard cap but cannot request a soft yield.
 */
export function createContinuationWorkMeter(suppliedPolicy: ContinuationWorkPolicy, suppliedSnapshot?: unknown): ContinuationWorkMeter {
  return createMeter(suppliedPolicy, suppliedSnapshot, false)
}

/**
 * Interrupt entry reserves only the work that provoked it. A synchronous user
 * callback inside that entry can itself consume a slice, be interrupted and
 * suspend. Only the matching, innermost real kernel return acknowledges work.
 * The distinction is semantic and has its own non-interchangeable wire format.
 */
export function createInterruptWorkMeter(suppliedPolicy: ContinuationWorkPolicy, suppliedSnapshot?: unknown): InterruptWorkMeter {
  return createMeter(suppliedPolicy, suppliedSnapshot, true) as InterruptWorkMeter
}

function createMeter(suppliedPolicy: unknown, suppliedSnapshot: unknown, reentrant: boolean): ContinuationWorkMeter {
  const format = reentrant ? INTERRUPT_WORK_FORMAT : CONTINUATION_WORK_FORMAT
  if (!plain(suppliedPolicy) || Object.keys(suppliedPolicy).some(key => !(policyKeys as readonly string[]).includes(key))) error('POLICY')
  const rawFuelPolicy = suppliedPolicy.fuelPolicy
  const rawMaxFuel = suppliedPolicy.maxFuel
  const rawTaskSliceFuel = suppliedPolicy.taskSliceFuel
  const rawMaxCounterBytes = suppliedPolicy.maxCounterBytes ?? 32
  const rawMaxTasks = suppliedPolicy.maxTasks ?? 128
  if (
    (rawFuelPolicy !== 'lifetime' && rawFuelPolicy !== 'per-transition')
    || !positive(rawMaxFuel)
    || !positive(rawTaskSliceFuel)
    || typeof rawMaxCounterBytes !== 'number'
    || !Number.isSafeInteger(rawMaxCounterBytes)
    || rawMaxCounterBytes < 8
    || rawMaxCounterBytes > 1024
    || !positive(rawMaxTasks)
    || rawMaxTasks > 65_536
  ) {
    error('POLICY')
  }
  const policy: NormalizedWorkPolicy = {
    fuelPolicy: rawFuelPolicy,
    maxFuel: rawMaxFuel,
    taskSliceFuel: rawTaskSliceFuel,
    maxCounterBytes: rawMaxCounterBytes,
    maxTasks: rawMaxTasks,
  }
  const counterLimit = 1n << BigInt(policy.maxCounterBytes * 8)
  const maxDecimalLength = Math.ceil(policy.maxCounterBytes * 8 * Math.LOG10E * Math.LN2)
  const parseCounter = (value: unknown): bigint => {
    if (typeof value !== 'string' || value.length > maxDecimalLength || !/^(?:0|[1-9][0-9]*)$/u.test(value)) error('SNAPSHOT_COUNTER')
    const parsed = BigInt(value)
    if (parsed >= counterLimit) error('SNAPSHOT_COUNTER')
    return parsed
  }
  let transitions = 0n
  let cumulative = 0n
  const totals = zeroKinds()
  const tasks = new Map<number, StoredTask>()
  if (suppliedSnapshot !== undefined) {
    const snapshot = suppliedSnapshot
    if (!keysAre(snapshot, ['format', 'policy', 'transitions', 'cumulativeFuelUsed', 'byKind', 'tasks'])) {
      error('SNAPSHOT_BINDING')
    }
    const snapshotPolicy = snapshot.policy
    const snapshotByKind = snapshot.byKind
    if (!keysAre(snapshotPolicy, policyKeys) || !keysAre(snapshotByKind, kinds)) {
      error('SNAPSHOT_BINDING')
    }
    if (
      snapshot.format !== format
      || policyKeys.some(key => snapshotPolicy[key] !== policy[key])
      || !Array.isArray(snapshot.tasks)
      || snapshot.tasks.length > policy.maxTasks
    ) {
      error('SNAPSHOT_BINDING')
    }
    transitions = parseCounter(snapshot.transitions)
    cumulative = parseCounter(snapshot.cumulativeFuelUsed)
    for (const kind of kinds) totals[kind] = parseCounter(snapshotByKind[kind])
    if (
      kinds.reduce((total, kind) => total + totals[kind], 0n) !== cumulative
      || (policy.fuelPolicy === 'lifetime' && cumulative > BigInt(policy.maxFuel))
    ) {
      error('SNAPSHOT_ACCOUNTING')
    }
    let previous = -2
    let totalUser = 0n
    for (const task of snapshot.tasks) {
      if (
        !keysAre(task, ['id', 'userFuelUsed', 'sliceFuelUsed', 'completedSlices', ...(reentrant ? ['reservations'] : [])])
        || !validTask(task.id)
        || task.id <= previous
      ) {
        error('SNAPSHOT_TASK')
      }
      previous = task.id
      const saved: StoredTask = {
        id: task.id,
        userFuelUsed: parseCounter(task.userFuelUsed),
        sliceFuelUsed: parseCounter(task.sliceFuelUsed),
        completedSlices: parseCounter(task.completedSlices),
      }
      if (
        saved.sliceFuelUsed > saved.userFuelUsed
        || saved.completedSlices * BigInt(policy.taskSliceFuel) > saved.userFuelUsed - saved.sliceFuelUsed
      ) {
        error('SNAPSHOT_ACCOUNTING')
      }
      if (reentrant) {
        if (!Array.isArray(task.reservations) || task.reservations.length > MAX_INTERRUPT_DEPTH) error('SNAPSHOT_INTERRUPT')
        const issued = saved.completedSlices + BigInt(task.reservations.length)
        const charged = saved.userFuelUsed - saved.sliceFuelUsed
        const slice = BigInt(policy.taskSliceFuel)
        if (issued >= counterLimit || issued * slice > charged || (issued === 0n && charged !== 0n)) error('SNAPSHOT_ACCOUNTING')
        let priorEvent = 0n
        let priorFuel = 0n
        saved.reservations = []
        for (const event of task.reservations) {
          if (!keysAre(event, ['eventId', 'userFuel'])) error('SNAPSHOT_INTERRUPT')
          const eventId = parseCounter(event.eventId)
          const userFuel = parseCounter(event.userFuel)
          // Gaps are already returned inner calls. Every gap must have cost
          // at least one full slice per event, including after this event.
          if (
            eventId <= priorEvent
            || eventId > issued
            || userFuel < priorFuel + (eventId - priorEvent) * slice
            || userFuel + (issued - eventId) * slice > charged
            || (eventId === issued && userFuel !== charged)
          ) {
            error('SNAPSHOT_INTERRUPT')
          }
          saved.reservations.push({ eventId, userFuel })
          priorEvent = eventId
          priorFuel = userFuel
        }
      }
      totalUser += saved.userFuelUsed
      tasks.set(saved.id, saved)
    }
    if (totalUser !== totals.user) error('SNAPSHOT_ACCOUNTING')
  }
  let active: ActiveTransition | null = null
  let failed = false
  function fail(code: string): never { failed = true; error(code) }
  const usable = (): void => { if (failed) error('FAILED_CANDIDATE') }
  const command = (value: unknown, required: readonly string[], optional: readonly string[], code: string): Record<string, unknown> => {
    let fields: Record<string, unknown> | undefined
    try {
      if (plain(value)) {
        const descriptors = Object.getOwnPropertyDescriptors(value)
        const names = Reflect.ownKeys(descriptors)
        if (
          required.every(key => Object.hasOwn(descriptors, key))
          && names.every(key =>
            typeof key === 'string'
            && (required.includes(key) || optional.includes(key))
            && Object.hasOwn(descriptors[key]!, 'value'))
        ) {
          fields = Object.fromEntries((names as string[]).map(key => [key, descriptors[key]!.value]))
        }
      }
    } catch { /* Throwing proxy traps are invalid commands too. */ }
    if (fields === undefined) fail(code)
    return fields
  }
  const requireActive = (): ActiveTransition => {
    usable()
    if (active === null) fail('NO_TRANSITION')
    return active
  }
  const checked = (value: bigint): bigint => {
    if (value >= counterLimit) fail('COUNTER_EXHAUSTED')
    return value
  }
  const taskView = (taskId: number): WorkTaskView => {
    if (!validTask(taskId)) fail('TASK_ID')
    const task = tasks.get(taskId) ?? { id: taskId, userFuelUsed: 0n, sliceFuelUsed: 0n, completedSlices: 0n }
    return {
      ...task,
      ...(reentrant ? { reservations: (task.reservations ?? []).map(event => ({ ...event })) } : {}),
      preemptionRequested: task.sliceFuelUsed >= BigInt(policy.taskSliceFuel),
    }
  }
  const yieldRequested = (): boolean => active !== null && active.quantumUsed >= BigInt(active.quantumFuel)
  return Object.freeze({
    beginTransition(suppliedCommand: unknown): void {
      usable()
      if (active !== null) fail('TRANSITION_ACTIVE')
      const { quantumFuel } = command(suppliedCommand, ['quantumFuel'], [], 'QUANTUM')
      if (!positive(quantumFuel) || quantumFuel > policy.maxFuel) fail('QUANTUM')
      checked(transitions + 1n)
      active = { quantumFuel, used: 0n, quantumUsed: 0n, byKind: zeroKinds() }
    },
    debit(suppliedCommand: unknown) {
      const current = requireActive()
      const { kind, units, taskId } = command(suppliedCommand, ['kind', 'units'], ['taskId'], 'DEBIT')
      if (
        typeof kind !== 'string'
        || !(kinds as readonly string[]).includes(kind)
        || typeof units !== 'number'
        || !Number.isSafeInteger(units)
        || units < 0
        || (taskId !== undefined && !validTask(taskId))
        || (kind === 'user' && taskId === undefined)
      ) {
        fail('DEBIT')
      }
      const workKind = kind as WorkKind
      const amount = BigInt(units)
      const next = checked(cumulative + amount)
      const used = current.used + amount
      if ((policy.fuelPolicy === 'lifetime' ? next : used) > BigInt(policy.maxFuel)) fail('HARD_FUEL')
      let updatedTask: StoredTask | undefined
      if (workKind === 'user') {
        const id = taskId as number
        const previous = tasks.get(id)
        if (previous === undefined && tasks.size >= policy.maxTasks) fail('TASK_LIMIT')
        updatedTask = {
          id,
          userFuelUsed: checked((previous?.userFuelUsed ?? 0n) + amount),
          sliceFuelUsed: checked((previous?.sliceFuelUsed ?? 0n) + amount),
          completedSlices: previous?.completedSlices ?? 0n,
          ...(reentrant ? { reservations: previous?.reservations ?? [] } : {}),
        }
      }
      // Check every failure before mutating this debit's counters.
      cumulative = next
      totals[workKind] += amount
      current.used = used
      current.byKind[workKind] += amount
      if (workKind !== 'restore' && workKind !== 'snapshot') current.quantumUsed += amount
      if (updatedTask !== undefined) tasks.set(taskId as number, updatedTask)
      return {
        yieldRequested: yieldRequested(),
        taskPreemptionRequested: taskId !== undefined && taskView(taskId).preemptionRequested,
      }
    },
    shouldYield(): boolean { usable(); return yieldRequested() },
    task(taskId: number): WorkTaskView { usable(); return taskView(taskId) },
    ...(reentrant ? {
      reserveTaskSlice(taskId: number): InterruptReservation {
        requireActive()
        const view = taskView(taskId)
        const reservations = view.reservations ?? []
        if (!view.preemptionRequested) fail('SLICE_NOT_EXHAUSTED')
        if (reservations.length >= MAX_INTERRUPT_DEPTH) fail('INTERRUPT_DEPTH')
        const event: InterruptReservation = {
          eventId: checked(view.completedSlices + BigInt(reservations.length) + 1n),
          userFuel: view.userFuelUsed,
        }
        tasks.set(taskId, {
          id: taskId,
          userFuelUsed: view.userFuelUsed,
          sliceFuelUsed: 0n,
          completedSlices: view.completedSlices,
          reservations: [...reservations, event],
        })
        return { ...event }
      },
    } : {}),
    /** Only after the pinned guest scheduler has serviced this task's request. */
    acknowledgeTaskSlice(taskId: number, eventId?: bigint): void {
      requireActive()
      const view = taskView(taskId)
      if (reentrant) {
        const reservations = view.reservations ?? []
        if (typeof eventId !== 'bigint' || reservations.at(-1)?.eventId !== eventId) fail('INTERRUPT_RETURN')
        tasks.set(taskId, {
          id: taskId,
          userFuelUsed: view.userFuelUsed,
          sliceFuelUsed: view.sliceFuelUsed,
          completedSlices: checked(view.completedSlices + 1n),
          reservations: reservations.slice(0, -1),
        })
        return
      }
      if (!view.preemptionRequested) fail('SLICE_NOT_EXHAUSTED')
      const completedSlices = checked(view.completedSlices + 1n)
      tasks.set(taskId, { id: taskId, userFuelUsed: view.userFuelUsed, sliceFuelUsed: 0n, completedSlices })
    },
    finishTransition(): TransitionSummary {
      const current = requireActive()
      transitions = checked(transitions + 1n)
      const result: TransitionSummary = {
        transitionIndex: transitions,
        fuelUsed: Number(current.used),
        quantumFuelUsed: Number(current.quantumUsed),
        cumulativeFuelUsed: cumulative,
        byKind: {
          kernel: Number(current.byKind.kernel),
          user: Number(current.byKind.user),
          host: Number(current.byKind.host),
          restore: Number(current.byKind.restore),
          snapshot: Number(current.byKind.snapshot),
        },
      }
      active = null
      return result
    },
    snapshot(): ContinuationWorkSnapshot {
      usable()
      if (active !== null) fail('UNFINISHED_TRANSITION')
      return {
        format,
        policy: { ...policy },
        transitions: transitions.toString(),
        cumulativeFuelUsed: cumulative.toString(),
        byKind: decimalKinds(totals),
        tasks: [...tasks.values()].sort((a, b) => a.id - b.id).map(task => ({
          id: task.id,
          userFuelUsed: task.userFuelUsed.toString(),
          sliceFuelUsed: task.sliceFuelUsed.toString(),
          completedSlices: task.completedSlices.toString(),
          ...(reentrant ? {
            reservations: (task.reservations ?? []).map(event => ({
              eventId: event.eventId.toString(),
              userFuel: event.userFuel.toString(),
            })),
          } : {}),
        })),
      }
    },
  })
}
