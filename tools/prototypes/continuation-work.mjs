/**
 * Experimental accounting shared by every instance in one machine transition.
 * No scheduler, continuation codec, accepted execution profile or rollback is
 * supplied here. The caller must stage all guest/host changes until success.
 */
export const CONTINUATION_WORK_FORMAT = 'chronolog-continuation-work-prototype/v1'
const kinds = ['kernel', 'user', 'host', 'restore', 'snapshot']
const policyKeys = ['fuelPolicy', 'maxFuel', 'taskSliceFuel', 'maxCounterBytes', 'maxTasks']
const error = code => { throw new Error(`CONTINUATION_WORK_${code}`) }
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
const keysAre = (value, expected) => plain(value) && Object.keys(value).length === expected.length &&
  expected.every(key => Object.hasOwn(value, key))
const positive = value => Number.isSafeInteger(value) && value > 0
const validTask = value => Number.isSafeInteger(value) && value >= -1
const zeroKinds = () => Object.fromEntries(kinds.map(kind => [kind, 0n]))
const decimalKinds = values => Object.fromEntries(kinds.map(kind => [kind, values[kind].toString()]))

/**
 * Policy fields are immutable across restoration; quantumFuel is chosen per
 * transition. A checkpoint is conditional accounting state, not ancestry proof.
 * Restore/snapshot work consumes the hard cap but cannot request a soft yield.
 */
export function createContinuationWorkMeter(suppliedPolicy, suppliedSnapshot) {
  if (!plain(suppliedPolicy) || Object.keys(suppliedPolicy).some(key => !policyKeys.includes(key))) error('POLICY')
  const policy = {
    fuelPolicy: suppliedPolicy.fuelPolicy,
    maxFuel: suppliedPolicy.maxFuel,
    taskSliceFuel: suppliedPolicy.taskSliceFuel,
    maxCounterBytes: suppliedPolicy.maxCounterBytes ?? 32,
    maxTasks: suppliedPolicy.maxTasks ?? 128,
  }
  if (!['lifetime', 'per-transition'].includes(policy.fuelPolicy) || !positive(policy.maxFuel) ||
      !positive(policy.taskSliceFuel) || !Number.isSafeInteger(policy.maxCounterBytes) ||
      policy.maxCounterBytes < 8 || policy.maxCounterBytes > 1024 || !positive(policy.maxTasks) ||
      policy.maxTasks > 65_536) error('POLICY')
  const counterLimit = 1n << BigInt(policy.maxCounterBytes * 8)
  const maxDecimalLength = Math.ceil(policy.maxCounterBytes * 8 * Math.LOG10E * Math.LN2)
  const parseCounter = value => {
    if (typeof value !== 'string' || value.length > maxDecimalLength || !/^(?:0|[1-9][0-9]*)$/u.test(value)) error('SNAPSHOT_COUNTER')
    const parsed = BigInt(value)
    if (parsed >= counterLimit) error('SNAPSHOT_COUNTER')
    return parsed
  }
  let transitions = 0n
  let cumulative = 0n
  const totals = zeroKinds()
  const tasks = new Map()
  if (suppliedSnapshot !== undefined) {
    const snapshot = suppliedSnapshot
    if (!keysAre(snapshot, ['format', 'policy', 'transitions', 'cumulativeFuelUsed', 'byKind', 'tasks']) ||
        snapshot.format !== CONTINUATION_WORK_FORMAT || !keysAre(snapshot.policy, policyKeys) ||
        policyKeys.some(key => snapshot.policy[key] !== policy[key]) ||
        !keysAre(snapshot.byKind, kinds) || !Array.isArray(snapshot.tasks) || snapshot.tasks.length > policy.maxTasks) error('SNAPSHOT_BINDING')
    transitions = parseCounter(snapshot.transitions)
    cumulative = parseCounter(snapshot.cumulativeFuelUsed)
    for (const kind of kinds) totals[kind] = parseCounter(snapshot.byKind[kind])
    if (kinds.reduce((total, kind) => total + totals[kind], 0n) !== cumulative ||
        (policy.fuelPolicy === 'lifetime' && cumulative > BigInt(policy.maxFuel))) error('SNAPSHOT_ACCOUNTING')
    let previous = -2, totalUser = 0n
    for (const task of snapshot.tasks) {
      if (!keysAre(task, ['id', 'userFuelUsed', 'sliceFuelUsed', 'completedSlices']) ||
          !validTask(task.id) || task.id <= previous) error('SNAPSHOT_TASK')
      previous = task.id
      const saved = { id: task.id, userFuelUsed: parseCounter(task.userFuelUsed),
        sliceFuelUsed: parseCounter(task.sliceFuelUsed), completedSlices: parseCounter(task.completedSlices) }
      if (saved.sliceFuelUsed > saved.userFuelUsed ||
          saved.completedSlices * BigInt(policy.taskSliceFuel) > saved.userFuelUsed - saved.sliceFuelUsed) error('SNAPSHOT_ACCOUNTING')
      totalUser += saved.userFuelUsed
      tasks.set(saved.id, saved)
    }
    if (totalUser !== totals.user) error('SNAPSHOT_ACCOUNTING')
  }
  let active = null
  let failed = false
  const fail = code => { failed = true; return error(code) }
  const usable = () => { if (failed) error('FAILED_CANDIDATE') }
  const command = (value, required, optional, code) => {
    let fields
    try {
      if (plain(value)) {
        const descriptors = Object.getOwnPropertyDescriptors(value)
        const names = Reflect.ownKeys(descriptors)
        if (required.every(key => Object.hasOwn(descriptors, key)) && names.every(key =>
          typeof key === 'string' && (required.includes(key) || optional.includes(key)) &&
          Object.hasOwn(descriptors[key], 'value'))) {
          fields = Object.fromEntries(names.map(key => [key, descriptors[key].value]))
        }
      }
    } catch { /* Throwing proxy traps are invalid commands too. */ }
    if (fields === undefined) fail(code)
    return fields
  }
  const requireActive = () => {
    usable()
    if (active === null) fail('NO_TRANSITION')
  }
  const checked = value => {
    if (value >= counterLimit) fail('COUNTER_EXHAUSTED')
    return value
  }
  const taskView = taskId => {
    if (!validTask(taskId)) fail('TASK_ID')
    const task = tasks.get(taskId) ?? { id: taskId, userFuelUsed: 0n, sliceFuelUsed: 0n, completedSlices: 0n }
    return { ...task, preemptionRequested: task.sliceFuelUsed >= BigInt(policy.taskSliceFuel) }
  }
  const yieldRequested = () => active !== null && active.quantumUsed >= BigInt(active.quantumFuel)
  return Object.freeze({
    beginTransition(suppliedCommand) {
      usable()
      if (active !== null) fail('TRANSITION_ACTIVE')
      const { quantumFuel } = command(suppliedCommand, ['quantumFuel'], [], 'QUANTUM')
      if (!positive(quantumFuel) || quantumFuel > policy.maxFuel) fail('QUANTUM')
      checked(transitions + 1n)
      active = { quantumFuel, used: 0n, quantumUsed: 0n, byKind: zeroKinds() }
    },
    debit(suppliedCommand) {
      requireActive()
      const { kind, units, taskId } = command(suppliedCommand, ['kind', 'units'], ['taskId'], 'DEBIT')
      if (!kinds.includes(kind) || !Number.isSafeInteger(units) || units < 0 ||
          (taskId !== undefined && !validTask(taskId)) || (kind === 'user' && taskId === undefined)) fail('DEBIT')
      const amount = BigInt(units)
      const next = checked(cumulative + amount)
      const used = active.used + amount
      if ((policy.fuelPolicy === 'lifetime' ? next : used) > BigInt(policy.maxFuel)) fail('HARD_FUEL')
      let updatedTask
      if (kind === 'user') {
        const previous = tasks.get(taskId)
        if (previous === undefined && tasks.size >= policy.maxTasks) fail('TASK_LIMIT')
        updatedTask = {
          id: taskId,
          userFuelUsed: checked((previous?.userFuelUsed ?? 0n) + amount),
          sliceFuelUsed: checked((previous?.sliceFuelUsed ?? 0n) + amount),
          completedSlices: previous?.completedSlices ?? 0n,
        }
      }
      // Check every failure before mutating this debit's counters.
      cumulative = next
      totals[kind] += amount
      active.used = used
      active.byKind[kind] += amount
      if (kind !== 'restore' && kind !== 'snapshot') active.quantumUsed += amount
      if (updatedTask !== undefined) tasks.set(taskId, updatedTask)
      return { yieldRequested: yieldRequested(),
        taskPreemptionRequested: taskId !== undefined && taskView(taskId).preemptionRequested }
    },
    shouldYield() { usable(); return yieldRequested() },
    task(taskId) { usable(); return taskView(taskId) },
    /** Only after the pinned guest scheduler has serviced this task's request. */
    acknowledgeTaskSlice(taskId) {
      requireActive()
      const view = taskView(taskId)
      if (!view.preemptionRequested) fail('SLICE_NOT_EXHAUSTED')
      const completedSlices = checked(view.completedSlices + 1n)
      tasks.set(taskId, { id: taskId, userFuelUsed: view.userFuelUsed, sliceFuelUsed: 0n, completedSlices })
    },
    finishTransition() {
      requireActive()
      transitions = checked(transitions + 1n)
      const result = {
        transitionIndex: transitions, fuelUsed: Number(active.used), quantumFuelUsed: Number(active.quantumUsed),
        cumulativeFuelUsed: cumulative,
        byKind: Object.fromEntries(kinds.map(kind => [kind, Number(active.byKind[kind])])),
      }
      active = null
      return result
    },
    snapshot() {
      usable()
      if (active !== null) fail('UNFINISHED_TRANSITION')
      return { format: CONTINUATION_WORK_FORMAT, policy: { ...policy }, transitions: transitions.toString(),
        cumulativeFuelUsed: cumulative.toString(), byKind: decimalKinds(totals),
        tasks: [...tasks.values()].sort((a, b) => a.id - b.id).map(task => ({ id: task.id,
          userFuelUsed: task.userFuelUsed.toString(), sliceFuelUsed: task.sliceFuelUsed.toString(),
          completedSlices: task.completedSlices.toString() })) }
    },
  })
}
