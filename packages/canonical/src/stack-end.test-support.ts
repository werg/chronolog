/**
 * Call it with less and less stack left, until there is too little to begin. Whatever it throws is taken back at the top, where there is room to
 * look at it.
 */
export function atTheEndOfTheStack<T>(call: () => T, answered: (value: T) => void, threw: (error: unknown) => void): void {
  // Not `return down(…)`: WebKit gives a tail call no frame of its own, so its stack would never end
  const down = (frames: number): T => {
    const value: T = frames === 0 ? call() : down(frames - 1)
    return value
  }
  const attempt = (frames: number): boolean => {
    let value: T
    try { value = down(frames) } catch (error) { threw(error); return false }
    answered(value)
    return true
  }
  let enough = 1_000
  while (attempt(enough)) enough = Math.ceil(enough * 1.02)
  // Frames get smaller while the engine learns the function, so this goes on for some time after the first that failed
  const step = Math.ceil(enough / 5_000)
  for (let frames = Math.floor(enough / 1.03), failed = 0; failed < 100; frames += step) failed = attempt(frames) ? 0 : failed + 1
}
