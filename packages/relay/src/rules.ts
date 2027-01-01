//@ backend dafny
/**
 * What the relay, the gateway and the client decide, apart from everything they do: numbers and truths in, one out. The laws are written for LemmaScript
 * as the ledger has them (its `AGENTS.md`, step "dafny"). They are NOT proved here so far: Chronolog has neither LemmaScript nor Dafny among
 * its checks (README, "What is checked"). Until then they say what the tests and `specs/tla/RelayPath.tla` hold this file to.
 */

/** The size class of a message: `smallest` doubled until it fits, or 0 where that is more than `largest`. */
export function sizeClass(length: number, smallest: number, largest: number): number {
  //@ verify
  //@ requires length >= 0 && smallest >= 1
  //@ ensures \result === 0 || (\result >= length && \result >= smallest && \result <= largest)
  //@ ensures \result === 0 || \result === smallest || \result < 2 * length
  //@ ensures length <= smallest && smallest <= largest ==> \result === smallest
  //@ decreases largest - smallest + 1
  if (smallest > largest) return 0
  if (length <= smallest) return smallest
  return sizeClass(length, 2 * smallest, largest)
}

/** Whether a gateway whose clock says `now` takes a request of that date. */
export function takesDate(now: number, date: number, skew: number): boolean {
  //@ verify
  //@ ensures \result === (now - skew <= date && date <= now + skew)
  return now - date <= skew && date - now <= skew
}

/**
 * Until when a gateway remembers a request that it opened at `now`, also one it refused: as long as a key can still open it (`keyLife`), whatever its date.
 * Forgotten sooner, a relay could bring it again, have the gateway say truthfully-sounding that it did nothing, and hand that to a client which then
 * asks a second time (`specs/tla/RelayPath-soon.cfg`). Two skews more, for gateways whose clocks differ.
 */
export function rememberUntil(now: number, skew: number, keyLife: number): number {
  //@ verify
  //@ requires skew >= 1 && keyLife >= 0
  //@ ensures \result > now + keyLife
  //@ ensures \result === now + keyLife + 2 * skew
  return now + keyLife + 2 * skew
}

/** Whether a path would show the person's address to the service, or to whoever is asked for the service. */
export function exposes(relays: number, isDirect: boolean): boolean {
  //@ verify
  //@ requires relays >= 0
  //@ ensures \result === (relays === 0 && isDirect)
  return relays === 0 && isDirect
}

/** How many times a request is sealed: as often as somebody passes it on, and once where only a proxy does. Never less for a path that is longer. */
export function sealings(relays: number): number {
  //@ verify
  //@ requires relays >= 0
  //@ ensures \result >= 1 && \result >= relays
  //@ ensures relays >= 1 ==> \result === relays
  return relays === 0 ? 1 : relays
}

/** Whether relay `at` (from 0) gets to see the person's address. */
export function seesAddress(at: number, isDirect: boolean): boolean {
  //@ verify
  //@ ensures \result === (at === 0 && isDirect)
  return at === 0 && isDirect
}

/** Whether relay `at` of so many gets to see which service is asked. */
export function seesService(at: number, relays: number): boolean {
  //@ verify
  //@ requires 0 <= at && at < relays
  //@ ensures \result === (at === relays - 1)
  //@ ensures \result && at === 0 ==> relays === 1
  return at === relays - 1
}
