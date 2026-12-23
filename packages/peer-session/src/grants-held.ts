/** What `principalHex`, a name from outside, holds in a table of grants: nothing by a name every object inherits (`constructor`). */
export function grantsHeld(grants: Readonly<Record<string, readonly string[]>> | undefined, principalHex: string): readonly string[] {
  return grants !== undefined && Object.hasOwn(grants, principalHex) ? grants[principalHex]! : []
}
