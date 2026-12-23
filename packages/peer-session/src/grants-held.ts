import { principalOf } from '@chronolog/canonical'

/** What somebody, named by their key or its id, holds in a table of grants: nothing by a name every object inherits (`constructor`). */
export function grantsHeld(grants: Readonly<Record<string, readonly string[]>> | undefined, keyOrId: string): readonly string[] {
  const id = principalOf(keyOrId)
  return grants !== undefined && Object.hasOwn(grants, id) ? grants[id]! : []
}
