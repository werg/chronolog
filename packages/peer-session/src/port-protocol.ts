import { CHRONOLOG_PROTOCOL, protocolMismatch } from '@chronolog/protocol'

/**
 * What the messages between a tab and its Worker say they are: a name, then the number both builds have to share. The two can come from different
 * builds (a tab opened before an update), and then neither may wait for an answer the other never gives.
 */
export function portProtocol(name: string): string {
  return `${name}/${CHRONOLOG_PROTOCOL}`
}

/** Why a message that says it is `theirs` comes from another build than `ours`; null when it is this build's own or not of this protocol at all. */
export function otherBuild(theirs: unknown, ours: string): ReturnType<typeof protocolMismatch> {
  const name = ours.slice(0, ours.lastIndexOf('/') + 1)
  return typeof theirs === 'string' && theirs !== ours && theirs.startsWith(name) ? protocolMismatch(theirs.slice(name.length)) : null
}
