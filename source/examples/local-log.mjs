import { createApplicationSession, createLogGenesis, MemoryBytesStore, openApplicationDevice } from '@chronolog/peer-session'

/** Bootstrap two independent stores. Only genesis and its referenced code are shared. */
export async function openLocalLog(application, count = 2) {
  const devices = await Promise.all(Array.from({ length: count }, () =>
    openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
  const members = devices.map(device => ({
    publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true,
  }))
  const log = await createLogGenesis({
    ...application, privateLog: false, creator: { ...members[0], administrator: true }, members: members.slice(1),
  })
  return Promise.all(devices.map(device => createApplicationSession({
    device, genesis: log.genesisBytes, casNodes: log.casNodes,
  })))
}
