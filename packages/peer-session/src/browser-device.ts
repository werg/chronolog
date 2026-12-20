import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import { BrowserMetadataStore } from './browser-metadata.js'
import { assertBrowserProfileId } from './browser-profile.js'
import { openApplicationDevice, type ApplicationDevice } from './device.js'

export interface OpenBrowserDeviceOptions { readonly name: string; readonly create?: true }

const OPEN_BROWSER_DEVICE_OPTIONS = optionKeys<OpenBrowserDeviceOptions>()(['name', 'create'])

/** Open the protocol identity in its Worker; uses multi-tab lock-free IndexedDB storage. */
export async function openBrowserDevice(options: OpenBrowserDeviceOptions): Promise<ApplicationDevice> {
  assertKnownOptions(options, OPEN_BROWSER_DEVICE_OPTIONS, 'openBrowserDevice')
  if (typeof document !== 'undefined') throw new Error('BROWSER_PEER_WORKER_REQUIRED')
  assertBrowserProfileId(options.name)
  const metadata = await BrowserMetadataStore.open(options.name)
  try {
    return await openApplicationDevice({
      store: metadata,
      ...(options.create === undefined ? {} : { create: options.create }),
      async openStorage() {
        const { IndexedDbBytesStore } = await import(/*! @chronolog-lazy */ '@chronolog/records/indexeddb-browser')
        const store = await IndexedDbBytesStore.open(options.name, { create: true })
        return {
          store,
          close: () => store.close(),
        }
      },
      close: () => { metadata.close() },
    })
  } catch (error) { metadata.close(); throw error }
}
