/** The approval window as a host serves it: an address and nothing else. */
import { serveApprovals } from '@chronolog/peer-session/approval-window'

serveApprovals({ root: document.querySelector('main')!, passkey: { rpId: location.hostname, name: 'Approvals' } })
