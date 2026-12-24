/** The approval window as a host serves it: an address and nothing else. */
import { serveApprovals } from '../../packages/peer-session/src/approval-page.js'

serveApprovals({ root: document.querySelector('main')!, passkey: { rpId: location.hostname, name: 'Approvals' } })
