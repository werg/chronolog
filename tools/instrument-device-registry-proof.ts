import { rejectDeviceRegistryProofProfile } from '../packages/materializer/src/device-registry-proof.js'

// Historical qualification inputs remain in proofs/device-registry; a new ML-DSA guest needs independent qualification.
rejectDeviceRegistryProofProfile()
