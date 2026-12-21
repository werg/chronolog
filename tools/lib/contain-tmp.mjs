// `node --import ./tools/lib/contain-tmp.mjs …`: runs the process (and what it starts) inside an
// owned run directory; see containTmp in ./owned-temp.mjs.
import { containTmp } from './owned-temp.mjs'

containTmp()
