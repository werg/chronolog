// `node --import ./tools/lib/contain-tmp.ts …`: runs the process (and what it starts) inside an
// owned run directory; see containTmp in ./owned-temp.ts.
import { containTmp } from './owned-temp.ts'

containTmp()
