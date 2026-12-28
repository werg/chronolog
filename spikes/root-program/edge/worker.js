// Whether Cloudflare's runtime runs the root's program: bundled with the service, and out of a log, where it is only bytes.
import bundled from 'bundled.wasm'
import bytes from 'bytes'
const words = { chronolog_proc: { cas_get: () => 0, sha256: () => 0, topic_write: () => 0 } }
export default {
  async test() {
    console.log(`bundled: ${new WebAssembly.Instance(bundled, words).exports.nothing(7) === 7 ? 'runs' : 'wrong'}`)
    for (const [how, compile] of [['new Module', () => new WebAssembly.Module(bytes)], ['compile', () => WebAssembly.compile(bytes)]]) {
      try { await compile(); console.log(`out of bytes, ${how}: compiles`) } catch (e) { console.log(`out of bytes, ${how}: ${e}`) }
    }
  },
}
