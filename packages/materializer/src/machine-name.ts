/** What `chronolog:machine` is, and its id by that. Whoever only has to know it by name loads no bridge (`machine-bridge.ts`). */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'

/** Guest cycles per fuel unit (a fuel unit is ~10k metered WASM instructions; a cycle costs ~50). */
export const MACHINE_CYCLES_PER_FUEL = 200
/**
 * The leaf of a machine's RAM and device-snapshot page files. The emulator hands RAM over in its own
 * 64 KiB pages; stored as 4 KiB leaves, a command that changes a few words of a page adds only the
 * pieces it changed, and zero pieces add nothing.
 */
export const MACHINE_PAGE_SIZE = 4096

export const MACHINE_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _open = _h.machineOpen, _step = _h.machineStep, _read9p = _h.machineRead9p, _complete9p = _h.machineComplete9p,
  _vsockPush = _h.machineVsockPush, _vsockDrain = _h.machineVsockDrain, _uart = _h.machineUart, _checkpoint = _h.machineCheckpoint, _close = _h.machineClose;
const _parse = JSON.parse, _stringify = JSON.stringify, _U8 = Uint8Array, _DV = DataView, _isView = ArrayBuffer.isView, _AB = ArrayBuffer, _TypeError = TypeError;
delete _h.machineOpen; delete _h.machineStep; delete _h.machineRead9p; delete _h.machineComplete9p; delete _h.machineVsockPush;
delete _h.machineVsockDrain; delete _h.machineUart; delete _h.machineCheckpoint; delete _h.machineClose;
function _buf(data) {
  if (data instanceof _AB) return data;
  if (_isView(data)) { const c = new _U8(data.byteLength); c.set(new _U8(data.buffer, data.byteOffset, data.byteLength)); return c.buffer; }
  throw new _TypeError('MACHINE_BYTES_INVALID');
}
export function open(options) {
  const id = _open(_stringify(options ?? {}));
  return {
    step(maxCycles, advanceMtime = 0) { return _parse(_step(id, Number(maxCycles), Number(advanceMtime))); },
    read9p() { return new _U8(_read9p(id)); },
    complete9p(bytes) { _complete9p(id, _buf(bytes)); },
    vsockPush(bytes) { _vsockPush(id, _buf(bytes)); },
    vsockDrain() {
      const all = new _U8(_vsockDrain(id));
      const dv = new _DV(all.buffer);
      const out = [];
      for (let o = 0; o < all.byteLength;) { const n = dv.getUint32(o, true); out.push(all.slice(o + 4, o + 4 + n)); o += 4 + n; }
      return out;
    },
    uart() { return new _U8(_uart(id)); },
    checkpoint() { return _parse(_checkpoint(id)); },
    close() { _close(id); },
  };
}
`

/** Normative description of `chronolog:machine@1`: changing any rule changes the pinned builtin id. */
export const MACHINE_BUILTIN_DESCRIPTOR = JSON.stringify({
  builtin: 'chronolog:machine',
  version: 1,
  shim: MACHINE_MODULE_SHIM,
  abi: 'chronolog-machine-reactor/v1: cm_init cm_boot cm_step cm_stop_arg0 cm_stop_arg1 cm_cycles cm_mtime cm_9p_request cm_9p_complete cm_vsock_push cm_vsock_drain cm_uart_drain cm_snapshot cm_commit cm_alloc cm_free cm_out_ptr; imports chronolog_pages only',
  ram: { pageSize: MACHINE_PAGE_SIZE, slot: 0 },
  snapshot: 'device snapshot bytes in a 4 KiB MerklePageFile',
  boot: 'open({ boot }): a fresh machine (no snapshot, no RAM) given cm_boot the bundle bytes of a 4 KiB MerklePageFile',
  metering: { cycles: 'wasmOps', cyclesPerFuel: MACHINE_CYCLES_PER_FUEL, stepClamp: 'affordable cycles', pages: 'per CAS node', bytes: 'hostBytesFuel' },
  stop: ['cycles', 'wfi', 'virtio9p', 'halted', 'fatal', 'virtioMmio9p', 'virtioMmioVsock'],
})
export const MACHINE_BUILTIN_ID = `chronolog:machine@1:${bytesToHex(sha256Sync(utf8(MACHINE_BUILTIN_DESCRIPTOR)))}`
