using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (services = [(name = "main", worker = .main)]);
const main :Workerd.Worker = (
  modules = [
    (name = "worker.js", esModule = embed "worker.js"),
    (name = "bundled.wasm", wasm = embed "../out/root.release.wasm"),
    (name = "bytes", data = embed "../out/root.release.wasm"),
  ],
  compatibilityDate = "2026-11-01",
);
