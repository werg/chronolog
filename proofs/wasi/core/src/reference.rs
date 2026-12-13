//! Reference engine: interpret the metered module with wasmi (no fuel of its own; the injected
//! fuel global is the meter). Used by the reference guest and natively by the host tools.

use crate::host::{implemented_signature, runtime_defines, Instance, Process, Stop};
use crate::meter::{WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT};
use crate::statement::{Invocation, ModuleIdentity};
use crate::{finish, End};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use wasmi::{Caller, CompilationMode, Config, Engine, Extern, ExternType, Global, Linker, Memory, Module, Store, Val, ValType};

#[derive(Debug)]
struct HostStop(Stop);
impl fmt::Display for HostStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}
impl wasmi::errors::HostError for HostStop {}

struct Data {
    process: Option<Process>,
    memory: Option<Memory>,
    fuel: Option<Global>,
}

struct CallerInstance<'a, 'b> {
    caller: &'a mut Caller<'b, Data>,
}

impl Instance for CallerInstance<'_, '_> {
    fn memory(&mut self) -> &mut [u8] {
        match self.caller.data().memory {
            Some(m) => m.data_mut(&mut *self.caller),
            None => &mut [],
        }
    }
    fn fuel(&mut self) -> i64 {
        match self.caller.data().fuel.map(|g| g.get(&*self.caller)) {
            Some(Val::I64(v)) => v,
            _ => 0,
        }
    }
    fn set_fuel(&mut self, value: i64) {
        if let Some(g) = self.caller.data().fuel {
            let _ = g.set(&mut *self.caller, Val::I64(value));
        }
    }
}

struct StoreInstance<'a> {
    store: &'a mut Store<Data>,
}

impl Instance for StoreInstance<'_> {
    fn memory(&mut self) -> &mut [u8] {
        match self.store.data().memory {
            Some(m) => m.data_mut(&mut *self.store),
            None => &mut [],
        }
    }
    fn fuel(&mut self) -> i64 {
        match self.store.data().fuel.map(|g| g.get(&*self.store)) {
            Some(Val::I64(v)) => v,
            _ => 0,
        }
    }
    fn set_fuel(&mut self, value: i64) {
        if let Some(g) = self.store.data().fuel {
            let _ = g.set(&mut *self.store, Val::I64(value));
        }
    }
}

fn sig_char(t: &ValType) -> char {
    match t {
        ValType::I32 => 'i',
        ValType::I64 => 'I',
        ValType::F32 => 'f',
        ValType::F64 => 'F',
        _ => 'r',
    }
}

pub fn config() -> Config {
    let mut c = Config::default();
    c.wasm_mutable_global(true)
        .wasm_sign_extension(true)
        .wasm_saturating_float_to_int(true)
        .wasm_multi_value(true)
        .wasm_bulk_memory(true)
        .wasm_reference_types(true)
        .wasm_multi_memory(false)
        .wasm_tail_call(false)
        .wasm_extended_const(false)
        .wasm_custom_page_sizes(false)
        .wasm_wide_arithmetic(false)
        .floats(true)
        .consume_fuel(false)
        .compilation_mode(CompilationMode::LazyTranslation)
        // The injected depth meter traps at 1024 weighted frames; never trap earlier.
        .set_max_recursion_depth(4096)
        .set_max_stack_height(64 * 1024 * 1024);
    c
}

/// Execute `module` (original bytes) for `inv`: identify it, meter it, run `_start`.
/// Returns the journal, or an error when the runtime would not report an outcome.
pub fn run(inv: &Invocation, module: &[u8]) -> Result<crate::Finished, String> {
    let module_hash = crate::cas::blob_dag_hash(module);
    let mut process = Process::new(inv);
    let metered = match crate::meter::instrument(module, inv.max_memory_bytes, crate::meter::validate) {
        Ok(m) => m,
        Err(_) => {
            let id = ModuleIdentity { module: module_hash, metered: None };
            return finish(inv, &id, &mut process, None, End::Rejected);
        }
    };
    let metered_hash: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(&metered.bytes).into()
    };
    let id = ModuleIdentity { module: module_hash, metered: Some(metered_hash) };
    run_metered(inv, &id, &metered.bytes, process)
}

/// Execute already-metered bytes (the reference guest calls [`run`]; tests use this directly).
pub fn run_metered(inv: &Invocation, id: &ModuleIdentity, metered: &[u8], process: Process) -> Result<crate::Finished, String> {
    let engine = Engine::new(&config());
    let module = Module::new(&engine, metered).map_err(|e| alloc::format!("ENGINE_COMPILE: {e}"))?;
    let mut store = Store::new(&engine, Data { process: Some(process), memory: None, fuel: None });
    let mut linker = <Linker<Data>>::new(&engine);
    for import in module.imports() {
        let (m, f) = (import.module().to_string(), import.name().to_string());
        let ExternType::Func(ty) = import.ty() else {
            return Err(alloc::format!("LinkError: non-function import {m}.{f}"));
        };
        if !runtime_defines(&m, &f) {
            return Err(alloc::format!("LinkError: {m}.{f} is not defined by the runtime"));
        }
        let declared: String = ty.params().iter().map(sig_char).collect();
        let declared_results: String = ty.results().iter().map(sig_char).collect();
        if let Some((params, results)) = implemented_signature(&m, &f) {
            if declared != params || declared_results != results {
                return Err(alloc::format!("IMPORT_SIGNATURE: {m}.{f} declared ({declared})->({declared_results})"));
            }
        }
        let ty = ty.clone();
        let (mm, ff) = (m.clone(), f.clone());
        linker
            .func_new(&m, &f, ty, move |mut caller: Caller<'_, Data>, params: &[Val], results: &mut [Val]| {
                let args: Vec<u64> = params
                    .iter()
                    .map(|v| match v {
                        Val::I32(x) => u64::from(*x as u32),
                        Val::I64(x) => *x as u64,
                        _ => 0,
                    })
                    .collect();
                let mut process = caller.data_mut().process.take().expect("process");
                let r = process.call(&mut CallerInstance { caller: &mut caller }, &mm, &ff, &args);
                caller.data_mut().process = Some(process);
                match r {
                    Ok(v) => {
                        if let Some(slot) = results.first_mut() {
                            *slot = Val::I32(v as i32);
                        }
                        Ok(())
                    }
                    Err(stop) => Err(wasmi::Error::host(HostStop(stop))),
                }
            })
            .map_err(|e| alloc::format!("LINK: {e}"))?;
    }
    let instance = linker.instantiate_and_start(&mut store, &module).map_err(|e| alloc::format!("INSTANTIATE: {e}"))?;
    let memory = instance.get_memory(&store, "memory");
    let fuel = instance.get_global(&store, WASM_FUEL_GLOBAL_EXPORT);
    let depth = instance.get_global(&store, WASM_DEPTH_GLOBAL_EXPORT);
    let grow = instance.get_global(&store, WASM_GROW_REFUSED_GLOBAL_EXPORT);
    store.data_mut().memory = memory;
    store.data_mut().fuel = fuel;
    let start = match instance.get_export(&store, "_start") {
        Some(Extern::Func(f)) => f,
        _ => {
            let mut process = store.data_mut().process.take().expect("process");
            return finish(inv, id, &mut process, None, End::Rejected);
        }
    };
    if !start.ty(&store).params().is_empty() {
        return Err(String::from("UNSUPPORTED: _start with parameters"));
    }
    {
        let mut process = store.data_mut().process.take().expect("process");
        process.sync_to(&mut StoreInstance { store: &mut store });
        store.data_mut().process = Some(process);
    }
    if let Some(d) = depth {
        let _ = d.set(&mut store, Val::I32(0));
    }
    let mut results: Vec<Val> = start.ty(&store).results().iter().map(|t| Val::default_for_ty(*t)).collect();
    let call = start.call(&mut store, &[], &mut results);
    let end = match call {
        Ok(()) => End::Returned,
        Err(e) => {
            if let Some(stop) = e.downcast_ref::<HostStop>() {
                End::Stopped(stop.0.clone())
            } else if e.as_trap_code().is_some() {
                let read_i32 = |g: Option<Global>, store: &Store<Data>| match g.map(|g| g.get(store)) {
                    Some(Val::I32(v)) => i64::from(v),
                    _ => 0,
                };
                End::Trap { depth: read_i32(depth, &store), grow_refused: read_i32(grow, &store) != 0 }
            } else {
                return Err(alloc::format!("ENGINE: {e}"));
            }
        }
    };
    let mut process = store.data_mut().process.take().expect("process");
    finish(inv, id, &mut process, Some(&mut StoreInstance { store: &mut store }), end)
}
