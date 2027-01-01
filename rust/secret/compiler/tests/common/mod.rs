#![allow(dead_code)]
use chronolog_secret_compiler::bits::{to_bits, Adder, Bits};
use chronolog_secret_compiler::mixed::{to_mixed, Mixed};
use chronolog_secret_compiler::{compile, run_plain, Circuit, Limits, Shape};
use wasmi::{Engine as Wasmi, Instance, Linker, Memory, Module, Store};

/// Numbers that look random and are the same each time.
pub struct Random(pub u64);
impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    /// Often one of those where something changes.
    pub fn number(&mut self, width: u8) -> u64 {
        let top = 1u64 << (width - 1);
        let all = u64::MAX >> (64 - width);
        match self.below(8) {
            0 => 0,
            1 => 1,
            2 => all,
            3 => top,
            4 => top - 1,
            5 => self.next() & 0xff & all,
            _ => self.next() & all,
        }
    }
}

/// A module with the three areas: public at 1024, secret at 2048, output at 4096.
pub fn module(body: &str) -> Vec<u8> {
    let area = |name: &str, at: u64, size: u64| format!("(func (export \"{name}_area\") (result i64) (i64.const {}))", size << 32 | at);
    let text = format!("(module (memory (export \"memory\") 1) {} {} {} {body})", area("public", 1024, 256), area("secret", 2048, 1024), area("output", 4096, 1024));
    wat::parse_str(&text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}
pub fn shape(secret: &[u8], output: &[u8]) -> Shape {
    Shape { entry: "run".into(), public: Vec::new(), secret: secret.to_vec(), output: output.to_vec() }
}

/// The program in wasmi, which shares nothing with the compiler but the module.
pub struct Engine {
    engine: Wasmi,
    module: Module,
    store: Store<()>,
    instance: Instance,
    memory: Memory,
}
impl Engine {
    pub fn new(wasm: &[u8]) -> Self {
        let engine = Wasmi::default();
        let module = Module::new(&engine, wasm).expect("a module");
        let (store, instance, memory) = Self::start(&engine, &module);
        Engine { engine, module, store, instance, memory }
    }
    fn start(engine: &Wasmi, module: &Module) -> (Store<()>, Instance, Memory) {
        let mut store = Store::new(engine, ());
        let instance = <Linker<()>>::new(engine).instantiate_and_start(&mut store, module).expect("an instance");
        let memory = instance.get_memory(&store, "memory").expect("its memory");
        (store, instance, memory)
    }
    fn area(&mut self, name: &str) -> usize {
        let f = self.instance.get_typed_func::<(), i64>(&self.store, name).expect("an area");
        (f.call(&mut self.store, ()).expect("where it is") & 0xffff_ffff) as usize
    }
    /// None: it trapped. Each run has an instance of its own, as a circuit has: memory that an earlier one wrote would be read by the next.
    pub fn run(&mut self, shape: &Shape, secrets: &[u64]) -> Option<Vec<u64>> {
        (self.store, self.instance, self.memory) = Self::start(&self.engine, &self.module);
        let (public, secret, output) = (self.area("public_area"), self.area("secret_area"), self.area("output_area"));
        self.memory.write(&mut self.store, public, &shape.public).expect("room");
        let mut bytes = Vec::new();
        for (n, width) in secrets.iter().zip(&shape.secret) {
            bytes.extend_from_slice(&n.to_le_bytes()[..*width as usize / 8]);
        }
        self.memory.write(&mut self.store, secret, &bytes).expect("room");
        let f = self.instance.get_typed_func::<(i32, i32), i32>(&self.store, &shape.entry).expect("the entry");
        let given = f.call(&mut self.store, (shape.public.len() as i32, bytes.len() as i32)).ok()?;
        assert_eq!(given as usize, shape.output.iter().map(|w| *w as usize / 8).sum::<usize>());
        let mut at = output;
        let mut out = Vec::new();
        for width in &shape.output {
            let mut word = [0u8; 8];
            self.memory.read(&self.store, at, &mut word[..*width as usize / 8]).expect("there");
            at += *width as usize / 8;
            out.push(u64::from_le_bytes(word));
        }
        Some(out)
    }
}

/// A program in every form that there is.
pub struct Forms {
    pub wasm: Vec<u8>,
    pub shape: Shape,
    pub engine: Engine,
    pub circuit: Circuit,
    pub few: Bits,
    pub flat: Bits,
    pub mixed: Mixed,
}
impl Forms {
    pub fn new(wasm: Vec<u8>, shape: Shape) -> Self {
        let circuit = compile(&wasm, &shape, Limits::default()).unwrap_or_else(|e| panic!("{}: {e}", shape.entry));
        assert_eq!(Circuit::decode(&circuit.encode()).as_ref(), Ok(&circuit));
        let few = to_bits(&circuit, Adder::Few).expect("bits");
        let flat = to_bits(&circuit, Adder::Flat).expect("bits");
        let mixed = to_mixed(&circuit).expect("mixed");
        assert_eq!(Mixed::decode(&mixed.encode()).as_ref(), Ok(&mixed));
        Forms { engine: Engine::new(&wasm), wasm, shape, circuit, few, flat, mixed }
    }
    /// All forms give the same for these, which is returned.
    pub fn same(&mut self, secrets: &[u64]) -> Vec<u64> {
        let wanted = self.engine.run(&self.shape, secrets).expect("it doesn't trap");
        assert_eq!(self.circuit.eval(secrets).as_ref(), Ok(&wanted), "circuit of {secrets:x?}");
        assert_eq!(self.few.eval(secrets), wanted, "bits of {secrets:x?}");
        assert_eq!(self.flat.eval(secrets), wanted, "flat bits of {secrets:x?}");
        assert_eq!(self.mixed.eval(secrets).as_ref(), Ok(&wanted), "mixed of {secrets:x?}");
        wanted
    }
    pub fn plain(&self, secrets: &[u64]) -> Vec<u64> {
        run_plain(&self.wasm, &self.shape, secrets, Limits::default()).expect("it runs")
    }
}
