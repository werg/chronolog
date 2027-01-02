//! From WebAssembly over hidden values to a circuit: docs/SECRET_PROGRAMS.md.
//!
//! `compile` runs the program once in `chronolog-wires`, with wires for what is hidden. What it returns is a function of the module and the shape alone.

pub mod bits;
pub mod build;
pub mod check;
pub mod circuit;
pub mod keyed;
pub mod lower;
pub mod mixed;

use build::{Wires, V};
use chronolog_wires::word;
use chronolog_wires::{Machine, Values, Why};
pub use circuit::{Circuit, Line, Wire};
pub use lower::Module;

/// What everybody may know about a run before it: which function, its public input, and the sizes of what is hidden.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    pub entry: String,
    pub public: Vec<u8>,
    /// The bits of each hidden input, in order: 8, 16, 32 or 64. In memory they lie without gaps, lowest byte first.
    pub secret: Vec<u8>,
    /// The same for the output.
    pub output: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub steps: u64,
    pub gates: usize,
    pub memory: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Limits { steps: 200_000_000, gates: 50_000_000, memory: 64 << 20 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The bytes are no module that Chronolog runs.
    Module(String),
    /// It lacks a function that it has to export, or has another type for it.
    Export(String),
    /// What the shape says doesn't fit into the program's areas, or isn't what the program gives.
    Shape(String),
    /// The run stopped. `at` says where.
    Stopped { why: Why, at: String },
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Module(why) => write!(f, "not a module that runs here: {why}"),
            Refused::Export(name) => write!(f, "{name}"),
            Refused::Shape(why) => write!(f, "{why}"),
            Refused::Stopped { why, at } => write!(f, "{at}: {}", reason(*why)),
        }
    }
}
impl std::error::Error for Refused {}

pub fn reason(why: Why) -> &'static str {
    match why {
        Why::Branch => "a hidden value decides where the program goes on. Work out both and `pick` one",
        Why::Address => "a hidden value decides which memory is used. Go through all of it, as `lookup` does",
        Why::Length => "a hidden value decides how much memory is used. Lengths are public",
        Why::Callee => "a hidden value decides which function is called",
        Why::Divisor => "a division whose divisor is hidden, or that could overflow for some secrets. Use `div_rem`",
        Why::CallsOut => "it calls something outside of itself",
        Why::Unsupported => "an instruction that circuits don't have: a float, a vector or a reference",
        Why::Unreachable => "the program gave up, whatever the secrets are (a panic?)",
        Why::OutOfBounds => "memory that isn't there",
        Why::DivideByZero => "a division by 0",
        Why::Overflow => "a division that overflows",
        Why::BadCallee => "a call of no function, or of one of another type",
        Why::TooLong => "more steps, calls or gates than allowed",
    }
}

/// Where a program has its inputs and its output: what its `*_area` functions say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub at: usize,
    pub size: usize,
}

fn bytes_of(widths: &[u8], what: &str) -> Result<usize, Refused> {
    let mut sum = 0usize;
    for w in widths {
        if !matches!(w, 8 | 16 | 32 | 64) {
            return Err(Refused::Shape(format!("{what}: {w} bits. It is 8, 16, 32 or 64")));
        }
        sum += *w as usize / 8;
    }
    Ok(sum)
}

/// Runs a module on a kind of value, with the hidden inputs given as such values. Returns the outputs, each with the width that the shape names.
pub fn run<X: Values>(x: &mut X, module: &Module, shape: &Shape, secrets: &[X::V], limits: Limits) -> Result<Vec<X::V>, Refused> {
    let secret_bytes = bytes_of(&shape.secret, "secret")?;
    let output_bytes = bytes_of(&shape.output, "output")?;
    if secrets.len() != shape.secret.len() {
        return Err(Refused::Shape(format!("{} secrets, and the shape has {}", secrets.len(), shape.secret.len())));
    }
    let program = &module.program;
    let stopped = |stop: chronolog_wires::Stop| Refused::Stopped { why: stop.why, at: module.place(stop.func, stop.pc) };
    let entry = module.export(&shape.entry, 2, 1)?;
    let mut machine = Machine::new(x, program, limits.steps);
    let mut area = |x: &mut X, name: &str, used: usize| -> Result<Area, Refused> {
        let func = module.export(name, 0, 1)?;
        let said = machine.call(x, program, func, &[]).map_err(stopped)?;
        let n = x.known(said[0]).ok_or_else(|| Refused::Export(format!("{name}: depends on a secret")))?;
        let (at, size) = (n & 0xffff_ffff, n >> 32);
        let area = Area { at: at as usize, size: size as usize };
        if at + size > machine.memory.len() as u64 {
            return Err(Refused::Export(format!("{name}: outside of the memory")));
        }
        if used > area.size {
            return Err(Refused::Shape(format!("{name} has room for {} bytes, and the shape has {used}", area.size)));
        }
        Ok(area)
    };
    let public = area(x, "public_area", shape.public.len())?;
    let secret = area(x, "secret_area", secret_bytes)?;
    let output = area(x, "output_area", output_bytes)?;
    for (i, byte) in shape.public.iter().enumerate() {
        machine.memory[public.at + i] = x.number(u64::from(*byte));
    }
    let mut at = secret.at;
    for (value, width) in secrets.iter().zip(&shape.secret) {
        for i in 0..width / 8 {
            // Of a value of exactly this width
            machine.memory[at] = word::slice(x, *value, 8 * i, 8);
            at += 1;
        }
    }
    let lengths = [x.number(shape.public.len() as u64), x.number(secret_bytes as u64)];
    let said = machine.call(x, program, entry, &lengths).map_err(stopped)?;
    match x.known(said[0]) {
        Some(n) if n == output_bytes as u64 => {}
        Some(n) => return Err(Refused::Shape(format!("it gives {n} bytes, and the shape has {output_bytes}"))),
        None => return Err(Refused::Stopped { why: Why::Length, at: format!("the result of {}", shape.entry) }),
    }
    let mut at = output.at;
    let mut out = Vec::with_capacity(shape.output.len());
    for width in &shape.output {
        let mut v = machine.memory[at];
        for i in 1..width / 8 {
            v = word::concat(x, v, 8 * i, machine.memory[at + i as usize], 8);
        }
        at += *width as usize / 8;
        out.push(v);
    }
    Ok(out)
}

/// The circuit of a program for a shape.
pub fn compile(wasm: &[u8], shape: &Shape, limits: Limits) -> Result<Circuit, Refused> {
    let module = Module::read(wasm, limits.memory)?;
    bytes_of(&shape.secret, "secret")?;
    let mut wires = Wires::new(&shape.secret, limits.gates);
    let secrets: Vec<V> = (0..shape.secret.len()).map(|i| V::Wire(i as u32)).collect();
    let outputs = run(&mut wires, &module, shape, &secrets, limits)?;
    Ok(wires.finish(&outputs, &shape.output))
}

/// The same program in the same interpreter with numbers: what the circuit has to give.
pub fn run_plain(wasm: &[u8], shape: &Shape, secrets: &[u64], limits: Limits) -> Result<Vec<u64>, Refused> {
    let module = Module::read(wasm, limits.memory)?;
    run(&mut chronolog_wires::Numbers, &module, shape, secrets, limits)
}
