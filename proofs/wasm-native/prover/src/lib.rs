//! Makes the proof that a run has its name (`chronolog_wasm_native::stated`), as a module without imports: what is asked goes in as bytes, and so does what is random.
//!
//! `asked`: what is random, and the fields of the run's statement as they are committed to (docs/RUN_STATEMENT.md). `len` is a little-endian number of 4 bytes.
//!
//! ```text
//! seed 32, from which all that is random comes | program's salt 32, zero if it isn't hidden | run's salt 32 | limits 16 | len, module | len, environment | len, place | len, input | len, args
//! ```

use chronolog_wasm_native::{
    sizes::{Kind, class_for},
    stated::{self, Proof, Question, TOO_LARGE},
};
use chronolog_wasm_native_checker::wire;
use rand::{SeedableRng, rngs::StdRng};

/// So much of a run is proved: beyond that it isn't tried.
const MOST_STEPS: u64 = 1 << 24;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let (now, rest) = self.0.split_at_checked(n).ok_or("a request cut short")?;
        self.0 = rest;
        Ok(now)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], &'static str> {
        Ok(self.take(N)?.try_into().expect("as long as was taken"))
    }
    fn field(&mut self) -> Result<&'a [u8], &'static str> {
        let n = u32::from_le_bytes(self.array()?);
        self.take(n as usize)
    }
}

/// The run's name, what a hidden program is known by (32 bytes, or zeros), and the proof. `most_words`: how much is committed to at once; it takes about 100 bytes of memory for each.
///
/// A run that doesn't fit into so many is refused before anything is proved. In several parts its proof would be larger than a device takes.
pub fn prove(
    asked: &[u8],
    most_words: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let mut asked = Reader(asked);
    let seed: [u8; 32] = asked.array()?;
    if seed == [0; 32] {
        return Err("nothing random".into());
    }
    let program_salt: [u8; 32] = asked.array()?;
    let salt = asked.array()?;
    let max_fuel = u64::from_le_bytes(asked.array()?);
    let max_memory = u64::from_le_bytes(asked.array()?);
    let module = asked.field()?;
    let of = Question {
        salt,
        max_fuel,
        max_memory,
        environment: asked.field()?.to_vec(),
        place: asked.field()?.to_vec(),
        input: asked.field()?.to_vec(),
        // Each has a zero after it
        args: (asked.field()?.split_inclusive(|b| *b == 0))
            .map(|a| a.strip_suffix(&[0]).map(<[u8]>::to_vec))
            .collect::<Option<_>>()
            .ok_or("arguments without their ends")?,
    };
    if !asked.0.is_empty() {
        return Err("a request with more than belongs to it".into());
    }
    let (program, secret) = if program_salt == [0; 32] {
        (stated::program(module)?, None)
    } else {
        let (program, secret) = stated::hide(module, program_salt)?;
        (program, Some(secret))
    };
    let rng = StdRng::from_seed(seed);
    let (run, name, known_by) = stated::run(&program, secret.as_ref(), &of, MOST_STEPS)?;
    let open = of.salt == [0; 32] && !program.hidden;
    // The tables of an open run are only as large as it needs, and their size shows when they are made
    if !open {
        let kind = if program.hidden {
            Kind::Hidden
        } else {
            Kind::Known
        };
        let rows: Vec<usize> = run.n_rows().iter().map(|(_, n)| *n).collect();
        let (class, shards) = class_for(kind, &rows, 0, most_words)?;
        if shards > 1 {
            return Err(format!(
                "{TOO_LARGE}: {} steps take {shards} parts of 2^{class} words",
                run.steps
            )
            .into());
        }
    }
    let proof = Proof {
        run: name,
        program: known_by,
        shards: stated::prove_run(&program, &run, open, most_words, rng)?,
    };
    let bytes = wire::write(wire::With::Names, &proof.shards);
    if bytes.len() > wire::MAX_BYTES {
        return Err(format!("{TOO_LARGE}: a proof of {} bytes", bytes.len()).into());
    }
    Ok([
        &proof.run[..],
        &proof.program.unwrap_or_default(),
        &bytes,
    ]
    .concat())
}

#[unsafe(no_mangle)]
pub extern "C" fn chronolog_prover_alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

/// Two numbers of 32 bits: where the answer lies, and how long it is. If the first bit of the length is set, the answer says why there is no proof.
/// # Safety
/// `asked` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_prover_prove(
    asked: *const u8,
    len: usize,
    most_words: usize,
) -> u64 {
    let asked = unsafe { core::slice::from_raw_parts(asked, len) };
    let (bytes, refused) = match prove(asked, most_words) {
        Ok(bytes) => (bytes, 0),
        Err(why) => (why.to_string().into_bytes(), 1 << 63),
    };
    let bytes = bytes.leak();
    refused | (bytes.len() as u64) << 32 | bytes.as_ptr().addr() as u64
}
