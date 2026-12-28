//! A file that begins with `#!`, and an ELF file, start another program: `script-line.ts` is the other copy of all of this.
use alloc::string::String;
use alloc::vec::Vec;

/// So many bytes at the beginning of a file say how it starts.
pub const SCRIPT_HEAD: usize = 256;
/// So many scripts may stand before a program, each the interpreter of the one before.
const MAX_SCRIPTS: usize = 5;
const ACCES: u32 = 2;
const INVAL: u32 = 28;
const LOOP: u32 = 32;
const NOENT: u32 = 44;
const NOEXEC: u32 = 45;
/// The command that starts ELF files, with the arguments that glibc's takes.
const ELF_LOADER: &str = "/bin/ld.so";

#[derive(Debug, PartialEq, Eq)]
pub struct ScriptLine {
    /// The interpreter as it is written.
    pub interpreter: String,
    /// The rest of the line, if there is any.
    pub argument: Option<String>,
}

/// Whether a file that begins so is a script for the kernel.
fn is_script(head: &[u8]) -> bool {
    head.starts_with(b"#!")
}
/// Whether it is one of Linux's executables.
fn is_elf(head: &[u8]) -> bool {
    head.starts_with(b"\x7fELF")
}
/// Whether a file that begins so has another program started in its place.
pub fn starts_another(head: &[u8]) -> bool {
    is_script(head) || is_elf(head)
}

/// The first line of a script, of which `head` is the first `SCRIPT_HEAD` bytes: Linux's `load_script` (`fs/binfmt_script.c` of 6.8).
/// An errno: it names no interpreter, or not within these bytes (`NOEXEC`), or that is no UTF-8 (`INVAL`).
pub fn script_line(head: &[u8]) -> Result<ScriptLine, u32> {
    if !is_script(head) {
        return Err(NOEXEC);
    }
    const LAST: usize = SCRIPT_HEAD - 1;
    let mut bytes = [0u8; SCRIPT_HEAD];
    let n = head.len().min(SCRIPT_HEAD);
    bytes[..n].copy_from_slice(&head[..n]);
    let blank = |b: u8| b == b' ' || b == b'\t';
    let (written, ends) = (|b: u8| !blank(b), |b: u8| blank(b) || b == 0);
    // Where from `at` to `to`, both looked at, `is` holds first
    let first = |bytes: &[u8], at: usize, to: usize, is: &dyn Fn(u8) -> bool| (at..=to).find(|&i| is(bytes[i]));
    // A zero ends the search for the line's end, too
    let mut end = match first(&bytes, 0, LAST, &|b| b == b'\n' || b == 0) {
        Some(at) if bytes[at] == b'\n' => at,
        _ => {
            let name = first(&bytes, 2, LAST, &written).ok_or(NOEXEC)?;
            first(&bytes, name, LAST, &ends).ok_or(NOEXEC)?;
            LAST
        }
    };
    while blank(bytes[end - 1]) {
        end -= 1;
    }
    let name = first(&bytes, 2, end, &written).filter(|&at| at != end).ok_or(NOEXEC)?;
    let after = first(&bytes, name, end, &ends).filter(|&at| bytes[at] != 0);
    let argument = after.and_then(|at| first(&bytes, at, end, &written));
    bytes[end] = 0;
    if let (Some(after), Some(_)) = (after, argument) {
        bytes[after] = 0;
    }
    let text = |at: usize| {
        let to = first(&bytes, at, LAST, &|b| b == 0).unwrap_or(LAST);
        core::str::from_utf8(&bytes[at..to]).map(String::from).map_err(|_| INVAL)
    };
    Ok(ScriptLine { interpreter: text(name)?, argument: argument.map(text).transpose()? })
}

/// Why no program was found: the program that asked hears an errno, or the run stops.
pub enum Not<E> {
    Found(u32),
    Stop(E),
}
impl<E> From<u32> for Not<E> {
    fn from(errno: u32) -> Self {
        Not::Found(errno)
    }
}

/// What a file that is to run holds: a program, or one that starts another by its head and what it is called by.
pub enum Holds<P> {
    Program(P),
    Another { head: Vec<u8>, path: String },
}

/// Where a host looks for what a process starts.
pub trait ProgramFiles {
    type Place;
    type Program;
    type Stop;
    /// What is at `named`, counted from the directory of the process. `interpreter`: a script names it, and then it has to have the execute right whatever it is.
    fn find(&mut self, named: &str, interpreter: bool) -> Result<Self::Place, Not<Self::Stop>>;
    fn read(&mut self, place: Self::Place) -> Result<Holds<Self::Program>, Not<Self::Stop>>;
}

/// The program that a process starts by `named` with `args`, and the arguments that it gets.
/// What is wrong with a script comes before what is wrong with its interpreter, and that before their number, as on Linux.
pub fn program_of<F: ProgramFiles>(named: &str, mut args: Vec<String>, files: &mut F) -> Result<(F::Program, Vec<String>), Not<F::Stop>> {
    let mut named = String::from(named);
    let (mut scripts, mut elf) = (0, false);
    loop {
        // No name at all is the directory, as Linux finds the interpreter of a file that is `#!` and no more
        if scripts > 0 && named.is_empty() {
            return Err(ACCES.into());
        }
        let place = files.find(&named, scripts > 0).map_err(|not| match not {
            // Without the command, an ELF file is one for another machine
            Not::Found(NOENT) if elf => NOEXEC.into(),
            not => not,
        })?;
        if scripts > MAX_SCRIPTS {
            return Err(LOOP.into());
        }
        match files.read(place)? {
            Holds::Program(program) => return Ok((program, args)),
            Holds::Another { head, path } if is_elf(&head) => {
                elf = true;
                let first = if args.is_empty() { path.clone() } else { args.remove(0) };
                args.splice(0..0, [String::from(ELF_LOADER), String::from("--argv0"), first, path]);
                named = String::from(ELF_LOADER);
            }
            Holds::Another { head, path } => {
                elf = false;
                let ScriptLine { interpreter, argument } = script_line(&head)?;
                let rest = args.drain(..).skip(1).collect::<Vec<_>>();
                args.push(interpreter.clone());
                args.extend(argument);
                args.push(path);
                args.extend(rest);
                named = interpreter;
            }
        }
        scripts += 1;
    }
}
