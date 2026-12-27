//! For the comparison with the linker in TypeScript: `link` reads from its input, again and again, a program and a shell (each a length, 4 bytes little-endian, and as many
//! bytes; no shell: a length of 2^32 - 1), and prints each result the same way (none: a length of 2^32 - 1).
use std::io::{Read, Write};

fn main() {
    let (mut all, mut out) = (Vec::new(), Vec::new());
    std::io::stdin().read_to_end(&mut all).unwrap();
    let mut rest = &all[..];
    let mut next = || {
        let (n, more) = rest.split_first_chunk::<4>()?;
        let n = u32::from_le_bytes(*n) as usize;
        let (it, more) = if n == u32::MAX as usize { (None, more) } else { (Some(&more[..n]), &more[n..]) };
        rest = more;
        Some(it)
    };
    while let (Some(Some(program)), Some(shell)) = (next(), next()) {
        match chronolog_kept_code::link::link(program, shell) {
            Ok(made) => {
                out.extend_from_slice(&(made.len() as u32).to_le_bytes());
                out.extend_from_slice(&made);
            }
            Err(_) => out.extend_from_slice(&u32::MAX.to_le_bytes()),
        }
    }
    std::io::stdout().write_all(&out).unwrap();
}
