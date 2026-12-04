use std::{
    fs,
    io::{self, Read},
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = match std::env::args().nth(1) {
        Some(p) => fs::read_to_string(p)?,
        None => {
            let mut s = String::new();
            io::stdin().read_to_string(&mut s)?;
            s
        }
    };
    if input.len() > 8 * 1024 * 1024 {
        return Err("witness limit".into());
    }
    let witness = serde_json::from_str(&input)?;
    println!(
        "{}",
        String::from_utf8(chronolog_sequence_core::replay(&witness)?)?
    );
    Ok(())
}
