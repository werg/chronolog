//! `rows <module.wasm> <stdin file or -> [arg..]`: how many rows of each chip a run takes by its name, with the program hidden, and its translation. Proves nothing.

use chronolog_wasm_native::{machine::chips, stated};

fn main() -> Result<(), chronolog_wasm_native::Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let wasm = std::fs::read(&args[0])?;
    let input = if args[1] == "-" {
        vec![]
    } else {
        std::fs::read(&args[1])?
    };
    let of = stated::Question {
        salt: [1; 32],
        args: args[2..].iter().map(|a| a.clone().into_bytes()).collect(),
        input,
        max_fuel: 1 << 40,
        max_memory: 1 << 26,
        ..Default::default()
    };
    let (program, secret) = stated::hide(&wasm, [2; 32])?;
    let (run, ..) = stated::run(&program, Some(&secret), &of, 1 << 32)?;
    // With RUN_ONLY=1 there is no translation, which takes longer
    let translation = match std::env::var_os("RUN_ONLY") {
        Some(_) => run.n_rows().iter().map(|(name, _)| (*name, 0)).collect(),
        None => stated::run_translation(&wasm, &secret, 1 << 32)?.1.n_rows(),
    };
    println!(
        "{:>16} {:>6} {:>10} {:>10}",
        "", "words", "run", "translation"
    );
    // Words of all rows, and of the tables, which have a power of two of them and at least 8
    let (mut exact, mut whole) = ([0; 2], [0; 2]);
    let rows = run.n_rows().into_iter().zip(translation);
    for (chip, ((name, a), (_, b))) in chips().iter().zip(rows) {
        let words = chip.n_words();
        println!("{name:>16} {words:>6} {a:>10} {b:>10}");
        for (i, n) in [a, b].into_iter().enumerate().filter(|(_, n)| *n > 0) {
            exact[i] += words * n;
            whole[i] += words * n.next_power_of_two().max(8);
        }
    }
    println!("words of rows: {exact:?}, of tables: {whole:?}");
    Ok(())
}
