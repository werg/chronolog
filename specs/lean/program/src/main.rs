//! A program written in Lean, and a proof that it keeps what somebody else fixed.
//!
//! ```text
//! lean-program spec <theorem> <program> <root>... -- <fixed>...   < reference.export.gz   > spec.json
//! lean-program take <program> <root>...                           < any.export.gz         > program.export
//! lean-program check /pkg/spec/spec.json                          < release.export.gz     > program.export
//! ```
//!
//! With `--in <file>` first, the export is read from there.
//!
//! **A spec** says which theorem a release has to come with, and pins what its words mean: each declaration that the statement
//! rests on, but for the program that it is about, and each that whoever runs the program knows by its name (`<fixed>`: what
//! is computed by a native version, the components of a library, what the kernel itself takes a short way for). It pins all
//! else of the reference that isn't of the author's own module too, so that a release needn't prove that again. A name of
//! `<fixed>` that isn't in the reference may not be in a release either, and one that ends in a dot, such as `Ui.`, stands for
//! all that are called so. `spec` checks the whole reference first. The theorem has its name in the author's own module, as
//! `Board.keeps` for `Board.app`: elsewhere it would be pinned itself.
//!
//! **A release** passes if each declaration of a pinned name is the pinned one, everything else is accepted by the kernel on
//! the three axioms of Lean's library, and the theorem is there with just that statement. What is pinned has been checked
//! with the reference and isn't checked again: in place of the proof of a pinned theorem anything may stand.
//!
//! What comes out is the program as the kernel had it, `<program>` and `<root>`s with all that they compute with, in the
//! format of an export. So whoever runs it reads nothing that its author wrote. Of theorems only the names are left.
//! `take` gives the same without looking at a proof, for whoever is still writing it: what comes of it has passed nothing.
//! Exit code 0 says that it passed. Otherwise nothing is written, and the reason is on standard error.

mod digest;
mod written;

use digest::{hex, Encoder};
use flate2::bufread::GzDecoder;
use nanoda_lib::env::Declar;
use nanoda_lib::expr::Expr;
use nanoda_lib::parser::parse_export_file;
use nanoda_lib::pretty_printer::PpOptions;
use nanoda_lib::util::{Config, ExportFile, ExprPtr, NamePtr, TcCtx};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{BufReader, Write};

/// What the kernel or its axioms are known by. A release that means something else by one of these is none.
const KERNEL: &[&str] = &[
    "propext", "Quot.sound", "Classical.choice", "Quot", "Quot.mk", "Quot.lift", "Quot.ind", "Eq", "Eq.refl", "Nonempty", "Iff", "Nat", "Nat.zero", "Nat.succ", "Nat.add", "Nat.sub",
    "Nat.mul", "Nat.pow", "Nat.mod", "Nat.div", "Nat.beq", "Nat.ble", "Nat.gcd", "Nat.xor", "Nat.land", "Nat.lor", "Nat.shiftLeft", "Nat.shiftRight", "Nat.log2", "Bool", "Bool.true", "Bool.false",
    "String", "String.ofList", "Char", "Char.ofNat", "List", "List.nil", "List.cons",
];
const AXIOMS: [&str; 3] = ["Classical.choice", "Quot.sound", "propext"];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    format: String,
    /// Its name, and the digest of its statement.
    theorem: String,
    statement: String,
    /// What comes out: the program first.
    program: Vec<String>,
    /// Beginnings of names, such as `Ui.`: whatever is called so has to be pinned.
    closed: Vec<String>,
    /// The digest of each, or null where a release may have nothing of that name.
    pins: BTreeMap<String, Option<String>>,
}
const FORMAT: &str = "chronolog-lean-spec/v1";

type Res<T> = Result<T, String>;

pub fn constants<'t>(ctx: &TcCtx<'t, '_>, root: ExprPtr<'t>, seen: &mut HashSet<ExprPtr<'t>>, found: &mut Vec<NamePtr<'t>>) {
    let mut left = vec![root];
    while let Some(p) = left.pop() {
        if !seen.insert(p) {
            continue;
        }
        match ctx.read_expr(p) {
            Expr::Const { name, .. } => found.push(name),
            Expr::App { fun, arg, .. } => left.extend([fun, arg]),
            Expr::Pi { binder_type, body, .. } | Expr::Lambda { binder_type, body, .. } => left.extend([binder_type, body]),
            Expr::Let { binder_type, val, body, .. } => left.extend([binder_type, val, body]),
            Expr::Proj { ty_name, structure, .. } => {
                found.push(ty_name);
                left.push(structure)
            }
            _ => {}
        }
    }
}

/// Whatever a declaration is made of. Of a theorem that is its statement, never its proof.
fn direct<'t>(ctx: &TcCtx<'t, '_>, of: &Families<'t>, d: &Declar<'t>, seen: &mut HashSet<ExprPtr<'t>>) -> Vec<NamePtr<'t>> {
    let mut found = vec![];
    constants(ctx, d.info().ty, seen, &mut found);
    match d {
        Declar::Definition { val, .. } | Declar::Opaque { val, .. } => constants(ctx, *val, seen, &mut found),
        Declar::Inductive(i) => {
            let (_, _, _, _, all, ctors) = i.shape();
            found.extend(all.iter().chain(ctors).copied());
            found.extend(of.get(&d.info().name).into_iter().flatten().copied());
        }
        Declar::Constructor(c) => found.push(c.inductive_name),
        Declar::Recursor(r) => {
            found.extend(r.all_inductives.iter().copied());
            for rule in r.rec_rules.iter() {
                found.push(rule.ctor_name);
                constants(ctx, rule.val, seen, &mut found);
            }
        }
        _ => {}
    }
    found
}
/// The recursors of each type.
type Families<'t> = std::collections::HashMap<NamePtr<'t>, Vec<NamePtr<'t>>>;
pub fn families<'t>(ef: &ExportFile<'t>) -> Families<'t> {
    let mut of = Families::new();
    for (name, d) in ef.declars.iter() {
        if let Declar::Recursor(r) = d {
            for &i in r.all_inductives.iter() {
                of.entry(i).or_default().push(*name);
            }
        }
    }
    of
}

/// All that `roots` rest on.
fn closure<'t, 'p: 't>(ctx: &TcCtx<'t, 'p>, ef: &ExportFile<'t>, roots: Vec<NamePtr<'t>>) -> BTreeSet<usize> {
    let of = families(ef);
    let (mut all, mut left, mut seen) = (BTreeSet::new(), roots, HashSet::new());
    while let Some(name) = left.pop() {
        let Some((at, _, d)) = ef.declars.get_full(&name) else { panic!("{} isn't in the export", ef.name_to_string(name)) };
        if all.insert(at) {
            for n in direct(ctx, &of, d, &mut seen) {
                left.push(n);
            }
        }
    }
    all
}

fn read(input: impl std::io::Read) -> Res<ExportFile<'static>> {
    let config = Config {
        export_file_path: None,
        use_stdin: false,
        permitted_axioms: Some(AXIOMS.map(String::from).to_vec()),
        unpermitted_axiom_hard_error: true,
        num_threads: 1,
        stack_size_bytes: 32 * 1024 * 1024,
        nat_extension: true,
        string_extension: true,
        pp_declars: None,
        unknown_pp_declar_hard_error: false,
        pp_options: PpOptions::default(),
        pp_output_path: None,
        pp_to_stdout: false,
        print_success_message: false,
        print_axioms: false,
        unsafe_permit_all_axioms: false,
    };
    let (ef, _) = parse_export_file(BufReader::new(GzDecoder::new(BufReader::new(input))), config).map_err(|e| e.to_string())?;
    let mut names = HashSet::new();
    for (&name, d) in ef.declars.iter() {
        let s = ef.name_to_string(name);
        if matches!(d, Declar::Axiom { .. }) && (!AXIOMS.contains(&s.as_str()) || ef.find_name(&s) != Some(name)) {
            return Err(format!("axiom:{s}"));
        }
        // A part of a name may have a dot in it. Then two would be called the same.
        if !names.insert(s.clone()) {
            return Err(format!("two_of_a_name:{s}"));
        }
    }
    Ok(ef)
}

fn named<'p>(ef: &ExportFile<'p>, name: &str) -> Res<NamePtr<'p>> {
    ef.find_name(name).filter(|n| ef.declars.contains_key(n)).ok_or_else(|| format!("missing:{name}"))
}

fn statement<'a, 'p>(ef: &'a ExportFile<'p>, theorem: &str) -> Res<&'a Declar<'p>> {
    match &ef.declars[&named(ef, theorem)?] {
        d @ Declar::Theorem { .. } => Ok(d),
        _ => Err(format!("no_theorem:{theorem}")),
    }
}

fn starts(with: &[String], name: &str) -> bool {
    with.iter().any(|w| name.starts_with(w.as_str()))
}

fn spec(input: impl std::io::Read, theorem: &str, program: &[String], fixed: &[String]) -> Res<Spec> {
    let ef = read(input)?;
    ef.check_all_declars_serial();
    let about = named(&ef, program.first().ok_or("no_program")?)?;
    let claim = statement(&ef, theorem)?.info().ty;
    let mut pins: BTreeMap<String, Option<String>> = BTreeMap::new();
    let (closed, fixed): (Vec<String>, Vec<String>) = fixed.iter().cloned().partition(|n| n.ends_with('.'));
    let mut roots: Vec<_> = ef.declars.keys().copied().filter(|&n| starts(&closed, &ef.name_to_string(n))).collect();
    for name in KERNEL.iter().map(|s| s.to_string()).chain(fixed.iter().cloned()) {
        match named(&ef, &name) {
            Ok(n) => roots.push(n),
            Err(_) => {
                pins.insert(name, None);
            }
        }
    }
    for name in &program[1..] {
        named(&ef, name)?;
    }
    let (statement, digests) = ef.with_ctx(|ctx| pinned(ctx, &ef, claim, about, roots))?;
    pins.extend(digests);
    own_theorem(theorem, &pins)?;
    Ok(Spec { format: FORMAT.into(), theorem: theorem.into(), statement, program: program.to_vec(), closed, pins })
}

/// What is pinned isn't proved again. So the theorem itself may not be, and it has to have its name in the module of the program.
fn own_theorem(theorem: &str, pins: &BTreeMap<String, Option<String>>) -> Res<()> {
    if pins.contains_key(theorem) { Err(format!("theorem_of_another_module:{theorem}")) } else { Ok(()) }
}

/// The digest of the statement, and those of all that it and `roots` rest on, but for the program itself.
fn pinned<'t, 'p: 't>(ctx: &TcCtx<'t, 'p>, ef: &ExportFile<'t>, claim: ExprPtr<'t>, about: NamePtr<'t>, mut roots: Vec<NamePtr<'t>>) -> Res<(String, Vec<(String, Option<String>)>)> {
    let mut found = vec![];
    constants(ctx, claim, &mut HashSet::new(), &mut found);
    if !found.contains(&about) {
        return Err("the theorem says nothing of the program".into());
    }
    roots.extend(found.into_iter().filter(|&n| n != about));
    let mut all = closure(ctx, ef, roots);
    if all.contains(&ef.declars.get_index_of(&about).unwrap()) {
        return Err("what is fixed rests on the program".into());
    }
    let of = ef.name_to_string(about);
    let own = [format!("{}.", of.split('.').next().unwrap()), format!("_private.{}.", of.split('.').next().unwrap())];
    all.extend((0..ef.declars.len()).filter(|&i| !starts(&own, &ef.name_to_string(*ef.declars.get_index(i).unwrap().0))));
    let mut enc = Encoder::new(ctx);
    let digests = all.iter().map(|&i| ef.declars.get_index(i).unwrap()).map(|(&n, d)| (ef.name_to_string(n), Some(hex(&enc.declaration(d))))).collect();
    Ok((hex(&enc.expr(claim)), digests))
}

/// What of a release isn't pinned, by its places. Refuses it if something isn't what the spec says.
fn free<'t, 'p: 't>(ctx: &TcCtx<'t, 'p>, ef: &ExportFile<'t>, spec: &Spec) -> Res<Vec<usize>> {
    let mut free = vec![];
    let mut enc = Encoder::new(ctx);
    for (i, (&name, d)) in ef.declars.iter().enumerate() {
        let s = ef.name_to_string(name);
        match spec.pins.get(&s) {
            Some(Some(pin)) if *pin == hex(&enc.declaration(d)) => {}
            Some(Some(_)) => return Err(format!("not_as_pinned:{s}")),
            Some(None) => return Err(format!("not_known_to_the_spec:{s}")),
            None if starts(&spec.closed, &s) => return Err(format!("not_known_to_the_spec:{s}")),
            None => {
                // The kernel compares these when it checks their type, and that of a pinned one isn't checked again
                let types = match d {
                    Declar::Recursor(r) => r.all_inductives.to_vec(),
                    Declar::Constructor(c) => vec![c.inductive_name],
                    _ => vec![],
                };
                if types.iter().any(|&t| spec.pins.contains_key(&ef.name_to_string(t))) {
                    return Err(format!("not_of_that_type:{s}"));
                }
                free.push(i);
            }
        }
    }
    if hex(&enc.expr(statement(ef, &spec.theorem)?.info().ty)) != spec.statement {
        return Err(format!("another_statement:{}", spec.theorem));
    }
    Ok(free)
}

fn check(input: impl std::io::Read, spec: &Spec) -> Res<Vec<u8>> {
    if spec.format != FORMAT {
        return Err("another_format_of_spec".into());
    }
    own_theorem(&spec.theorem, &spec.pins)?;
    let ef = read(input)?;
    let free = ef.with_ctx(|ctx| free(ctx, &ef, spec))?;
    let roots = places(&ef, &spec.program)?;
    for i in free {
        ef.check_declar(ef.declars.get_index(i).unwrap().1);
    }
    Ok(written::program(&ef, &roots))
}

fn places(ef: &ExportFile<'_>, names: &[String]) -> Res<Vec<usize>> {
    names.iter().map(|n| Ok(ef.declars.get_index_of(&named(ef, n)?).unwrap())).collect()
}

fn run(args: &[String]) -> Res<Vec<u8>> {
    let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
    let input: Box<dyn std::io::Read> = match args.as_slice() {
        ["--in", file, ..] => {
            let f = std::fs::File::open(file).map_err(|e| e.to_string())?;
            args.drain(..2);
            Box::new(f)
        }
        _ => Box::new(std::io::stdin().lock()),
    };
    let own = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match args.as_slice() {
        ["spec", theorem, rest @ ..] => {
            let at = rest.iter().position(|a| *a == "--").unwrap_or(rest.len());
            Ok(serde_json::to_vec(&spec(input, theorem, &own(&rest[..at]), &own(rest.get(at + 1..).unwrap_or(&[])))?).unwrap())
        }
        ["take", names @ ..] if !names.is_empty() => {
            let ef = read(input)?;
            Ok(written::program(&ef, &places(&ef, &own(names))?))
        }
        ["check", file] => {
            let s: Spec = serde_json::from_slice(&std::fs::read(file).map_err(|e| e.to_string())?).map_err(|e| format!("no_spec:{e}"))?;
            check(input, &s)
        }
        _ => Err("usage: lean-program [--in <export.gz>] spec <theorem> <program> <root>... -- <fixed>... | take <program> <root>... | check <spec.json>".into()),
    }
}

fn main() {
    // The kernel says no by a panic
    std::panic::set_hook(Box::new(|info| {
        let said = info.payload().downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| info.payload().downcast_ref::<String>().cloned()).unwrap_or_default();
        eprintln!("not_proved:{}", said.lines().next().unwrap_or("").chars().take(200).collect::<String>());
        std::process::exit(1);
    }));
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => {
            let mut to = std::io::stdout().lock();
            if to.write_all(&out).and_then(|_| to.flush()).is_err() {
                std::process::exit(2);
            }
        }
        Err(why) => {
            eprintln!("{}", why.lines().next().unwrap_or(""));
            std::process::exit(1);
        }
    }
}
