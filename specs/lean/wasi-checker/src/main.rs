//! Deterministic WASI (`wasi_snapshot_preview1`) Lean 4 kernel certificate checker for Chronolog.
//!
//! Backed by the real `nanoda_lib` dependent-type checker (`ammkrn/nanoda_lib` v0.4.33),
//! verifying types, beta/delta/iota reduction, definitional equality, universe constraints,
//! quotient & inductive eliminators, and axiom whitelisting.
//!
//! Reads:
//!   - `/inputs/cert/export.txt`: Lean 4 NDJSON export format (`format` semver 3.1.x)
//!   - `/inputs/cert/theorems.txt`: newline-separated required theorem names and `ALLOWED_AXIOM <name>` lines
//!
//! Writes canonical deterministic JSON to `/out/verdict.json`:
//!   `{"axioms":[...],"checkedTheorems":[...],"declCount":N,"ok":true|false,"reason":null|"..."}`

use nanoda_lib::env::Declar;
use nanoda_lib::parser::parse_export_file;
use nanoda_lib::pretty_printer::PpOptions;
use nanoda_lib::util::Config;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::BufReader;
use std::panic;
use std::process;

#[derive(Default)]
struct VerdictContext {
    axioms: BTreeSet<String>,
    decl_count: usize,
}

thread_local! {
    static VERDICT_CTX: RefCell<VerdictContext> = RefCell::new(VerdictContext::default());
    static IN_PANIC_HOOK: Cell<bool> = const { Cell::new(false) };
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn write_verdict(
    ok: bool,
    reason: Option<&str>,
    checked_theorems: &[String],
    axioms: &BTreeSet<String>,
    decl_count: usize,
) {
    let mut json = String::new();
    json.push('{');
    json.push_str("\"axioms\":[");
    for (i, ax) in axioms.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str(&json_escape(ax));
    }
    json.push_str("],\"checkedTheorems\":[");
    for (i, thm) in checked_theorems.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str(&json_escape(thm));
    }
    json.push_str("],\"declCount\":");
    json.push_str(&decl_count.to_string());
    json.push_str(",\"ok\":");
    json.push_str(if ok { "true" } else { "false" });
    json.push_str(",\"reason\":");
    match reason {
        Some(r) => json.push_str(&json_escape(r)),
        None => json.push_str("null"),
    }
    json.push('}');
    if let Err(err) = fs::write("/out/verdict.json", json.as_bytes()) {
        eprintln!("failed to write /out/verdict.json: {}", err);
        process::exit(2);
    }
}

fn is_sorry_axiom(name: &str) -> bool {
    name == "sorryAx" || name.ends_with(".sorryAx")
}

fn sanitize_reason(s: &str) -> String {
    let trimmed = s.trim();
    let single_line: String = trimmed
        .chars()
        .take(256)
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    if single_line.is_empty() {
        "kernel_panic".to_string()
    } else {
        single_line
    }
}

fn install_panic_verdict_hook() {
    panic::set_hook(Box::new(|info| {
        let already = IN_PANIC_HOOK.with(|flag| {
            let prev = flag.get();
            flag.set(true);
            prev
        });
        if already {
            process::exit(2);
        }

        let payload_msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "kernel_panic".to_string()
        };
        let reason = format!("typecheck_failed:{}", sanitize_reason(&payload_msg));

        let (axioms, decl_count) = VERDICT_CTX
            .try_with(|cell| {
                let ctx = cell.borrow();
                (ctx.axioms.clone(), ctx.decl_count)
            })
            .unwrap_or_default();

        write_verdict(false, Some(&reason), &[], &axioms, decl_count);
        process::exit(0);
    }));
}

fn main() {
    install_panic_verdict_hook();

    let export_file = match File::open("/inputs/cert/export.txt") {
        Ok(f) => f,
        Err(_) => {
            write_verdict(false, Some("missing_export"), &[], &BTreeSet::new(), 0);
            return;
        }
    };

    let manifest_src = match fs::read_to_string("/inputs/cert/theorems.txt") {
        Ok(s) => s,
        Err(_) => {
            write_verdict(false, Some("missing_theorems_manifest"), &[], &BTreeSet::new(), 0);
            return;
        }
    };

    let mut allowed_axioms: BTreeSet<String> = BTreeSet::new();
    let mut required_theorems: Vec<String> = Vec::new();
    let mut bound_consts: Vec<(String, String)> = Vec::new();
    for raw in manifest_src.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("ALLOWED_AXIOM") {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                let trimmed = rest.trim();
                if !trimmed.is_empty() {
                    if is_sorry_axiom(trimmed) {
                        let mut ax = BTreeSet::new();
                        ax.insert(trimmed.to_string());
                        write_verdict(false, Some("sorry_axiom_forbidden"), &[], &ax, 0);
                        return;
                    }
                    allowed_axioms.insert(trimmed.to_string());
                }
                continue;
            }
        }
        if let Some(rest) = line.strip_prefix("BIND_CONST") {
            if rest.starts_with(char::is_whitespace) {
                let mut parts = rest.trim().splitn(2, char::is_whitespace);
                if let (Some(name), Some(val)) = (parts.next(), parts.next()) {
                    let val = val.trim();
                    if !name.is_empty() && !val.is_empty() {
                        bound_consts.push((name.to_string(), val.to_string()));
                    }
                }
                continue;
            }
        }
        required_theorems.push(line.to_string());
    }
    required_theorems.sort();
    required_theorems.dedup();
    bound_consts.sort();
    bound_consts.dedup();

    let cfg = Config {
        export_file_path: None,
        use_stdin: false,
        permitted_axioms: Some(allowed_axioms.iter().cloned().collect()),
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

    let (ef, _skipped) = match parse_export_file(BufReader::new(export_file), cfg) {
        Ok(res) => res,
        Err(err) => {
            let msg = err.to_string();
            if let Some(ax) = msg.strip_prefix("sorry_axiom_forbidden:") {
                let mut axioms = BTreeSet::new();
                axioms.insert(ax.to_string());
                write_verdict(false, Some("sorry_axiom_forbidden"), &[], &axioms, 0);
            } else if let Some(ax) = msg.strip_prefix("disallowed_axiom:") {
                let mut axioms = BTreeSet::new();
                axioms.insert(ax.to_string());
                write_verdict(false, Some(&msg), &[], &axioms, 0);
            } else {
                write_verdict(
                    false,
                    Some(&format!("invalid_export:{}", sanitize_reason(&msg))),
                    &[],
                    &BTreeSet::new(),
                    0,
                );
            }
            return;
        }
    };

    let decl_count = ef.declars.len();
    let mut axioms_used: BTreeSet<String> = BTreeSet::new();
    for (name_ptr, declar) in ef.declars.iter() {
        let name_str = ef.name_to_string(*name_ptr);
        if is_sorry_axiom(&name_str) {
            axioms_used.insert(name_str);
            write_verdict(false, Some("sorry_axiom_forbidden"), &[], &axioms_used, decl_count);
            return;
        }
        if matches!(declar, Declar::Axiom { .. }) {
            axioms_used.insert(name_str);
        }
    }

    VERDICT_CTX.with(|cell| {
        let mut ctx = cell.borrow_mut();
        ctx.axioms = axioms_used.clone();
        ctx.decl_count = decl_count;
    });

    // Run the full nanoda_lib dependent-type kernel serially (single-threaded WASI).
    ef.check_all_declars_serial();

    // Verify every required bound string constant (e.g. `Chronolog.Verified.<sym>.contractHash`
    // and `Chronolog.Verified.<sym>.bodyHash`) is genuinely defined in the type-checked export
    // with the exact expected literal string value!
    for (const_name, expected_val) in &bound_consts {
        let Some(name_ptr) = ef.find_name(const_name) else {
            write_verdict(
                false,
                Some(&format!("bound_const_missing:{}", const_name)),
                &[],
                &axioms_used,
                decl_count,
            );
            return;
        };
        let Some(Declar::Definition { val, .. }) = ef.declars.get(&name_ptr) else {
            write_verdict(
                false,
                Some(&format!("bound_const_not_def:{}", const_name)),
                &[],
                &axioms_used,
                decl_count,
            );
            return;
        };
        let actual_str = ef.read_string_lit(*val);
        if actual_str != Some(expected_val.as_str()) {
            write_verdict(
                false,
                Some(&format!("bound_const_mismatch:{}", const_name)),
                &[],
                &axioms_used,
                decl_count,
            );
            return;
        }
    }

    let mut checked = Vec::with_capacity(required_theorems.len());
    for req in &required_theorems {
        let Some(name_ptr) = ef.find_name(req) else {
            write_verdict(
                false,
                Some(&format!("missing_required_theorem:{}", req)),
                &checked,
                &axioms_used,
                decl_count,
            );
            return;
        };
        match ef.declars.get(&name_ptr) {
            Some(Declar::Theorem { .. }) => checked.push(req.clone()),
            Some(_) => {
                write_verdict(
                    false,
                    Some(&format!("required_theorem_not_thm:{}", req)),
                    &checked,
                    &axioms_used,
                    decl_count,
                );
                return;
            }
            None => {
                write_verdict(
                    false,
                    Some(&format!("missing_required_theorem:{}", req)),
                    &checked,
                    &axioms_used,
                    decl_count,
                );
                return;
            }
        }
    }

    write_verdict(true, None, &checked, &axioms_used, decl_count);
}
