//! Deterministic WASI (`wasi_snapshot_preview1`) Lean 4 kernel certificate checker for Chronolog.
//!
//! Backed by the real `nanoda_lib` dependent-type checker (`ammkrn/nanoda_lib` v0.4.33),
//! verifying types, beta/delta/iota reduction, definitional equality, universe constraints,
//! quotient & inductive eliminators, and axiom whitelisting.
//!
//! Reads:
//!   - `/inputs/cert/export.txt`: Lean 4 NDJSON export format (`format` semver 3.1.x)
//!   - `/inputs/cert/theorems.txt`: a JSON Policy
//!   - `/inputs/cert/program.cbor`: optional exact deployed bytes for an AST requirement
//!
//! Writes canonical deterministic JSON to `/out/verdict.json`:
//!   axioms, checkedTheorems, declCount, ok, reason.
//!   Successful checks also report envHash, theoremTypeDigests and astHash
//!   after the kernel has checked the requested declarations.

mod commitments;
mod crl;

use nanoda_lib::env::Declar;
use nanoda_lib::parser::parse_export_file;
use nanoda_lib::pretty_printer::PpOptions;
use nanoda_lib::util::Config;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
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

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    allowed_axioms: BTreeSet<String>,
    #[serde(default)]
    required_theorems: Vec<String>,
    #[serde(default)]
    required_theorem_types: BTreeMap<String, String>,
    required_env_hash: Option<String>,
    required_ast_decl: Option<(String, String)>,
    #[serde(default)]
    compare_program_bytes: bool,
}

fn emit(json: serde_json::Value) {
    if let Err(err) = fs::write("/out/verdict.json", json.to_string()) {
        eprintln!("failed to write /out/verdict.json: {err}");
        process::exit(2);
    }
}

fn write_verdict(
    ok: bool,
    reason: Option<&str>,
    checked_theorems: &[String],
    axioms: &BTreeSet<String>,
    decl_count: usize,
) {
    emit(serde_json::json!({
        "axioms": axioms, "checkedTheorems": checked_theorems, "declCount": decl_count,
        "ok": ok, "reason": reason,
    }));
}

fn check_policy(
    ef: &nanoda_lib::util::ExportFile<'_>,
    policy: &Policy,
    checked: &[String],
    axioms: &BTreeSet<String>,
) {
    let program = policy
        .required_ast_decl
        .as_ref()
        .map(|(name, _)| name.as_str());
    let (env, types) = commitments::checked(ef, checked, program);
    let mut ast_hash = None;
    let result = (|| -> Result<(), String> {
        for (name, expected) in &policy.required_theorem_types {
            if types.get(name) != Some(expected) {
                return Err(format!("theorem_type_mismatch:{name}"));
            }
        }
        if policy
            .required_env_hash
            .as_ref()
            .is_some_and(|pin| pin != &env)
        {
            return Err("environment_mismatch".into());
        }
        if let Some((name, expected)) = &policy.required_ast_decl {
            let bytes = crl::quote(ef, name)?;
            ast_hash = Some(crl::digest(&bytes));
            if ast_hash.as_ref() != Some(expected) {
                return Err(format!("ast_mismatch:{name}"));
            }
            if policy.compare_program_bytes {
                let deployed =
                    fs::read("/inputs/cert/program.cbor").map_err(|_| "missing_program")?;
                if deployed != bytes {
                    return Err(format!("ast_mismatch:{name}"));
                }
            }
        } else if policy.compare_program_bytes {
            return Err("missing_ast_requirement".into());
        }
        Ok(())
    })();
    emit(serde_json::json!({
        "axioms": axioms, "checkedTheorems": checked, "declCount": ef.declars.len(),
        "ok": result.is_ok(), "reason": result.err(), "envHash": env,
        "theoremTypeDigests": types, "astHash": ast_hash,
    }));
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
            write_verdict(
                false,
                Some("missing_theorems_manifest"),
                &[],
                &BTreeSet::new(),
                0,
            );
            return;
        }
    };

    let Ok(policy) = serde_json::from_str::<Policy>(&manifest_src) else {
        write_verdict(false, Some("invalid_policy"), &[], &BTreeSet::new(), 0);
        return;
    };
    let allowed_axioms = &policy.allowed_axioms;
    let mut required_theorems = policy.required_theorems.clone();
    required_theorems.extend(policy.required_theorem_types.keys().cloned());
    required_theorems.sort();
    required_theorems.dedup();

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
            write_verdict(
                false,
                Some("sorry_axiom_forbidden"),
                &[],
                &axioms_used,
                decl_count,
            );
            return;
        }
        if matches!(declar, Declar::Axiom { .. }) {
            if !allowed_axioms.contains(&name_str)
                || !matches!(
                    name_str.as_str(),
                    "propext" | "Quot.sound" | "Classical.choice"
                )
                || ef.find_name(&name_str) != Some(*name_ptr)
            {
                let reason = format!("disallowed_axiom:{name_str}");
                axioms_used.insert(name_str);
                write_verdict(false, Some(&reason), &[], &axioms_used, decl_count);
                return;
            }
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

    check_policy(&ef, &policy, &checked, &axioms_used);
}

#[cfg(test)]
mod tests {
    use super::Policy;

    #[test]
    fn only_a_json_policy_can_select_obligations() {
        let json = r#"{"allowed_axioms":[],"required_theorem_types":{"Ledger.safe":"digest"},"required_env_hash":"env"}"#;
        let policy: Policy = serde_json::from_str(json).unwrap();
        assert_eq!(policy.required_theorem_types["Ledger.safe"], "digest");
        assert_eq!(policy.required_env_hash.as_deref(), Some("env"));
        for invalid in [
            "Ledger.safe\n",
            r#"{"required_theorems":["Ledger.safe"]}"#,
            r#"{"allowed_axioms":[],"unknown":true}"#,
        ] {
            assert!(serde_json::from_str::<Policy>(invalid).is_err());
        }
    }
}
