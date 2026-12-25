//! What is to be run, written anew from what the kernel holds, in the format of an export: JSON in lines, each name, level and
//! term with a number and only after what it is made of. The same for the same program, however its author's file was made.
use nanoda_lib::env::Declar;
use nanoda_lib::expr::Expr;
use nanoda_lib::level::Level;
use nanoda_lib::name::Name;
use nanoda_lib::util::{ExportFile, ExprPtr, NamePtr, TcCtx};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

struct Writer<'a, 't, 'p> {
    ctx: &'a TcCtx<'t, 'p>,
    out: Vec<u8>,
    names: HashMap<NamePtr<'t>, usize>,
    terms: HashMap<ExprPtr<'t>, usize>,
    /// Constants that were met and not yet written.
    met: VecDeque<NamePtr<'t>>,
}

impl<'t, 'p: 't> Writer<'_, 't, 'p> {
    fn line(&mut self, v: Value) {
        serde_json::to_writer(&mut self.out, &v).unwrap();
        self.out.push(b'\n');
    }
    fn name(&mut self, n: NamePtr<'t>) -> usize {
        if let Some(&i) = self.names.get(&n) {
            return i;
        }
        let (pre, key, last) = match self.ctx.read_name(n) {
            Name::Anon => return 0,
            Name::Str(p, s, _) => (p, "str", json!(self.ctx.read_string(s).as_ref())),
            Name::Num(p, i, _) => (p, "num", json!(i)),
        };
        let pre = self.name(pre);
        let i = self.names.len() + 1;
        self.names.insert(n, i);
        let part = if key == "str" { "str" } else { "i" };
        self.line(json!({ "in": i, key: { "pre": pre, part: last } }));
        i
    }
    /// Universes compute nothing: they are left out.
    fn term(&mut self, root: ExprPtr<'t>) -> usize {
        let mut left = vec![(root, false)];
        while let Some((p, ready)) = left.pop() {
            if self.terms.contains_key(&p) {
                continue;
            }
            let e = self.ctx.read_expr(p);
            let parts: Vec<ExprPtr<'t>> = match e {
                Expr::App { fun, arg, .. } => vec![fun, arg],
                Expr::Pi { binder_type, body, .. } | Expr::Lambda { binder_type, body, .. } => vec![binder_type, body],
                Expr::Let { binder_type, val, body, .. } => vec![binder_type, val, body],
                Expr::Proj { structure, .. } => vec![structure],
                _ => vec![],
            };
            if !ready && !parts.is_empty() {
                left.push((p, true));
                left.extend(parts.into_iter().rev().map(|x| (x, false)));
                continue;
            }
            let at: Vec<usize> = parts.iter().map(|x| self.terms[x]).collect();
            let (key, v) = match e {
                Expr::Var { dbj_idx, .. } => ("bvar", json!(dbj_idx)),
                Expr::Sort { level, .. } => ("sort", json!(usize::from(!matches!(self.ctx.read_level(level), Level::Zero)))),
                Expr::Const { name, .. } => {
                    self.met.push_back(name);
                    ("const", json!({ "name": self.name(name) }))
                }
                Expr::App { .. } => ("app", json!({ "fn": at[0], "arg": at[1] })),
                Expr::Pi { .. } => ("forallE", json!({ "type": at[0], "body": at[1] })),
                Expr::Lambda { .. } => ("lam", json!({ "type": at[0], "body": at[1] })),
                Expr::Let { .. } => ("letE", json!({ "type": at[0], "value": at[1], "body": at[2] })),
                Expr::Proj { ty_name, idx, .. } => {
                    self.met.push_back(ty_name);
                    ("proj", json!({ "typeName": self.name(ty_name), "idx": idx, "struct": at[0] }))
                }
                Expr::NatLit { ptr, .. } => ("natVal", json!(self.ctx.read_bignum(ptr).unwrap().to_string())),
                Expr::StringLit { ptr, .. } => ("strVal", json!(self.ctx.read_string(ptr).as_ref())),
                Expr::Local { .. } => panic!("free variable in checked declaration"),
            };
            let i = self.terms.len();
            self.terms.insert(p, i);
            self.line(json!({ "ie": i, key: v }));
        }
        self.terms[&root]
    }
    fn declaration(&mut self, d: &Declar<'t>) {
        let name = self.name(d.info().name);
        if let Declar::Theorem { .. } = d {
            return self.line(json!({ "thm": { "name": name } }));
        }
        let ty = self.term(d.info().ty);
        let v = match d {
            Declar::Theorem { .. } => unreachable!(),
            Declar::Axiom { .. } => json!({ "axiom": { "name": name, "type": ty } }),
            Declar::Quot { .. } => json!({ "quot": { "name": name, "type": ty } }),
            // What nobody can know the value of
            Declar::Opaque { .. } => json!({ "opaque": { "name": name, "type": ty } }),
            Declar::Definition { val, .. } => json!({ "def": { "name": name, "type": ty, "value": self.term(*val) } }),
            Declar::Inductive(i) => {
                let (_, _, params, indices, _, ctors) = i.shape();
                self.met.extend(ctors);
                let ctors: Vec<_> = ctors.iter().map(|&c| self.name(c)).collect();
                json!({ "type": { "name": name, "type": ty, "numParams": params, "numIndices": indices, "ctors": ctors } })
            }
            Declar::Constructor(c) => {
                self.met.push_back(c.inductive_name);
                json!({ "ctor": { "name": name, "type": ty, "cidx": c.ctor_idx, "numParams": c.num_params, "numFields": c.num_fields } })
            }
            Declar::Recursor(r) => {
                self.met.extend(r.all_inductives.iter());
                self.met.extend(r.rec_rules.iter().map(|x| x.ctor_name));
                let all: Vec<_> = r.all_inductives.iter().map(|&n| self.name(n)).collect();
                let rules: Vec<_> = r.rec_rules.iter().map(|x| json!({ "ctor": self.name(x.ctor_name), "nfields": x.ctor_telescope_size_wo_params, "rhs": self.term(x.val) })).collect();
                json!({ "rec": { "name": name, "all": all, "numParams": r.num_params, "numIndices": r.num_indices, "numMotives": r.num_motives, "numMinors": r.num_minors, "rules": rules } })
            }
        };
        self.line(v);
    }
}

/// Whether it gives a field of a structure. The fields have their names from these.
fn field_of<'t>(ctx: &TcCtx<'t, '_>, d: &Declar<'t>) -> Option<(NamePtr<'t>, usize)> {
    let Declar::Definition { val, .. } = d else { return None };
    let mut e = ctx.read_expr(*val);
    while let Expr::Lambda { body, .. } = e {
        e = ctx.read_expr(body);
    }
    match e {
        Expr::Proj { ty_name, idx, structure, .. } if matches!(ctx.read_expr(structure), Expr::Var { dbj_idx: 0, .. }) => match ctx.read_name(d.info().name) {
            Name::Str(p, ..) if p == ty_name => Some((ty_name, idx as usize)),
            _ => None,
        },
        _ => None,
    }
}

pub fn program(ef: &ExportFile<'_>, roots: &[usize]) -> Vec<u8> {
    ef.with_ctx(|ctx| write(ctx, ef, roots))
}
fn write<'t, 'p: 't>(ctx: &TcCtx<'t, 'p>, ef: &ExportFile<'t>, roots: &[usize]) -> Vec<u8> {
    {
        let mut fields: HashMap<NamePtr<'t>, BTreeMap<(usize, String), NamePtr<'t>>> = HashMap::new();
        for (&name, d) in ef.declars.iter() {
            if let Some((of, idx)) = field_of(ctx, d) {
                // In the order of the fields, wherever the export had them
                fields.entry(of).or_default().insert((idx, ef.name_to_string(name)), name);
            }
        }
        let mut w = Writer { ctx, out: vec![], names: HashMap::new(), terms: HashMap::new(), met: VecDeque::new() };
        w.line(json!({ "meta": { "format": "chronolog-lean-program/v1" } }));
        w.met.extend(roots.iter().map(|&i| *ef.declars.get_index(i).unwrap().0));
        let mut done = HashSet::new();
        while let Some(name) = w.met.pop_front() {
            if !done.insert(name) {
                continue;
            }
            w.declaration(&ef.declars[&name]);
            if let Some(of) = fields.get(&name) {
                w.met.extend(of.values());
            }
        }
        w.out
    }
}
