//! Merkle encoding of checked kernel objects. Every node has a distinct tag,
//! fixed-width integers and either counted bytes or fixed-size child digests.
//! Export indices, cached hashes, DAG sharing and pretty-printing never enter it.
use nanoda_lib::env::{Declar, ReducibilityHint};
use nanoda_lib::expr::{BinderStyle, Expr};
use nanoda_lib::level::Level;
use nanoda_lib::name::Name;
use nanoda_lib::util::{ExportFile, ExprPtr, LevelPtr, LevelsPtr, NamePtr, TcCtx};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasherDefault, DefaultHasher};

type Hash = [u8; 32];
type Memo<K> = HashMap<K, Hash, BuildHasherDefault<DefaultHasher>>;

fn node(tag: u8) -> Sha256 {
    Sha256::new()
        .chain_update(b"chronolog-lean/v2")
        .chain_update([tag])
}

fn sized(h: &mut Sha256, data: &[u8]) {
    h.update((data.len() as u64).to_be_bytes());
    h.update(data);
}

fn style(s: BinderStyle) -> u8 {
    match s {
        BinderStyle::Default => 0,
        BinderStyle::Implicit => 1,
        BinderStyle::StrictImplicit => 2,
        BinderStyle::InstanceImplicit => 3,
    }
}

struct Encoder<'a, 't, 'p> {
    ctx: &'a TcCtx<'t, 'p>,
    names: Memo<NamePtr<'t>>,
    levels: Memo<LevelPtr<'t>>,
    terms: Memo<ExprPtr<'t>>,
}

impl<'a, 't, 'p: 't> Encoder<'a, 't, 'p> {
    fn name(&mut self, n: NamePtr<'t>) -> Hash {
        if let Some(hash) = self.names.get(&n) {
            return *hash;
        }
        let h = match self.ctx.read_name(n) {
            Name::Anon => node(0),
            Name::Str(p, s, _) => {
                let mut h = node(1).chain_update(self.name(p));
                sized(&mut h, self.ctx.read_string(s).as_bytes());
                h
            }
            Name::Num(p, i, _) => node(2)
                .chain_update(self.name(p))
                .chain_update(i.to_be_bytes()),
        };
        let hash = h.finalize().into();
        self.names.insert(n, hash);
        hash
    }

    fn level(&mut self, p: LevelPtr<'t>) -> Hash {
        if let Some(hash) = self.levels.get(&p) {
            return *hash;
        }
        let h = match self.ctx.read_level(p) {
            Level::Zero => node(3),
            Level::Succ(x, _) => node(4).chain_update(self.level(x)),
            Level::Max(x, y, _) => node(5)
                .chain_update(self.level(x))
                .chain_update(self.level(y)),
            Level::IMax(x, y, _) => node(6)
                .chain_update(self.level(x))
                .chain_update(self.level(y)),
            Level::Param(n, _) => node(7).chain_update(self.name(n)),
        };
        let hash = h.finalize().into();
        self.levels.insert(p, hash);
        hash
    }

    fn universes(&mut self, p: LevelsPtr<'t>) -> Hash {
        let mut h = node(8);
        for &l in self.ctx.read_levels(p).iter() {
            h.update(self.level(l));
        }
        h.finalize().into()
    }

    fn expr(&mut self, p: ExprPtr<'t>) -> Hash {
        if let Some(hash) = self.terms.get(&p) {
            return *hash;
        }
        let e = self.ctx.read_expr(p);
        let h = match e {
            Expr::StringLit { ptr, .. } => {
                node(9).chain_update(self.ctx.read_string(ptr).as_bytes())
            }
            Expr::NatLit { ptr, .. } => {
                node(10).chain_update(self.ctx.read_bignum(ptr).unwrap().to_bytes_be())
            }
            Expr::Proj {
                ty_name,
                idx,
                structure,
                ..
            } => node(11)
                .chain_update(self.name(ty_name))
                .chain_update((idx as u64).to_be_bytes())
                .chain_update(self.expr(structure)),
            Expr::Var { dbj_idx, .. } => node(12).chain_update(dbj_idx.to_be_bytes()),
            Expr::Sort { level, .. } => node(13).chain_update(self.level(level)),
            Expr::Const { name, levels, .. } => node(14)
                .chain_update(self.name(name))
                .chain_update(self.universes(levels)),
            Expr::App { fun, arg, .. } => node(15)
                .chain_update(self.expr(fun))
                .chain_update(self.expr(arg)),
            Expr::Pi {
                binder_name,
                binder_style,
                binder_type,
                body,
                ..
            }
            | Expr::Lambda {
                binder_name,
                binder_style,
                binder_type,
                body,
                ..
            } => node(if matches!(e, Expr::Pi { .. }) { 16 } else { 17 })
                .chain_update(self.name(binder_name))
                .chain_update([style(binder_style)])
                .chain_update(self.expr(binder_type))
                .chain_update(self.expr(body)),
            Expr::Let {
                binder_name,
                binder_type,
                val,
                body,
                nondep,
                ..
            } => node(18)
                .chain_update(self.name(binder_name))
                .chain_update([nondep as u8])
                .chain_update(self.expr(binder_type))
                .chain_update(self.expr(val))
                .chain_update(self.expr(body)),
            Expr::Local { .. } => panic!("free variable in checked declaration"),
        };
        let hash = h.finalize().into();
        self.terms.insert(p, hash);
        hash
    }

    fn declaration(&mut self, d: &Declar<'t>, program: bool) -> Hash {
        let mut h = match d {
            Declar::Axiom { .. } => node(20),
            Declar::Quot { .. } => node(21),
            // Proof terms may vary. Their checked propositions are committed below.
            Declar::Theorem { .. } => node(22),
            Declar::Definition { .. } if program => node(23),
            Declar::Definition { val, hint, .. } => {
                let h = node(24).chain_update(self.expr(*val));
                match hint {
                    ReducibilityHint::Opaque => h.chain_update([0]),
                    ReducibilityHint::Abbrev => h.chain_update([1]),
                    ReducibilityHint::Regular(i) => {
                        h.chain_update([2]).chain_update(i.to_be_bytes())
                    }
                }
            }
            Declar::Opaque { val, .. } => node(25).chain_update(self.expr(*val)),
            Declar::Inductive(i) => {
                let (recursive, nested, params, indices, inds, ctors) = i.shape();
                let mut h = node(26)
                    .chain_update([recursive as u8, nested as u8])
                    .chain_update(params.to_be_bytes())
                    .chain_update(indices.to_be_bytes());
                for ns in [inds, ctors] {
                    h.update((ns.len() as u64).to_be_bytes());
                    for &n in ns {
                        h.update(self.name(n));
                    }
                }
                h
            }
            Declar::Constructor(c) => node(27)
                .chain_update(self.name(c.inductive_name))
                .chain_update(c.ctor_idx.to_be_bytes())
                .chain_update(c.num_params.to_be_bytes())
                .chain_update(c.num_fields.to_be_bytes()),
            Declar::Recursor(r) => {
                let mut h = node(28).chain_update([r.is_k as u8]);
                for i in [r.num_params, r.num_indices, r.num_motives, r.num_minors] {
                    h.update(i.to_be_bytes());
                }
                h.update((r.all_inductives.len() as u64).to_be_bytes());
                for &n in r.all_inductives.iter() {
                    h.update(self.name(n));
                }
                for rule in r.rec_rules.iter() {
                    h.update(self.name(rule.ctor_name));
                    h.update(rule.ctor_telescope_size_wo_params.to_be_bytes());
                    h.update(self.expr(rule.val));
                }
                h
            }
        };
        h.update(self.name(d.info().name));
        h.update(self.universes(d.info().uparams));
        h.update(self.expr(d.info().ty));
        h.finalize().into()
    }
}

/// Pin the entire checked environment, including external dependencies and axiom
/// types. The one deployed program body is separately committed by CRL quotation.
/// Its declaration name and type stay pinned to prevent a decoy program substitution.
pub fn checked(
    ef: &ExportFile<'_>,
    required: &[String],
    program: Option<&str>,
) -> (String, BTreeMap<String, String>) {
    ef.with_ctx(|ctx| {
        let mut enc = Encoder {
            ctx,
            names: Memo::default(),
            levels: Memo::default(),
            terms: Memo::default(),
        };
        let program = program.and_then(|s| ef.find_name(s));
        let mut declarations = Vec::with_capacity(ef.declars.len());
        for (name, d) in ef.declars.iter() {
            declarations.push(enc.declaration(d, Some(*name) == program));
        }
        declarations.sort_unstable();
        let mut env = node(29);
        for d in declarations {
            env.update(d);
        }
        let mut types = BTreeMap::new();
        for name in required {
            let ptr = ef.find_name(name).unwrap();
            let ty = ef.declars[&ptr].info().ty;
            let hash = enc.expr(ty);
            types.insert(name.clone(), hex(&hash));
        }
        (format!("{:x}", env.finalize()), types)
    })
}

fn hex(hash: &Hash) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for b in hash {
        write!(result, "{b:02x}").unwrap();
    }
    result
}
