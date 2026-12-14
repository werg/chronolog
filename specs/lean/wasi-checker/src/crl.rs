//! Quote a checked, closed CRL.Program using the ledger's chronolog-crl-ast/v1
//! encoding. Only constructor forms obtained by kernel reduction are accepted.
//! A definition containing a digest or a string is never an AST opening.
use nanoda_lib::env::{Declar, EnvLimit};
use nanoda_lib::expr::Expr;
use nanoda_lib::name::Name;
use nanoda_lib::tc::TypeChecker;
use nanoda_lib::util::{ExportFile, ExprPtr, NamePtr};
use sha2::{Digest, Sha256};

#[derive(Default)]
struct Cbor(Vec<u8>);

impl Cbor {
    fn head(&mut self, major: u8, n: u64) {
        let (tag, len) = match n {
            0..=23 => (n as u8, 0),
            24..=255 => (24, 1),
            256..=65535 => (25, 2),
            65536..=0xffff_ffff => (26, 4),
            _ => (27, 8),
        };
        self.0.push((major << 5) | tag);
        self.0.extend_from_slice(&n.to_be_bytes()[8 - len..]);
    }

    fn text(&mut self, s: &str) {
        self.head(3, s.len() as u64);
        self.0.extend_from_slice(s.as_bytes());
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.head(2, bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }
}

struct Quote<'a, 'x, 't, 'p> {
    tc: &'a mut TypeChecker<'x, 't, 'p>,
    nodes: usize,
    items: u64,
    stream: Cbor,
}

impl<'a, 'x, 't: 'x, 'p: 't> Quote<'a, 'x, 't, 'p> {
    // Constructor names have only nonempty string components. Distinguish
    // hierarchical names from a single component containing dots.
    fn name(&self, mut n: NamePtr<'t>) -> Option<String> {
        let ctx = self.tc.context();
        let mut parts = Vec::new();
        while let Name::Str(pre, s, _) = ctx.read_name(n) {
            let part: &str = ctx.read_string(s).as_ref();
            if part.is_empty() || part.contains('.') {
                return None;
            }
            parts.push(part);
            n = pre;
        }
        if ctx.read_name(n) != Name::Anon {
            return None;
        }
        parts.reverse();
        Some(parts.join("."))
    }

    fn app(&mut self, e: ExprPtr<'t>) -> Option<(String, Vec<ExprPtr<'t>>)> {
        let (name, args) = self.tc.whnf_constructor(e)?;
        Some((self.name(name)?, args))
    }

    fn list(&mut self, mut e: ExprPtr<'t>) -> Option<Vec<ExprPtr<'t>>> {
        let mut out = Vec::new();
        loop {
            let (n, args) = self.app(e)?;
            match (n.as_str(), args.as_slice()) {
                ("List.nil", [_]) => return Some(out),
                ("List.cons", [_, x, tail]) if out.len() < 4096 => {
                    out.push(*x);
                    e = *tail;
                }
                _ => return None,
            }
        }
    }

    fn nat_bytes(&mut self, e: ExprPtr<'t>) -> Option<Vec<u8>> {
        let v = self.tc.whnf(e);
        let ctx = self.tc.context();
        match ctx.read_expr(v) {
            Expr::NatLit { ptr, .. } => Some(ctx.read_bignum(ptr)?.to_bytes_be()),
            Expr::Const { name, .. } if self.name(name)? == "Nat.zero" => Some(vec![0]),
            _ => None,
        }
    }

    fn nat(&mut self, e: ExprPtr<'t>) -> Option<u64> {
        let bytes = self.nat_bytes(e)?;
        let mut word = [0; 8];
        word[8usize.checked_sub(bytes.len())?..].copy_from_slice(&bytes);
        Some(u64::from_be_bytes(word))
    }

    fn uint(&mut self, e: ExprPtr<'t>) -> Option<u64> {
        let (n, args) = self.app(e)?;
        if !matches!(
            n.as_str(),
            "UInt8.ofBitVec" | "UInt32.ofBitVec" | "UInt64.ofBitVec"
        ) {
            return None;
        }
        let (n, args) = self.app(*args.first()?)?;
        if n != "BitVec.ofFin" {
            return None;
        }
        let (n, args) = self.app(*args.get(1)?)?;
        if n != "Fin.mk" {
            return None;
        }
        self.nat(*args.get(1)?)
    }

    fn string(&mut self, e: ExprPtr<'t>) -> Option<String> {
        let value = self.tc.whnf(e);
        let ctx = self.tc.context();
        let Expr::StringLit { ptr, .. } = ctx.read_expr(value) else {
            return None;
        };
        Some(ctx.read_string(ptr).to_string())
    }

    fn bytes(&mut self, e: ExprPtr<'t>) -> Option<Vec<u8>> {
        let (n, args) = self.app(e)?;
        if n != "ByteArray.mk" {
            return None;
        }
        let (n, args) = self.app(*args.first()?)?;
        if n != "Array.mk" {
            return None;
        }
        self.list(*args.get(1)?)?
            .into_iter()
            .map(|b| u8::try_from(self.uint(b)?).ok())
            .collect()
    }

    fn ty(&mut self, e: ExprPtr<'t>, out: &mut Cbor, depth: usize) -> Option<()> {
        if depth > 8 {
            return None;
        }
        let (n, args) = self.app(e)?;
        let tag = n.strip_prefix("ChronologLedger.CRL.Ty.")?;
        // Encoded text keys are in canonical CBOR order (tag, elem, maxLen).
        out.head(5, 1 + args.len() as u64);
        out.text("tag");
        out.text(tag);
        match (tag, args.as_slice()) {
            ("bool" | "u64" | "u256" | "bytes32" | "outcome", []) => {}
            ("bytes", [m]) => {
                out.text("maxLen");
                out.head(0, self.nat(*m)?);
            }
            ("option", [t]) => {
                out.text("inner");
                self.ty(*t, out, depth + 1)?;
            }
            ("vec", [t, m]) => {
                out.text("elem");
                self.ty(*t, out, depth + 1)?;
                out.text("maxLen");
                out.head(0, self.nat(*m)?);
            }
            ("record" | "variant", [fs]) => {
                out.text(if tag == "record" { "fields" } else { "cases" });
                let fields = self.list(*fs)?;
                if fields.len() > 32 {
                    return None;
                }
                out.head(4, fields.len() as u64);
                for pair in fields {
                    let (n, args) = self.app(pair)?;
                    let [_, _, k, t] = args.as_slice() else {
                        return None;
                    };
                    if n != "Prod.mk" {
                        return None;
                    }
                    out.head(4, 2);
                    out.text(&self.string(*k)?);
                    self.ty(*t, out, depth + 1)?;
                }
            }
            _ => return None,
        }
        Some(())
    }

    fn expr(&mut self, e: ExprPtr<'t>, depth: usize) -> Option<()> {
        self.nodes += 1;
        if depth > 64 || self.nodes > 4096 {
            return None;
        }
        let (n, args) = self.app(e)?;
        let tag = n.strip_prefix("ChronologLedger.CRL.Expr.")?;
        // Prefix stream in constructor order. Each non-expression argument
        // contributes one item, including the length before a list of children.
        let operands = match tag {
            "litBool" => "b",
            "litU64" | "reject" => "u",
            "litU256" => "w",
            "litBytes32" => "s",
            "litBytes" => "sn",
            "var" => "n",
            "noneOf" => "t",
            "emptyVec" => "tn",
            "getField" => "en",
            "mkVariant" => "tne",
            "decodeDatum" => "te",
            "matchVariant" => "el",
            "mkRecord" => "tl",
            "someOf" | "vecLen" | "not" | "widenU64ToU256" | "sha256" | "encodeCanonical" => "e",
            "letBind" | "vecGet" | "eq" | "lt" | "le" | "and" | "or" | "addChecked"
            | "subChecked" | "mulChecked" | "divFloor" | "ctxHasCap" => "ee",
            "ite" | "matchOption" | "fold" | "mulDivFloor" => "eee",
            "ctxTarget"
            | "ctxRedeemer"
            | "ctxInputs"
            | "ctxRefInputs"
            | "ctxOutputs"
            | "ctxResourceDeltas"
            | "ctxSigners"
            | "ctxEffectiveTimeMs"
            | "ctxAuthorityHeight"
            | "ctxLogId"
            | "ctxDomainIdHash"
            | "ctxTxId"
            | "ctxCertifiedExports"
            | "accept" => "",
            _ => return None,
        };
        if operands.len() != args.len() {
            return None;
        }
        self.stream.text(tag);
        self.items += 1;
        for (kind, arg) in operands.bytes().zip(args) {
            if kind != b'e' {
                self.items += 1;
            }
            match kind {
                b'e' => self.expr(arg, depth + 1)?,
                b'l' => {
                    let children = self.list(arg)?;
                    self.stream.head(0, children.len() as u64);
                    for child in children {
                        self.expr(child, depth + 1)?;
                    }
                }
                b't' => {
                    let mut ty = Cbor::default();
                    self.ty(arg, &mut ty, 0)?;
                    self.stream.0.extend(ty.0);
                }
                b'n' | b'u' => {
                    let x = if kind == b'n' {
                        self.nat(arg)?
                    } else {
                        self.uint(arg)?
                    };
                    self.stream.head(0, x);
                }
                b'b' => {
                    let (n, _) = self.app(arg)?;
                    self.stream.0.push(match n.as_str() {
                        "Bool.true" => 0xf5,
                        "Bool.false" => 0xf4,
                        _ => return None,
                    });
                }
                b's' => {
                    let bytes = self.bytes(arg)?;
                    self.stream.bytes(&bytes);
                }
                b'w' => {
                    let bytes = self.nat_bytes(arg)?;
                    let mut word = [0; 32];
                    word[32usize.checked_sub(bytes.len())?..].copy_from_slice(&bytes);
                    self.stream.bytes(&word);
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn program(mut self, body: ExprPtr<'t>) -> Option<Vec<u8>> {
        let (n, args) = self.app(body)?;
        let [version, datum, redeemer, expr] = args.as_slice() else {
            return None;
        };
        if n != "ChronologLedger.CRL.Program.mk" || self.nat(*version)? != 1 {
            return None;
        }
        let mut out = Cbor::default();
        out.head(4, 5);
        out.text("chronolog-crl-ast/v1");
        out.head(0, 1);
        self.ty(*datum, &mut out, 0)?;
        self.ty(*redeemer, &mut out, 0)?;
        self.expr(*expr, 1)?;
        out.head(4, self.items);
        out.0.extend(self.stream.0);
        Some(out.0)
    }
}

pub fn quote(ef: &ExportFile<'_>, name: &str) -> Result<Vec<u8>, String> {
    let decl = ef.find_name(name).and_then(|n| ef.declars.get(&n));
    let Some(Declar::Definition { info, val, .. }) = decl else {
        return Err(format!("ast_not_definition:{name}"));
    };
    ef.with_tc(EnvLimit::PpUnlimited, |tc| {
        let ctx = tc.context();
        let (ty, us) = ctx.try_const_info(info.ty).ok_or("ast_type_mismatch")?;
        if Some(ty) != ef.find_name("ChronologLedger.CRL.Program")
            || !ctx.read_levels(us).is_empty()
            || !ctx.read_levels(info.uparams).is_empty()
        {
            return Err("ast_type_mismatch".to_owned());
        }
        Quote {
            tc,
            nodes: 0,
            items: 0,
            stream: Cbor::default(),
        }
        .program(*val)
        .ok_or_else(|| "ast_quotation_failed".to_owned())
    })
}

pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
