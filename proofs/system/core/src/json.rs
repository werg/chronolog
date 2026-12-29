//! Stable JSON: object keys sorted by UTF-16 code units, strings escaped exactly as
//! `JSON.stringify`, integers only. This is the text `stableJson` in
//! `packages/materializer/src/wasi-process-proof.ts` produces, without `canonicalJson`'s size limit.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt::Write;

/// How many bytes at the start stand in a JSON string as they are. They are read eight at a time: a run of the shell writes thousands of them for the packages it may use, and in a proof every step counts.
fn plain(bytes: &[u8]) -> usize {
    const ONES: u64 = u64::MAX / 255;
    const TOPS: u64 = ONES << 7;
    // The top bit of each byte that is less than `n`, which is at most 128, and maybe of others above the first such byte
    let below = |word: u64, n: u64| word.wrapping_sub(ONES * n) & !word & TOPS;
    let words = bytes.chunks_exact(8);
    let mut at = bytes.len() - words.remainder().len();
    for (i, word) in words.enumerate() {
        let word = u64::from_le_bytes(word.try_into().unwrap());
        let found = below(word, 0x20) | below(word ^ (ONES * b'"' as u64), 1) | below(word ^ (ONES * b'\\' as u64), 1);
        if found != 0 {
            return i * 8 + found.trailing_zeros() as usize / 8;
        }
    }
    while at < bytes.len() && bytes[at] >= 0x20 && !matches!(bytes[at], b'"' | b'\\') {
        at += 1;
    }
    at
}

pub fn string(out: &mut String, s: &str) {
    out.reserve(s.len() + 2);
    out.push('"');
    let mut rest = s;
    loop {
        // Whatever ends it is ASCII, so the text can be cut there
        let (as_it_is, then) = rest.split_at(plain(rest.as_bytes()));
        out.push_str(as_it_is);
        let Some(&c) = then.as_bytes().first() else { break };
        match c {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            8 => out.push_str("\\b"),
            0xc => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            _ => {
                let _ = write!(out, "\\u{c:04x}");
            }
        }
        rest = &then[1..];
    }
    out.push('"');
}

/// The number that a field's name is, if objects list it before the names that are none.
pub fn array_index(name: &str) -> Option<u32> {
    let digits = name.as_bytes();
    let plain = digits == b"0" || digits.first().is_some_and(|first| (b'1'..=b'9').contains(first)) && digits.iter().all(u8::is_ascii_digit);
    name.parse().ok().filter(|n| plain && *n != u32::MAX)
}

/// JavaScript's `a < b` on strings: UTF-16 code unit order.
pub fn js_cmp(a: &str, b: &str) -> Ordering {
    // Bytes have the order of code points, which is another one only where one of them needs two units
    let at = a.bytes().zip(b.bytes()).position(|(a, b)| a != b);
    match at.map(|at| (a.as_bytes()[at], b.as_bytes()[at])) {
        None => a.len().cmp(&b.len()),
        Some((a, b)) if a < 0xee && b < 0xee => a.cmp(&b),
        _ => a.encode_utf16().cmp(b.encode_utf16()),
    }
}

/// Members of an object, by the order of their names and each written by whoever has it: for what would be a large tree only to be written once.
pub fn object<K, V>(out: &mut String, members: impl Iterator<Item = (K, V)>, name: impl Fn(&K) -> &str, value: impl Fn(&V, &mut String)) {
    let mut members: Vec<(K, V)> = members.collect();
    members.sort_by(|a, b| js_cmp(name(&a.0), name(&b.0)));
    out.push('{');
    for (i, (k, v)) in members.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        string(out, name(k));
        out.push(':');
        value(v, out);
    }
    out.push('}');
}

/// A small JSON value tree for the statement objects.
pub enum Value {
    Null,
    Int(i64),
    UInt(u64),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub fn write(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Value::UInt(n) => {
                let _ = write!(out, "{n}");
            }
            Value::Str(s) => string(out, s),
            Value::Array(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Value::Object(entries) => {
                let mut sorted: Vec<&(String, Value)> = entries.iter().collect();
                sorted.sort_by(|a, b| js_cmp(&a.0, &b.0));
                out.push('{');
                for (i, (k, v)) in sorted.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    string(out, k);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }

    pub fn to_string(&self) -> String {
        let mut s = String::new();
        self.write(&mut s);
        s
    }
}

pub fn obj(entries: Vec<(&str, Value)>) -> Value {
    Value::Object(entries.into_iter().map(|(k, v)| (String::from(k), v)).collect())
}

pub fn s(v: &str) -> Value {
    Value::Str(String::from(v))
}

/// A parsed JSON value with JavaScript `JSON.parse` semantics: object members keep their
/// first-insertion order and a repeated key takes the last value. Numbers are kept only when
/// they are safe integers (the statement and every runtime path that re-serializes them use
/// integer formatting); any other number is reported as [`ParseError::Number`].
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// Whether the value has at most `nodes` values, none deeper than `depth` below it.
    pub fn within(&self, nodes: &mut usize, depth: usize) -> bool {
        if *nodes == 0 {
            return false;
        }
        *nodes -= 1;
        let mut inner = |v: &Json| depth > 0 && v.within(nodes, depth - 1);
        match self {
            Json::Array(items) => items.iter().all(inner),
            Json::Object(fields) => fields.iter().all(|(_, v)| inner(v)),
            _ => true,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    /// `JSON.parse` throws a `SyntaxError`.
    Syntax,
    /// Valid JSON with a number this profile cannot reproduce exactly (non-integer or unsafe).
    Number,
}

pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Json::Int(n) => Some(*n),
            _ => None,
        }
    }
    /// `JSON.stringify(value)`: insertion order.
    pub fn stringify(&self, out: &mut String) {
        self.write(out, false)
    }
    /// Stable/canonical JSON: keys sorted by UTF-16 code units.
    pub fn canonical(&self, out: &mut String) {
        self.write(out, true)
    }
    pub fn canonical_string(&self) -> String {
        let mut s = String::new();
        self.canonical(&mut s);
        s
    }
    /// Whether JavaScript lists the fields of each object like this once their canonical order was theirs: the names that are numbers
    /// (array indices) before all others and by what they are, whatever else is done to the object.
    pub fn is_settled(&self) -> bool {
        match self {
            Json::Array(items) => items.iter().all(Json::is_settled),
            Json::Object(fields) => {
                let before = |a: &str, b: &str| match (array_index(a), array_index(b)) {
                    (Some(a), Some(b)) => a < b,
                    (None, None) => js_cmp(a, b).is_lt(),
                    (a, _) => a.is_some(),
                };
                fields.is_sorted_by(|(a, _), (b, _)| before(a, b)) && fields.iter().all(|(_, value)| value.is_settled())
            }
            _ => true,
        }
    }
    pub fn stringify_string(&self) -> String {
        let mut s = String::new();
        self.stringify(&mut s);
        s
    }
    fn write(&self, out: &mut String, sorted: bool) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Json::Str(s) => string(out, s),
            Json::Array(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out, sorted);
                }
                out.push(']');
            }
            Json::Object(entries) => {
                let mut order: Vec<&(String, Json)> = entries.iter().collect();
                if sorted {
                    order.sort_by(|a, b| js_cmp(&a.0, &b.0));
                }
                out.push('{');
                for (i, (k, v)) in order.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    string(out, k);
                    out.push(':');
                    v.write(out, sorted);
                }
                out.push('}');
            }
        }
    }
}

/// `JSON.parse(text)` for text that is valid UTF-8 (the runtime decodes guest bytes first).
pub fn parse(text: &str) -> Result<Json, ParseError> {
    let mut p = Parser { b: text.as_bytes(), i: 0, number_error: false, depth: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return Err(ParseError::Syntax);
    }
    if p.number_error {
        return Err(ParseError::Number);
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    number_error: bool,
    depth: u32,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn eat(&mut self, lit: &[u8]) -> Result<(), ParseError> {
        if self.b[self.i..].starts_with(lit) {
            self.i += lit.len();
            Ok(())
        } else {
            Err(ParseError::Syntax)
        }
    }
    fn value(&mut self) -> Result<Json, ParseError> {
        let Some(&c) = self.b.get(self.i) else { return Err(ParseError::Syntax) };
        match c {
            b'n' => self.eat(b"null").map(|_| Json::Null),
            b't' => self.eat(b"true").map(|_| Json::Bool(true)),
            b'f' => self.eat(b"false").map(|_| Json::Bool(false)),
            b'"' => self.string().map(Json::Str),
            b'[' => {
                self.depth += 1;
                if self.depth > 512 {
                    return Err(ParseError::Number);
                }
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    self.ws();
                    items.push(self.value()?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            break;
                        }
                        _ => return Err(ParseError::Syntax),
                    }
                }
                self.depth -= 1;
                Ok(Json::Array(items))
            }
            b'{' => {
                self.depth += 1;
                if self.depth > 512 {
                    return Err(ParseError::Number);
                }
                self.i += 1;
                let mut members: Vec<(String, Json)> = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Json::Object(members));
                }
                loop {
                    self.ws();
                    if self.b.get(self.i) != Some(&b'"') {
                        return Err(ParseError::Syntax);
                    }
                    let key = self.string()?;
                    self.ws();
                    self.eat(b":")?;
                    self.ws();
                    let v = self.value()?;
                    // `__proto__` is an ordinary own property for JSON.parse.
                    if let Some(slot) = members.iter_mut().find(|(k, _)| *k == key) {
                        slot.1 = v;
                    } else {
                        members.push((key, v));
                    }
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            break;
                        }
                        _ => return Err(ParseError::Syntax),
                    }
                }
                self.depth -= 1;
                Ok(Json::Object(members))
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(ParseError::Syntax),
        }
    }
    fn number(&mut self) -> Result<Json, ParseError> {
        let start = self.i;
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        match self.b.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(ParseError::Syntax),
        }
        let mut integral = true;
        if self.b.get(self.i) == Some(&b'.') {
            integral = false;
            self.i += 1;
            if !matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                return Err(ParseError::Syntax);
            }
            while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            integral = false;
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                return Err(ParseError::Syntax);
            }
            while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        let text = core::str::from_utf8(&self.b[start..self.i]).map_err(|_| ParseError::Syntax)?;
        if integral {
            if let Ok(n) = text.parse::<i64>() {
                if (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) {
                    // JSON.parse("-0") is -0, which every serializer here writes as 0.
                    return Ok(Json::Int(n));
                }
            }
        }
        self.number_error = true;
        Ok(Json::Null)
    }
    fn hex4(&mut self) -> Result<u32, ParseError> {
        let mut v = 0u32;
        for _ in 0..4 {
            let c = *self.b.get(self.i).ok_or(ParseError::Syntax)?;
            let d = (c as char).to_digit(16).ok_or(ParseError::Syntax)?;
            v = v * 16 + d;
            self.i += 1;
        }
        Ok(v)
    }
    fn string(&mut self) -> Result<String, ParseError> {
        self.i += 1;
        let mut units: Vec<u16> = Vec::new();
        loop {
            let c = *self.b.get(self.i).ok_or(ParseError::Syntax)?;
            match c {
                b'"' => {
                    self.i += 1;
                    break;
                }
                b'\\' => {
                    self.i += 1;
                    let e = *self.b.get(self.i).ok_or(ParseError::Syntax)?;
                    self.i += 1;
                    match e {
                        b'"' => units.push(0x22),
                        b'\\' => units.push(0x5c),
                        b'/' => units.push(0x2f),
                        b'b' => units.push(8),
                        b'f' => units.push(12),
                        b'n' => units.push(10),
                        b'r' => units.push(13),
                        b't' => units.push(9),
                        b'u' => units.push(self.hex4()? as u16),
                        _ => return Err(ParseError::Syntax),
                    }
                }
                0..=0x1f => return Err(ParseError::Syntax),
                _ => {
                    // Copy one UTF-8 scalar as UTF-16 units.
                    let len = match c {
                        0..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    let end = (self.i + len).min(self.b.len());
                    let rest = core::str::from_utf8(&self.b[self.i..end]).map_err(|_| ParseError::Syntax)?;
                    let ch = rest.chars().next().ok_or(ParseError::Syntax)?;
                    let mut buf = [0u16; 2];
                    units.extend_from_slice(ch.encode_utf16(&mut buf));
                    self.i += ch.len_utf8();
                }
            }
        }
        // A lone surrogate escape is a valid JS string that no Rust String can hold.
        String::from_utf16(&units).map_err(|_| ParseError::Number)
    }
}

/// Base64 (standard alphabet, padded) as `bytesToBase64` writes it.
pub fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { A[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { A[n as usize & 63] as char } else { '=' });
    }
    out
}

/// `decodeUtf8`: a fatal `TextDecoder` that keeps a leading byte order mark.
pub fn decode_utf8(bytes: &[u8]) -> Option<&str> {
    core::str::from_utf8(bytes).ok()
}

/// As its text, which keeps the order of each object's fields.
impl crate::saved::Saved for Json {
    fn save(&self, w: &mut crate::saved::Writer) {
        let mut text = String::new();
        self.stringify(&mut text);
        text.save(w);
    }
    fn read(r: &mut crate::saved::Reader) -> Option<Self> {
        parse(&String::read(r)?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Character by character, as `JSON.stringify` is defined.
    fn slowly(s: &str) -> String {
        let mut out = String::from("\"");
        for c in s.chars() {
            match c {
                '"' | '\\' => out.extend(['\\', c]),
                '\u{8}' => out += "\\b",
                '\u{c}' => out += "\\f",
                '\n' => out += "\\n",
                '\r' => out += "\\r",
                '\t' => out += "\\t",
                c if c < ' ' => out += &alloc::format!("\\u{:04x}", c as u32),
                c => out.push(c),
            }
        }
        out + "\""
    }

    #[test]
    fn names_have_the_order_of_their_units() {
        let texts = ["", "a", "ab", "b", "\u{7f}", "\u{80}", "\u{d7ff}", "\u{e000}", "\u{ffff}", "\u{10000}", "\u{10ffff}", "a\u{ffff}", "a\u{10000}", "\u{10000}b", "\u{10001}"];
        for a in texts {
            for b in texts {
                assert_eq!(js_cmp(a, b), a.encode_utf16().cmp(b.encode_utf16()), "{a:?} {b:?}");
            }
        }
        let members = || texts.iter().rev().enumerate().map(|(i, name)| (String::from(*name), i as i64));
        let mut out = String::new();
        object(&mut out, members(), |k| k, |v, out| Json::Int(*v).canonical(out));
        assert_eq!(out, Json::Object(members().map(|(k, v)| (k, Json::Int(v))).collect()).canonical_string());
    }

    #[test]
    fn a_string_is_escaped_wherever_it_has_to_be() {
        let check = |s: &str| {
            let mut out = String::from("x");
            string(&mut out, s);
            assert_eq!(out[1..], slowly(s), "{s:?}");
        };
        // Every character that a byte holds, and some that take more, at each place of the words
        let others = ['é', '€', '😀', '\u{7f}', '\u{2028}'];
        for c in (0..=255u8).map(char::from).chain(others) {
            for before in 0..17 {
                for after in [0, 1, 7, 8, 9] {
                    let text = |n| "a!\u{7e}é#[]z".chars().cycle().take(n).collect::<String>();
                    check(&(text(before) + &String::from(c) + &text(after)));
                    check(&(text(before) + &String::from_iter([c, '"', c, '\u{1}', c]) + &text(after)));
                }
            }
        }
        check("");
    }
}
