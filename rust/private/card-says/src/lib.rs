//! `card-says` (S3): proves a predicate over a committed leaf of a person's card `evidence`
//! Merkle tree without revealing the leaf value, its salt, or other evidence leaves
//! (docs/design-T-identity-tree.md §5.2, §5.4).
//!
//! NOT REVIEWED: under DECISIONS.md D2, S3 hiding runs are enabled only after an outside
//! cryptographic review of `proofs/wasm-native` hiding proofs and this program.
#![no_std]

pub mod sha256;

use sha256::Sha256;

pub const FORMAT: &str = "chronolog-card-says/v1";
pub const EVIDENCE_DEPTH: usize = 4;
pub const MAX_FIELDS: usize = 1 << EVIDENCE_DEPTH;
pub const MAX_FIELD_NAME_BYTES: usize = 32;
pub const MAX_VALUE_BYTES: usize = 256;
pub const MAX_COUNTRIES: usize = 256;
pub const MAX_ARGS_BYTES: usize = 4096;
pub const MAX_OUTPUT_BYTES: usize = 2048;

/// Fixed binary witness layout on stdin:
/// `[version(1) | leaf_index(1) | field_name_len(2 LE) | field_name(32) | salt(32) | value_len(2 LE) | reserved(2) | value(256) | siblings(4 * 32)]`.
pub const WITNESS_VERSION: u8 = 1;
pub const WITNESS_BYTES: usize = 1 + 1 + 2 + MAX_FIELD_NAME_BYTES + 32 + 2 + 2 + MAX_VALUE_BYTES + EVIDENCE_DEPTH * 32;

/// Fixed SHA-256 compression budgets per run so execution trace size does not depend on field length:
/// - Leaf hash: max preimage = 39 + 2 + 32 + 32 + 2 + 256 = 363 bytes (+9 padding = 372 <= 6 * 64).
/// - Merkle path: 4 levels * (39 + 64 = 103 bytes -> 2 blocks) = 8 blocks.
/// - Predicate hash: max `name_hash` preimage = 28 + 256 = 284 bytes (+9 padding = 293 <= 5 * 64).
pub const LEAF_HASH_BLOCKS: usize = 6;
pub const MERKLE_HASH_BLOCKS: usize = EVIDENCE_DEPTH * 2;
pub const PREDICATE_HASH_BLOCKS: usize = 5;
pub const TOTAL_HASH_BLOCKS: usize = LEAF_HASH_BLOCKS + MERKLE_HASH_BLOCKS + PREDICATE_HASH_BLOCKS;

pub const EVIDENCE_EMPTY_TAG: &[u8] = b"chronolog/person-card-evidence-empty/v1\0";
pub const EVIDENCE_LEAF_TAG: &[u8] = b"chronolog/person-card-evidence-leaf/v1\0";
pub const EVIDENCE_NODE_TAG: &[u8] = b"chronolog/person-card-evidence-node/v1\0";
pub const NAME_HASH_TAG: &[u8] = b"chronolog/card-says-name/v1\0";
pub const PLACE_TAG: &[u8] = b"chronolog/card-says-place/v1\0";

pub const FIELD_BIRTH_DATE: &[u8] = b"birth_date";
pub const FIELD_DOC_COUNTRY: &[u8] = b"doc_country";
pub const FIELD_LEGAL_NAME: &[u8] = b"legal_name";

pub type Hash = [u8; 32];

/// Fixed-capacity stdout buffer (no heap allocation).
#[derive(Debug)]
pub struct AnswerBuf {
    bytes: [u8; MAX_OUTPUT_BYTES],
    len: usize,
}

impl AnswerBuf {
    const fn new() -> Self {
        Self {
            bytes: [0u8; MAX_OUTPUT_BYTES],
            len: 0,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn push(&mut self, slice: &[u8]) -> Result<(), &'static str> {
        let end = self.len.checked_add(slice.len()).ok_or("card-says:internal")?;
        if end > MAX_OUTPUT_BYTES {
            return Err("card-says:internal");
        }
        self.bytes[self.len..end].copy_from_slice(slice);
        self.len = end;
        Ok(())
    }

    fn push_hex(&mut self, hash: &Hash) -> Result<(), &'static str> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0u8; 64];
        for (i, &byte) in hash.iter().enumerate() {
            buf[2 * i] = HEX[(byte >> 4) as usize];
            buf[2 * i + 1] = HEX[(byte & 0x0f) as usize];
        }
        self.push(&buf)
    }
}

/// Validated Gregorian calendar date `YYYY-MM-DD` (`0001-01-01` .. `9999-12-31`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl Date {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return None;
        }
        let d = |i: usize| -> Option<u16> {
            let b = bytes[i];
            if b.is_ascii_digit() {
                Some(u16::from(b - b'0'))
            } else {
                None
            }
        };
        let year = d(0)? * 1000 + d(1)? * 100 + d(2)? * 10 + d(3)?;
        let month = (d(5)? * 10 + d(6)?) as u8;
        let day = (d(8)? * 10 + d(9)?) as u8;
        if year == 0 || !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
            return None;
        }
        Some(Self { year, month, day })
    }

    pub fn format(&self) -> [u8; 10] {
        [
            b'0' + (self.year / 1000) as u8,
            b'0' + ((self.year / 100) % 10) as u8,
            b'0' + ((self.year / 10) % 10) as u8,
            b'0' + (self.year % 10) as u8,
            b'-',
            b'0' + (self.month / 10),
            b'0' + (self.month % 10),
            b'-',
            b'0' + (self.day / 10),
            b'0' + (self.day % 10),
        ]
    }
}

pub const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

pub const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Predicate {
    BornBefore(Date),
    CountryIn {
        countries: [[u8; 2]; MAX_COUNTRIES],
        count: usize,
    },
    NameEq(Hash),
}

impl Predicate {
    pub const fn required_field(&self) -> &'static [u8] {
        match self {
            Self::BornBefore(_) => FIELD_BIRTH_DATE,
            Self::CountryIn { .. } => FIELD_DOC_COUNTRY,
            Self::NameEq(_) => FIELD_LEGAL_NAME,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Statement {
    pub root: Hash,
    pub case_id: Hash,
    pub predicate: Predicate,
}

#[derive(Clone, Copy, Debug)]
pub struct Witness {
    pub leaf_index: u8,
    pub field_name_len: u16,
    pub field_name: [u8; MAX_FIELD_NAME_BYTES],
    pub salt: Hash,
    pub value_len: u16,
    pub value: [u8; MAX_VALUE_BYTES],
    pub siblings: [Hash; EVIDENCE_DEPTH],
}

impl Witness {
    pub fn field_name(&self) -> &[u8] {
        &self.field_name[..usize::from(self.field_name_len)]
    }

    pub fn value(&self) -> &[u8] {
        &self.value[..usize::from(self.value_len)]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EvalMetrics {
    pub sha256_blocks: usize,
    pub witness_bytes: usize,
}

// ---------------------------------------------------------------------------
// Evidence Merkle tree and domain-separated hashes
// ---------------------------------------------------------------------------

pub fn empty_leaf() -> Hash {
    sha256::digest(EVIDENCE_EMPTY_TAG)
}

pub fn leaf_hash(field_name: &[u8], salt: &Hash, value: &[u8]) -> Option<Hash> {
    if field_name.is_empty()
        || field_name.len() > MAX_FIELD_NAME_BYTES
        || value.is_empty()
        || value.len() > MAX_VALUE_BYTES
        || is_all_zero(salt)
    {
        return None;
    }
    let mut h = Sha256::new();
    h.update(EVIDENCE_LEAF_TAG);
    h.update(&(field_name.len() as u16).to_be_bytes());
    h.update(field_name);
    h.update(salt);
    h.update(&(value.len() as u16).to_be_bytes());
    h.update(value);
    Some(h.finalize())
}

fn leaf_hash_padded(field_name: &[u8], salt: &Hash, value: &[u8]) -> (Hash, usize, bool) {
    let mut h = Sha256::new();
    h.update(EVIDENCE_LEAF_TAG);
    h.update(&(field_name.len() as u16).to_be_bytes());
    h.update(field_name);
    h.update(salt);
    h.update(&(value.len() as u16).to_be_bytes());
    h.update(value);
    h.finalize_padded(LEAF_HASH_BLOCKS)
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update(EVIDENCE_NODE_TAG);
    h.update(left);
    h.update(right);
    h.finalize()
}

fn node_hash_counted(left: &Hash, right: &Hash) -> (Hash, usize) {
    let mut h = Sha256::new();
    h.update(EVIDENCE_NODE_TAG);
    h.update(left);
    h.update(right);
    h.finalize_counted()
}

pub fn name_hash(value: &[u8]) -> Option<Hash> {
    if value.is_empty() || value.len() > MAX_VALUE_BYTES || value.contains(&0) || core::str::from_utf8(value).is_err() {
        return None;
    }
    let mut h = Sha256::new();
    h.update(NAME_HASH_TAG);
    h.update(value);
    Some(h.finalize())
}

fn name_hash_padded(value: &[u8]) -> (Hash, usize, bool) {
    let mut h = Sha256::new();
    h.update(NAME_HASH_TAG);
    h.update(value);
    h.finalize_padded(PREDICATE_HASH_BLOCKS)
}

pub fn merkle_root(leaf: Hash, leaf_index: u8, siblings: &[Hash; EVIDENCE_DEPTH]) -> Option<Hash> {
    if usize::from(leaf_index) >= MAX_FIELDS {
        return None;
    }
    let mut current = leaf;
    for (level, sibling) in siblings.iter().enumerate() {
        current = if ((leaf_index >> level) & 1) == 1 {
            node_hash(sibling, &current)
        } else {
            node_hash(&current, sibling)
        };
    }
    Some(current)
}

fn merkle_root_counted(leaf: Hash, leaf_index: u8, siblings: &[Hash; EVIDENCE_DEPTH]) -> (Hash, usize) {
    let mut current = leaf;
    let mut blocks = 0usize;
    for (level, sibling) in siblings.iter().enumerate() {
        let (next, used) = if ((leaf_index >> level) & 1) == 1 {
            node_hash_counted(sibling, &current)
        } else {
            node_hash_counted(&current, sibling)
        };
        current = next;
        blocks += used;
    }
    (current, blocks)
}

pub fn encode_witness(
    leaf_index: u8,
    field_name: &[u8],
    salt: &Hash,
    value: &[u8],
    siblings: &[Hash; EVIDENCE_DEPTH],
) -> Option<[u8; WITNESS_BYTES]> {
    if usize::from(leaf_index) >= MAX_FIELDS
        || field_name.is_empty()
        || field_name.len() > MAX_FIELD_NAME_BYTES
        || core::str::from_utf8(field_name).is_err()
        || is_all_zero(salt)
        || value.is_empty()
        || value.len() > MAX_VALUE_BYTES
        || value.contains(&0)
        || core::str::from_utf8(value).is_err()
    {
        return None;
    }
    let mut out = [0u8; WITNESS_BYTES];
    out[0] = WITNESS_VERSION;
    out[1] = leaf_index;
    out[2..4].copy_from_slice(&(field_name.len() as u16).to_le_bytes());
    out[4..4 + field_name.len()].copy_from_slice(field_name);
    out[36..68].copy_from_slice(salt);
    out[68..70].copy_from_slice(&(value.len() as u16).to_le_bytes());
    // out[70..72] reserved zero bytes
    out[72..72 + value.len()].copy_from_slice(value);
    for (i, sibling) in siblings.iter().enumerate() {
        let at = 328 + i * 32;
        out[at..at + 32].copy_from_slice(sibling);
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Strict canonical parsing
// ---------------------------------------------------------------------------

fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

fn ct_eq_hash(a: &Hash, b: &Hash) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn expect(&mut self, literal: &[u8]) -> Option<()> {
        let rest = self.0.strip_prefix(literal)?;
        self.0 = rest;
        Some(())
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }

    fn hex32(&mut self) -> Option<Hash> {
        let raw = self.take(64)?;
        let nibble = |b: u8| -> Option<u8> {
            match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(10 + (b - b'a')),
                _ => None,
            }
        };
        let mut out = [0u8; 32];
        for (dst, pair) in out.iter_mut().zip(raw.chunks_exact(2)) {
            *dst = (nibble(pair[0])? << 4) | nibble(pair[1])?;
        }
        Some(out)
    }

    fn country_code(&mut self) -> Option<[u8; 2]> {
        self.expect(b"\"")?;
        let raw = self.take(2)?;
        self.expect(b"\"")?;
        if !raw[0].is_ascii_uppercase() || !raw[1].is_ascii_uppercase() {
            return None;
        }
        Some([raw[0], raw[1]])
    }
}

/// Parses exact canonical JSON of `Statement`:
/// `{"case":"<64hex>","predicate":<canonical predicate>,"root":"<64hex>"}`.
pub fn parse_statement(bytes: &[u8]) -> Option<Statement> {
    if bytes.len() > MAX_ARGS_BYTES {
        return None;
    }
    let mut c = Cursor(bytes);
    c.expect(b"{\"case\":\"")?;
    let case_id = c.hex32()?;
    c.expect(b"\",\"predicate\":{")?;
    let predicate = if c.expect(b"\"before\":\"").is_some() {
        let date = Date::parse(c.take(10)?)?;
        c.expect(b"\",\"kind\":\"born_before\"}")?;
        Predicate::BornBefore(date)
    } else if c.expect(b"\"countries\":[").is_some() {
        let mut countries = [[0u8; 2]; MAX_COUNTRIES];
        let first = c.country_code()?;
        countries[0] = first;
        let mut count = 1usize;
        let mut prev = first;
        while c.expect(b",").is_some() {
            if count >= MAX_COUNTRIES {
                return None;
            }
            let code = c.country_code()?;
            // Strictly sorted ascending with no duplicates.
            if code <= prev {
                return None;
            }
            countries[count] = code;
            count += 1;
            prev = code;
        }
        c.expect(b"],\"kind\":\"country_in\"}")?;
        Predicate::CountryIn { countries, count }
    } else if c.expect(b"\"kind\":\"name_eq\",\"nameHash\":\"").is_some() {
        let expected = c.hex32()?;
        c.expect(b"\"}")?;
        Predicate::NameEq(expected)
    } else {
        return None;
    };
    c.expect(b",\"root\":\"")?;
    let root = c.hex32()?;
    c.expect(b"\"}")?;
    if !c.0.is_empty() {
        return None;
    }
    Some(Statement { root, case_id, predicate })
}

pub fn parse_witness(bytes: &[u8]) -> Option<Witness> {
    if bytes.len() != WITNESS_BYTES {
        return None;
    }
    if bytes[0] != WITNESS_VERSION {
        return None;
    }
    let leaf_index = bytes[1];
    if usize::from(leaf_index) >= MAX_FIELDS {
        return None;
    }
    let field_name_len = u16::from_le_bytes([bytes[2], bytes[3]]);
    if field_name_len == 0 || usize::from(field_name_len) > MAX_FIELD_NAME_BYTES {
        return None;
    }
    let mut field_name = [0u8; MAX_FIELD_NAME_BYTES];
    field_name.copy_from_slice(&bytes[4..36]);
    let mut pad_bad = 0u8;
    for (i, &b) in field_name.iter().enumerate() {
        if i >= usize::from(field_name_len) {
            pad_bad |= b;
        }
    }
    if pad_bad != 0 {
        return None;
    }
    if core::str::from_utf8(&field_name[..usize::from(field_name_len)]).is_err() {
        return None;
    }

    let mut salt = [0u8; 32];
    salt.copy_from_slice(&bytes[36..68]);
    if is_all_zero(&salt) {
        return None;
    }

    let value_len = u16::from_le_bytes([bytes[68], bytes[69]]);
    if value_len == 0 || usize::from(value_len) > MAX_VALUE_BYTES {
        return None;
    }
    // Reserved bytes must be zero.
    if bytes[70] != 0 || bytes[71] != 0 {
        return None;
    }
    let mut value = [0u8; MAX_VALUE_BYTES];
    value.copy_from_slice(&bytes[72..328]);
    let mut val_pad_bad = 0u8;
    let mut val_nul = 0u8;
    for (i, &b) in value.iter().enumerate() {
        if i < usize::from(value_len) {
            val_nul |= u8::from(b == 0);
        } else {
            val_pad_bad |= b;
        }
    }
    if val_pad_bad != 0 || val_nul != 0 {
        return None;
    }
    if core::str::from_utf8(&value[..usize::from(value_len)]).is_err() {
        return None;
    }

    let mut siblings = [[0u8; 32]; EVIDENCE_DEPTH];
    for (i, slot) in siblings.iter_mut().enumerate() {
        let at = 328 + i * 32;
        slot.copy_from_slice(&bytes[at..at + 32]);
    }

    Some(Witness {
        leaf_index,
        field_name_len,
        field_name,
        salt,
        value_len,
        value,
        siblings,
    })
}

fn format_answer(stmt: &Statement) -> Result<AnswerBuf, &'static str> {
    let mut out = AnswerBuf::new();
    out.push(b"{\"case\":\"")?;
    out.push_hex(&stmt.case_id)?;
    out.push(b"\",\"format\":\"")?;
    out.push(FORMAT.as_bytes())?;
    out.push(b"\",\"predicate\":{")?;
    match &stmt.predicate {
        Predicate::BornBefore(date) => {
            out.push(b"\"before\":\"")?;
            out.push(&date.format())?;
            out.push(b"\",\"kind\":\"born_before\"}")?;
        }
        Predicate::CountryIn { countries, count } => {
            out.push(b"\"countries\":[")?;
            for (i, code) in countries[..*count].iter().enumerate() {
                if i > 0 {
                    out.push(b",")?;
                }
                out.push(b"\"")?;
                out.push(code)?;
                out.push(b"\"")?;
            }
            out.push(b"],\"kind\":\"country_in\"}")?;
        }
        Predicate::NameEq(expected) => {
            out.push(b"\"kind\":\"name_eq\",\"nameHash\":\"")?;
            out.push_hex(expected)?;
            out.push(b"\"}")?;
        }
    }
    out.push(b",\"root\":\"")?;
    out.push_hex(&stmt.root)?;
    out.push(b"\"}\n")?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Core evaluation
// ---------------------------------------------------------------------------

pub fn eval(args: &[&[u8]], stdin: &[u8]) -> Result<AnswerBuf, &'static str> {
    eval_with_metrics(args, stdin).map(|(answer, _)| answer)
}

pub fn eval_with_metrics(args: &[&[u8]], stdin: &[u8]) -> Result<(AnswerBuf, EvalMetrics), &'static str> {
    if args.len() != 2 || args[0] != b"card-says" {
        return Err("card-says:args");
    }
    let stmt = parse_statement(args[1]).ok_or("card-says:args")?;
    let witness = parse_witness(stdin).ok_or("card-says:witness")?;

    if witness.field_name() != stmt.predicate.required_field() {
        return Err("card-says:field");
    }

    let (leaf, leaf_blocks, leaf_ok) = leaf_hash_padded(witness.field_name(), &witness.salt, witness.value());
    if !leaf_ok {
        return Err("card-says:internal");
    }
    let (computed_root, merkle_blocks) = merkle_root_counted(leaf, witness.leaf_index, &witness.siblings);
    if !ct_eq_hash(&computed_root, &stmt.root) {
        return Err("card-says:merkle");
    }

    let predicate_blocks = match &stmt.predicate {
        Predicate::BornBefore(before) => {
            let (used, ok) = sha256::pad_blocks(&computed_root, PREDICATE_HASH_BLOCKS);
            if !ok {
                return Err("card-says:internal");
            }
            let born = Date::parse(witness.value()).ok_or("card-says:predicate")?;
            if born >= *before {
                return Err("card-says:predicate");
            }
            used
        }
        Predicate::CountryIn { countries, count } => {
            let (used, ok) = sha256::pad_blocks(&computed_root, PREDICATE_HASH_BLOCKS);
            if !ok {
                return Err("card-says:internal");
            }
            let val = witness.value();
            if val.len() != 2 || !val[0].is_ascii_uppercase() || !val[1].is_ascii_uppercase() {
                return Err("card-says:predicate");
            }
            let mut matched = 0u8;
            for code in &countries[..*count] {
                matched |= u8::from(code[0] == val[0] && code[1] == val[1]);
            }
            if matched == 0 {
                return Err("card-says:predicate");
            }
            used
        }
        Predicate::NameEq(expected) => {
            let (actual, used, ok) = name_hash_padded(witness.value());
            if !ok {
                return Err("card-says:internal");
            }
            if !ct_eq_hash(&actual, expected) {
                return Err("card-says:predicate");
            }
            used
        }
    };

    let answer = format_answer(&stmt)?;
    let metrics = EvalMetrics {
        sha256_blocks: leaf_blocks + merkle_blocks + predicate_blocks,
        witness_bytes: stdin.len(),
    };
    Ok((answer, metrics))
}
