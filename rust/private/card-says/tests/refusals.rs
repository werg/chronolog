//! Refusal-first tests for `card-says` (S3): every invalid argument, malformed witness,
//! wrong field binding, broken Merkle path, false predicate, and constant-work invariant.

use card_says::{
    empty_leaf, encode_witness, eval, eval_with_metrics, leaf_hash, merkle_root, name_hash, node_hash, parse_statement,
    sha256, Date, Hash, EVIDENCE_DEPTH, FIELD_BIRTH_DATE, FIELD_DOC_COUNTRY, FIELD_LEGAL_NAME, FORMAT, MAX_COUNTRIES,
    MAX_FIELDS, MAX_FIELD_NAME_BYTES, MAX_VALUE_BYTES, TOTAL_HASH_BLOCKS, WITNESS_BYTES, WITNESS_VERSION,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn salt(seed: u8) -> Hash {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = seed.wrapping_add((i as u8).wrapping_mul(7)) | 1;
    }
    s
}

struct Tree {
    root: Hash,
    leaves: [Hash; MAX_FIELDS],
}

impl Tree {
    fn from_fields(fields: &[(usize, &[u8], Hash, &[u8])]) -> Self {
        let mut leaves = [empty_leaf(); MAX_FIELDS];
        for &(idx, name, s, value) in fields {
            assert!(idx < MAX_FIELDS);
            leaves[idx] = leaf_hash(name, &s, value).expect("valid leaf");
        }
        let mut level = leaves.to_vec();
        while level.len() > 1 {
            level = level.chunks_exact(2).map(|pair| node_hash(&pair[0], &pair[1])).collect();
        }
        Self { root: level[0], leaves }
    }

    fn siblings(&self, index: usize) -> [Hash; EVIDENCE_DEPTH] {
        let mut out = [[0u8; 32]; EVIDENCE_DEPTH];
        let mut level = self.leaves.to_vec();
        let mut at = index;
        for slot in &mut out {
            *slot = level[at ^ 1];
            level = level.chunks_exact(2).map(|pair| node_hash(&pair[0], &pair[1])).collect();
            at >>= 1;
        }
        out
    }

    fn witness(&self, index: usize, name: &[u8], s: Hash, value: &[u8]) -> [u8; WITNESS_BYTES] {
        let sibs = self.siblings(index);
        encode_witness(index as u8, name, &s, value, &sibs).expect("valid witness")
    }
}

fn stmt_born_before(case_hex: &str, root_hex: &str, before: &str) -> String {
    format!(r#"{{"case":"{case_hex}","predicate":{{"before":"{before}","kind":"born_before"}},"root":"{root_hex}"}}"#)
}

fn stmt_country_in(case_hex: &str, root_hex: &str, countries: &[&str]) -> String {
    let list = countries.iter().map(|c| format!(r#""{c}""#)).collect::<Vec<_>>().join(",");
    format!(r#"{{"case":"{case_hex}","predicate":{{"countries":[{list}],"kind":"country_in"}},"root":"{root_hex}"}}"#)
}

fn stmt_name_eq(case_hex: &str, root_hex: &str, name_hash_hex: &str) -> String {
    format!(r#"{{"case":"{case_hex}","predicate":{{"kind":"name_eq","nameHash":"{name_hash_hex}"}},"root":"{root_hex}"}}"#)
}

fn case_hex(b: u8) -> String {
    hex(&[b; 32])
}

// ---------------------------------------------------------------------------
// 0. SHA-256 NIST FIPS 180-4 test vectors
// ---------------------------------------------------------------------------

#[test]
fn sha256_matches_nist_vectors() {
    let cases: &[(&[u8], &str)] = &[
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        ),
    ];
    for &(input, expected) in cases {
        assert_eq!(hex(&sha256::digest(input)), expected);
    }
    // Boundary block sizes: 55, 56, 63, 64, 65, 119, 120, 128 bytes
    let mut h = sha256::Sha256::new();
    h.update(&[b'a'; 55]);
    assert_eq!(hex(&h.finalize()), "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
    let mut h = sha256::Sha256::new();
    h.update(&[b'a'; 56]);
    assert_eq!(hex(&h.finalize()), "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
    let mut h = sha256::Sha256::new();
    h.update(&[b'a'; 64]);
    assert_eq!(hex(&h.finalize()), "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");
}

// ---------------------------------------------------------------------------
// 1. Refusals first: malformed args, non-canonical JSON, bad predicates
// ---------------------------------------------------------------------------

#[test]
fn refuses_malformed_and_non_canonical_args() {
    let s_birth = salt(1);
    let tree = Tree::from_fields(&[(0, FIELD_BIRTH_DATE, s_birth, b"1990-05-15")]);
    let w = tree.witness(0, FIELD_BIRTH_DATE, s_birth, b"1990-05-15");
    let r = hex(&tree.root);
    let c = case_hex(0xab);
    assert_ne!(c.to_uppercase(), c, "test case id must contain hex letters a-f");
    assert_ne!(r.to_uppercase(), r, "test root must contain hex letters a-f");
    let good = stmt_born_before(&c, &r, "2000-01-01");
    let h_name = hex(&name_hash(b"Ada Lovelace").unwrap());
    assert_ne!(h_name.to_uppercase(), h_name, "test nameHash must contain hex letters a-f");

    // Wrong arg count or wrong argv[0]
    assert_eq!(eval(&[], &w).err(), Some("card-says:args"));
    assert_eq!(eval(&[b"card-says"], &w).err(), Some("card-says:args"));
    assert_eq!(eval(&[b"card-says", good.as_bytes(), b"extra"], &w).err(), Some("card-says:args"));
    assert_eq!(eval(&[b"other-prog", good.as_bytes()], &w).err(), Some("card-says:args"));

    // Whitespace, key reordering, uppercase hex, extra fields, trailing bytes across all three predicates
    let bad_statements = [
        format!(" {good}"),
        format!("{good} "),
        format!("{good}\n"),
        format!(r#"{{"root":"{r}","case":"{c}","predicate":{{"before":"2000-01-01","kind":"born_before"}}}}"#),
        format!(r#"{{"case":"{c}","predicate":{{"kind":"born_before","before":"2000-01-01"}},"root":"{r}"}}"#),
        format!(r#"{{"case":"{}","predicate":{{"before":"2000-01-01","kind":"born_before"}},"root":"{r}"}}"#, c.to_uppercase()),
        format!(r#"{{"case":"{c}","predicate":{{"before":"2000-01-01","kind":"born_before"}},"root":"{}"}}"#, r.to_uppercase()),
        format!(r#"{{"case":"{c}","extra":1,"predicate":{{"before":"2000-01-01","kind":"born_before"}},"root":"{r}"}}"#),
        format!(r#"{{"case":"{c}","predicate":{{"before":"2000-01-01","kind":"unknown"}},"root":"{r}"}}"#),
        // Non-canonical country_in: reordered keys, spaces, trailing comma, uppercase case/root
        format!(r#"{{"case":"{c}","predicate":{{"kind":"country_in","countries":["DE"]}},"root":"{r}"}}"#),
        format!(r#"{{"case":"{c}","predicate":{{"countries":["AT", "DE"],"kind":"country_in"}},"root":"{r}"}}"#),
        format!(r#"{{"case":"{c}","predicate":{{"countries":["DE",],"kind":"country_in"}},"root":"{r}"}}"#),
        format!(r#"{{"case":"{}","predicate":{{"countries":["DE"],"kind":"country_in"}},"root":"{r}"}}"#, c.to_uppercase()),
        format!(r#"{{"case":"{c}","predicate":{{"countries":["DE"],"kind":"country_in"}},"root":"{}"}}"#, r.to_uppercase()),
        // Non-canonical name_eq: reordered keys, uppercase case/root/nameHash
        format!(r#"{{"case":"{c}","predicate":{{"nameHash":"{h_name}","kind":"name_eq"}},"root":"{r}"}}"#),
        format!(r#"{{"case":"{}","predicate":{{"kind":"name_eq","nameHash":"{h_name}"}},"root":"{r}"}}"#, c.to_uppercase()),
        format!(r#"{{"case":"{c}","predicate":{{"kind":"name_eq","nameHash":"{h_name}"}},"root":"{}"}}"#, r.to_uppercase()),
        format!(r#"{{"case":"{c}","predicate":{{"kind":"name_eq","nameHash":"{}"}},"root":"{r}"}}"#, h_name.to_uppercase()),
        // Invalid calendar dates
        stmt_born_before(&c, &r, "0000-01-01"),
        stmt_born_before(&c, &r, "2023-02-29"),
        stmt_born_before(&c, &r, "1900-02-29"), // century non-leap year
        stmt_born_before(&c, &r, "2000-02-30"),
        stmt_born_before(&c, &r, "2000-00-10"),
        stmt_born_before(&c, &r, "2000-13-01"),
        stmt_born_before(&c, &r, "2000-04-31"),
        stmt_born_before(&c, &r, "2000-01-00"),
        stmt_born_before(&c, &r, "2000-1-01"),
        stmt_born_before(&c, &r, "2000/01/01"),
        // Invalid country lists: empty, unsorted, duplicate, lowercase, non-alpha, 3-letter, too many
        stmt_country_in(&c, &r, &[]),
        stmt_country_in(&c, &r, &["FR", "DE"]),
        stmt_country_in(&c, &r, &["DE", "DE"]),
        stmt_country_in(&c, &r, &["de"]),
        stmt_country_in(&c, &r, &["De"]),
        stmt_country_in(&c, &r, &["D1"]),
        stmt_country_in(&c, &r, &["DEU"]),
        stmt_country_in(&c, &r, &["D"]),
        // Invalid name_eq hash: short, long, uppercase, non-hex
        stmt_name_eq(&c, &r, &"a".repeat(63)),
        stmt_name_eq(&c, &r, &"a".repeat(65)),
        stmt_name_eq(&c, &r, &"A".repeat(64)),
        stmt_name_eq(&c, &r, &format!("{}g", "a".repeat(63))),
    ];
    for bad in &bad_statements {
        assert_eq!(eval(&[b"card-says", bad.as_bytes()], &w).err(), Some("card-says:args"), "must refuse: {bad}");
    }

    // 257 sorted distinct country codes exceeds MAX_COUNTRIES (256)
    let mut too_many = Vec::with_capacity(MAX_COUNTRIES + 1);
    'outer: for a in b'A'..=b'Z' {
        for b in b'A'..=b'Z' {
            too_many.push(format!("{}{}", a as char, b as char));
            if too_many.len() == MAX_COUNTRIES + 1 {
                break 'outer;
            }
        }
    }
    let refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
    let over = stmt_country_in(&c, &r, &refs);
    assert!(parse_statement(over.as_bytes()).is_none());
    assert_eq!(eval(&[b"card-says", over.as_bytes()], &w).unwrap_err(), "card-says:args");
}

// ---------------------------------------------------------------------------
// 2. Refusals: malformed witness, padding, zero salt, out-of-range index
// ---------------------------------------------------------------------------

#[test]
fn refuses_malformed_witness() {
    let s_birth = salt(2);
    let tree = Tree::from_fields(&[(0, FIELD_BIRTH_DATE, s_birth, b"1990-05-15")]);
    let good_w = tree.witness(0, FIELD_BIRTH_DATE, s_birth, b"1990-05-15");
    let stmt = stmt_born_before(&case_hex(0x22), &hex(&tree.root), "2000-01-01");
    let run = |w: &[u8]| eval(&[b"card-says", stmt.as_bytes()], w);

    // Wrong total length (shorter and longer)
    assert_eq!(run(&good_w[..WITNESS_BYTES - 1]).unwrap_err(), "card-says:witness");
    let mut longer = good_w.to_vec();
    longer.push(0);
    assert_eq!(run(&longer).unwrap_err(), "card-says:witness");

    // Wrong witness version
    let mut w = good_w;
    w[0] = WITNESS_VERSION + 1;
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");

    // leaf_index >= MAX_FIELDS (16)
    let mut w = good_w;
    w[1] = MAX_FIELDS as u8;
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");

    // field_name_len == 0 or > 32
    let mut w = good_w;
    w[2..4].copy_from_slice(&0u16.to_le_bytes());
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");
    let mut w = good_w;
    w[2..4].copy_from_slice(&((MAX_FIELD_NAME_BYTES as u16) + 1).to_le_bytes());
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");

    // Non-zero byte in field_name padding
    let mut w = good_w;
    w[4 + FIELD_BIRTH_DATE.len()] = 1;
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");

    // Invalid UTF-8 in field_name
    let mut w = good_w;
    w[4] = 0xff;
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");

    // All-zero salt refused
    let mut w = good_w;
    w[36..68].fill(0);
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");

    // value_len == 0 or > 256
    let mut w = good_w;
    w[68..70].copy_from_slice(&0u16.to_le_bytes());
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");
    let mut w = good_w;
    w[68..70].copy_from_slice(&((MAX_VALUE_BYTES as u16) + 1).to_le_bytes());
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");

    // Non-zero reserved bytes
    let mut w = good_w;
    w[70] = 1;
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");
    let mut w = good_w;
    w[71] = 1;
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");

    // Non-zero byte in value padding
    let mut w = good_w;
    w[72 + 10] = 0x42;
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");

    // NUL byte inside value
    let mut w = good_w;
    w[72 + 4] = 0;
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");

    // Invalid UTF-8 inside value
    let mut w = good_w;
    w[72] = 0xff;
    assert_eq!(run(&w).unwrap_err(), "card-says:witness");
}

// ---------------------------------------------------------------------------
// 3. Refusals: field-name substitution, Merkle tampering, wrong card root
// ---------------------------------------------------------------------------

#[test]
fn refuses_wrong_field_name_and_broken_merkle_proofs() {
    let s1 = salt(10);
    let s2 = salt(11);
    let s3 = salt(12);
    let s4 = salt(13);
    let tree = Tree::from_fields(&[
        (0, FIELD_BIRTH_DATE, s1, b"1990-05-15"),
        (1, b"met_when", s2, b"1980-01-01"),
        (2, FIELD_DOC_COUNTRY, s3, b"DE"),
        (3, b"birthplace", s4, b"FR"),
    ]);
    let r = hex(&tree.root);
    let c = case_hex(0x33);

    // Substituting `met_when` (even though it's an earlier valid date!) for `born_before` is refused.
    let w_met = tree.witness(1, b"met_when", s2, b"1980-01-01");
    assert_eq!(
        eval(&[b"card-says", stmt_born_before(&c, &r, "2000-01-01").as_bytes()], &w_met).unwrap_err(),
        "card-says:field"
    );

    // Substituting `birthplace` (even though its value is "FR") for `country_in` is refused.
    let w_place = tree.witness(3, b"birthplace", s4, b"FR");
    assert_eq!(
        eval(&[b"card-says", stmt_country_in(&c, &r, &["FR"]).as_bytes()], &w_place).unwrap_err(),
        "card-says:field"
    );

    // Substituting `doc_country` for `name_eq` is refused.
    let w_country = tree.witness(2, FIELD_DOC_COUNTRY, s3, b"DE");
    let h_de = hex(&name_hash(b"DE").unwrap());
    assert_eq!(
        eval(&[b"card-says", stmt_name_eq(&c, &r, &h_de).as_bytes()], &w_country).unwrap_err(),
        "card-says:field"
    );

    // Wrong card's evidence root is refused.
    let other_tree = Tree::from_fields(&[(0, FIELD_BIRTH_DATE, salt(99), b"1990-05-15")]);
    let w_birth = tree.witness(0, FIELD_BIRTH_DATE, s1, b"1990-05-15");
    assert_eq!(
        eval(&[b"card-says", stmt_born_before(&c, &hex(&other_tree.root), "2000-01-01").as_bytes()], &w_birth).unwrap_err(),
        "card-says:merkle"
    );

    // Corrupted sibling at every level is refused.
    for level in 0..EVIDENCE_DEPTH {
        let mut w = w_birth;
        w[328 + level * 32] ^= 1;
        assert_eq!(
            eval(&[b"card-says", stmt_born_before(&c, &r, "2000-01-01").as_bytes()], &w).unwrap_err(),
            "card-says:merkle"
        );
    }

    // Wrong leaf index is refused.
    let mut w_idx = w_birth;
    w_idx[1] = 1;
    assert_eq!(
        eval(&[b"card-says", stmt_born_before(&c, &r, "2000-01-01").as_bytes()], &w_idx).unwrap_err(),
        "card-says:merkle"
    );

    // Wrong salt is refused.
    let mut w_salt = w_birth;
    w_salt[36] ^= 1;
    assert_eq!(
        eval(&[b"card-says", stmt_born_before(&c, &r, "2000-01-01").as_bytes()], &w_salt).unwrap_err(),
        "card-says:merkle"
    );

    // Mutated leaf value (claiming an earlier date than committed) is refused.
    let mut w_val = w_birth;
    w_val[72..82].copy_from_slice(b"1980-05-15");
    assert_eq!(
        eval(&[b"card-says", stmt_born_before(&c, &r, "2000-01-01").as_bytes()], &w_val).unwrap_err(),
        "card-says:merkle"
    );

    // merkle_root rejects out-of-range index directly.
    assert!(merkle_root(empty_leaf(), MAX_FIELDS as u8, &tree.siblings(0)).is_none());
}

// ---------------------------------------------------------------------------
// 4. True and false statements for all three predicates
// ---------------------------------------------------------------------------

#[test]
fn born_before_true_and_false_cases() {
    let s1 = salt(21);
    let s2 = salt(22);
    let s3 = salt(23);
    let tree = Tree::from_fields(&[(5, FIELD_BIRTH_DATE, s1, b"2000-02-29")]);
    let w = tree.witness(5, FIELD_BIRTH_DATE, s1, b"2000-02-29");
    let r = hex(&tree.root);
    let c = case_hex(0x41);

    // False: equal date (strict `<`), one day earlier cutoff, much earlier cutoff
    for cutoff in ["2000-02-29", "2000-02-28", "1999-12-31", "1900-01-01"] {
        assert_eq!(
            eval(&[b"card-says", stmt_born_before(&c, &r, cutoff).as_bytes()], &w).unwrap_err(),
            "card-says:predicate",
            "must refuse cutoff {cutoff}"
        );
    }

    // False: committed birth_date leaf is not a valid Gregorian date (e.g. 1900-02-29 or junk)
    for bad_leaf in [&b"1900-02-29"[..], &b"2023-02-29"[..], &b"not-a-date"[..]] {
        let bad_tree = Tree::from_fields(&[(0, FIELD_BIRTH_DATE, s2, bad_leaf)]);
        let bad_w = bad_tree.witness(0, FIELD_BIRTH_DATE, s2, bad_leaf);
        assert_eq!(
            eval(&[b"card-says", stmt_born_before(&c, &hex(&bad_tree.root), "2030-01-01").as_bytes()], &bad_w).unwrap_err(),
            "card-says:predicate"
        );
    }

    // True: one day after leap day, end of year, far future
    for cutoff in ["2000-03-01", "2000-12-31", "2027-01-02"] {
        let stmt = stmt_born_before(&c, &r, cutoff);
        let ans = eval(&[b"card-says", stmt.as_bytes()], &w).expect("valid born_before");
        let expected = format!(
            r#"{{"case":"{c}","format":"{FORMAT}","predicate":{{"before":"{cutoff}","kind":"born_before"}},"root":"{r}"}}"#
        ) + "\n";
        assert_eq!(ans.as_bytes(), expected.as_bytes());
    }

    // True on boundary 1999-12-31 < 2000-01-01
    let t3 = Tree::from_fields(&[(15, FIELD_BIRTH_DATE, s3, b"1999-12-31")]);
    let w3 = t3.witness(15, FIELD_BIRTH_DATE, s3, b"1999-12-31");
    assert!(eval(&[b"card-says", stmt_born_before(&c, &hex(&t3.root), "2000-01-01").as_bytes()], &w3).is_ok());
    assert!(Date::parse(b"2000-02-29").is_some());
    assert!(Date::parse(b"1900-02-29").is_none());
}

#[test]
fn country_in_true_and_false_cases() {
    let s1 = salt(31);
    let s2 = salt(32);
    let tree = Tree::from_fields(&[(7, FIELD_DOC_COUNTRY, s1, b"DE")]);
    let w = tree.witness(7, FIELD_DOC_COUNTRY, s1, b"DE");
    let r = hex(&tree.root);
    let c = case_hex(0x42);

    // False: country not in list
    assert_eq!(
        eval(&[b"card-says", stmt_country_in(&c, &r, &["AT", "CH", "FR", "NL"]).as_bytes()], &w).unwrap_err(),
        "card-says:predicate"
    );

    // False: malformed leaf value (lowercase or 3 letters)
    for bad in [&b"de"[..], &b"DEU"[..], &b"D1"[..]] {
        let bt = Tree::from_fields(&[(0, FIELD_DOC_COUNTRY, s2, bad)]);
        let bw = bt.witness(0, FIELD_DOC_COUNTRY, s2, bad);
        assert_eq!(
            eval(&[b"card-says", stmt_country_in(&c, &hex(&bt.root), &["DE"]).as_bytes()], &bw).unwrap_err(),
            "card-says:predicate"
        );
    }

    // True: single-element list, first element, middle element, last element
    for list in [&["DE"][..], &["DE", "FR", "NL"][..], &["AT", "DE", "NL"][..], &["AT", "CH", "DE"][..]] {
        let stmt = stmt_country_in(&c, &r, list);
        let ans = eval(&[b"card-says", stmt.as_bytes()], &w).expect("valid country_in");
        let joined = list.iter().map(|code| format!(r#""{code}""#)).collect::<Vec<_>>().join(",");
        let expected = format!(
            r#"{{"case":"{c}","format":"{FORMAT}","predicate":{{"countries":[{joined}],"kind":"country_in"}},"root":"{r}"}}"#
        ) + "\n";
        assert_eq!(ans.as_bytes(), expected.as_bytes());
    }
}

#[test]
fn name_eq_true_and_false_cases() {
    let s1 = salt(41);
    let name = "Élodie 佐藤-Müller".as_bytes();
    let tree = Tree::from_fields(&[(11, FIELD_LEGAL_NAME, s1, name)]);
    let w = tree.witness(11, FIELD_LEGAL_NAME, s1, name);
    let r = hex(&tree.root);
    let c = case_hex(0x43);
    let expected_hash = hex(&name_hash(name).unwrap());

    // False: different name, trailing space, case difference, single bit flip in hash
    for wrong in [
        hex(&name_hash(b"Elodie Sato-Muller").unwrap()),
        hex(&name_hash("Élodie 佐藤-Müller ".as_bytes()).unwrap()),
        hex(&name_hash("élodie 佐藤-Müller".as_bytes()).unwrap()),
        {
            let mut flipped = name_hash(name).unwrap();
            flipped[31] ^= 1;
            hex(&flipped)
        },
    ] {
        assert_eq!(
            eval(&[b"card-says", stmt_name_eq(&c, &r, &wrong).as_bytes()], &w).unwrap_err(),
            "card-says:predicate"
        );
    }

    // True: exact match
    let stmt = stmt_name_eq(&c, &r, &expected_hash);
    let ans = eval(&[b"card-says", stmt.as_bytes()], &w).expect("valid name_eq");
    let expected = format!(
        r#"{{"case":"{c}","format":"{FORMAT}","predicate":{{"kind":"name_eq","nameHash":"{expected_hash}"}},"root":"{r}"}}"#
    ) + "\n";
    assert_eq!(ans.as_bytes(), expected.as_bytes());
}

// ---------------------------------------------------------------------------
// 5. Constant witness size, constant output size (name_eq), and constant SHA-256 block count
// ---------------------------------------------------------------------------

#[test]
fn witness_output_and_sha256_work_do_not_depend_on_field() {
    let c = case_hex(0x55);

    // Compare 1-byte name vs 256-byte name at different leaf indices (0 vs 15)
    let short_name = b"A";
    let long_name = [b'Z'; MAX_VALUE_BYTES];
    let t_short = Tree::from_fields(&[(0, FIELD_LEGAL_NAME, salt(50), short_name)]);
    let t_long = Tree::from_fields(&[(15, FIELD_LEGAL_NAME, salt(51), &long_name)]);
    let w_short = t_short.witness(0, FIELD_LEGAL_NAME, salt(50), short_name);
    let w_long = t_long.witness(15, FIELD_LEGAL_NAME, salt(51), &long_name);
    let s_short = stmt_name_eq(&c, &hex(&t_short.root), &hex(&name_hash(short_name).unwrap()));
    let s_long = stmt_name_eq(&c, &hex(&t_long.root), &hex(&name_hash(&long_name).unwrap()));

    let (a_short, m_short) = eval_with_metrics(&[b"card-says", s_short.as_bytes()], &w_short).unwrap();
    let (a_long, m_long) = eval_with_metrics(&[b"card-says", s_long.as_bytes()], &w_long).unwrap();
    assert_eq!(s_short.len(), s_long.len());
    assert_eq!(a_short.as_bytes().len(), a_long.as_bytes().len());
    assert_eq!(m_short.witness_bytes, WITNESS_BYTES);
    assert_eq!(m_long.witness_bytes, WITNESS_BYTES);
    assert_eq!(m_short.sha256_blocks, TOTAL_HASH_BLOCKS);
    assert_eq!(m_long.sha256_blocks, TOTAL_HASH_BLOCKS);

    // Compare born_before at index 0 vs 14 and country_in at first vs last list entry
    let t_b1 = Tree::from_fields(&[(0, FIELD_BIRTH_DATE, salt(60), b"1920-01-01")]);
    let t_b2 = Tree::from_fields(&[(14, FIELD_BIRTH_DATE, salt(61), b"1999-12-31")]);
    let (ab1, mb1) = eval_with_metrics(
        &[b"card-says", stmt_born_before(&c, &hex(&t_b1.root), "2000-01-01").as_bytes()],
        &t_b1.witness(0, FIELD_BIRTH_DATE, salt(60), b"1920-01-01"),
    )
    .unwrap();
    let (ab2, mb2) = eval_with_metrics(
        &[b"card-says", stmt_born_before(&c, &hex(&t_b2.root), "2000-01-01").as_bytes()],
        &t_b2.witness(14, FIELD_BIRTH_DATE, salt(61), b"1999-12-31"),
    )
    .unwrap();
    assert_eq!(ab1.as_bytes().len(), ab2.as_bytes().len());
    assert_eq!(mb1, mb2);
    assert_eq!(mb1.sha256_blocks, TOTAL_HASH_BLOCKS);

    let list = &["AT", "BE", "CH", "DE", "ES", "FR", "IT", "NL"];
    let t_c1 = Tree::from_fields(&[(0, FIELD_DOC_COUNTRY, salt(70), b"AT")]);
    let t_c2 = Tree::from_fields(&[(13, FIELD_DOC_COUNTRY, salt(71), b"NL")]);
    let (ac1, mc1) = eval_with_metrics(
        &[b"card-says", stmt_country_in(&c, &hex(&t_c1.root), list).as_bytes()],
        &t_c1.witness(0, FIELD_DOC_COUNTRY, salt(70), b"AT"),
    )
    .unwrap();
    let (ac2, mc2) = eval_with_metrics(
        &[b"card-says", stmt_country_in(&c, &hex(&t_c2.root), list).as_bytes()],
        &t_c2.witness(13, FIELD_DOC_COUNTRY, salt(71), b"NL"),
    )
    .unwrap();
    assert_eq!(ac1.as_bytes().len(), ac2.as_bytes().len());
    assert_eq!(mc1, mc2);
    assert_eq!(mc1.sha256_blocks, TOTAL_HASH_BLOCKS);
}
