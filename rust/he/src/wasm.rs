//! What `he.wasm` offers (docs/HOMOMORPHIC.md §15.2). It imports nothing and makes no randomness: seeds and coins come from the caller.
//!
//! The host asks for room with `he_alloc`, writes the call's canonical CBOR there, calls `he_call`, and reads the answer at `he_out_ptr`. The
//! answer stays until the next call. After a refusal (`he_call` < 0, an `HeError` code) there is none.
//!
//! **Inputs are maps**, with no `v`, and an unknown field is refused. **A record inside an input or an answer is a byte string that holds its
//! canonical bytes**; a record that is the whole answer is those bytes. A `Poly` is the byte string of its `pack`, always in the NTT domain.
//! Residues at single coefficients are packed as in content (§11.2), one output at a time. `shape` is `{set, t, s, kappa}`.
//!
//! | op | in | out |
//! |---|---|---|
//! | 1 `single_keygen` | `{set, t, seed}` | `{sk, pk}` |
//! | 2 `encrypt` | `{pk, m, seed}` | `Ciphertext` |
//! | 3 `decrypt_single` | `{sk, ct, allowed?: bstr16}`: with `allowed`, more noise than that is refused | `{values: [int], noise: bstr16}` |
//! | 4 `add`, 5 `sub` | `{a, b}` | `Ciphertext` |
//! | 6 `add_plain`, 8 `mul_plain` | `{a, p}` | `Ciphertext` |
//! | 7 `mul_scalar` | `{a, k: int}` | `Ciphertext` |
//! | 9 `mul` | `{a, b, rlk}` | `Ciphertext` |
//! | 10 `mod_switch` | `{a, drop}` | `Ciphertext` |
//! | 11 `seal_statement` | `SealInput` | `{stdout: bstr128, ct}` |
//! | 12 `box_seal` | `{eid, from, to, ek, coins, seeds}` | `bstr`; refused for an `ek` that is none |
//! | 13 `box_open` | `{eid, from, to, dk: bstr64, box, count}` | `[bstr32]` |
//! | 14 `box_open_with_coins` | `{eid, from, to, ek, coins, box, count}` | `[bstr32]` |
//! | 15 `derive` | `{kind: "key", seed, kid}`, `{kind: "label", seed, lid}` | `bstr32` |
//! | 16 `bgv_part` | `{shape, kid, seed}` | `Poly` |
//! | 17 `bgv_public` | `{shape, kid, parts}` | `PublicKey` |
//! | 18 `lk_part` | `{lid, seed}` | `Poly` |
//! | 19 `lk_public` | `{lid, parts}` | `{b: Poly, pkid}` |
//! | 20 `lk_encaps` | `{lid, b: Poly, m}` | `{ct, K}` |
//! | 21 `lk_decaps` | `{lid, seeds, cts}`: the seeds of all subsets, and all that was sealed to the label | `[K or null]` |
//! | 22 `share` | `{shape, ct, seed, J}` | `bstr`, residues |
//! | 23 `combine` | `{ct, J, shares: [bstr]}` | `[int]`, in [−t/2, t/2) |
//! | 24 `rkg_round1` | `{kid, seed}` | `bstr`, content of the message |
//! | 25 `rkg_sum1` | `{kid, parts}` | `bstr` |
//! | 26 `rkg_round2` | `{kid, seed, sum1}` | `bstr` |
//! | 27 `rkg_finish` | `{kid, sum1, parts}` | `RelinKey` |
//! | 28 `eval` | `{ref, job, shape, pk, rlk?, inputs: [{row: bstr or null, content, proved: bstr128 or null}]}`: null where there is no row, and bytes that are no `Contribution` are as none | `{header, outputs: [Ciphertext]}` |
//! | 29 `result` | `{shape, header, output, shares: [bstr]}`: the values of one output, read as its `signed` says | `[int]` |
//! | 30 `nu_max` | `{shape}` | `bstr16` |
//! | 31 `hash` | `{tag, x}` | `bstr32`, `H(tag, x)`: every name, commitment and digest of the text that no other op gives |
//! | 32 `day_leaves` | `{eid, domain, windowMs, day, seeds: [[rank, bstr32]]}`: the seat's ranks, ascending, with `seed_A` of each | `bstr`, 32 bytes for each leaf |
//! | 33 `day_path` | `{leaves: bstr, at}` | `{root, path: [bstr32]}` |
//! | 34 `window_public` | `{n, f, eid, domain, windowMs, day, window, parts: [[Poly, [[seat, root, path]]]]}`: for every rank in order its part and the proofs of `f + 1` members | `{b: Poly, pkid}` |
//! | 35 `reseal` | `{seed, lid, next, b: Poly}`: `seed_A`, the old label, the next one and its key | `bstr` |
//! | 36 `reseal_open` | `{lid, seeds, sealed}`: the next label, the seeds of all its subsets, what was sealed to it | `[bstr32 or null]` |
//! | 37 `match_bounds` | `{shape}`: a `MatchShape` (§10.4) | `{x, room, flood}`, each `bstr16` |
//! | 38 `match_query` | `{shape, pk, q: [int], seed}` | `MatchQuery` |
//! | 39 `match_answer` | `{shape, query, items: [int], asked: [uint], coins}` | `[bstr]`, a `MatchAnswer` for each item asked |
//! | 40 `match_open` | `{shape, sk, answers: [bstr], asked: [uint]}` | `[{score: int, noise: bstr16}]` |
//! | 41 `match_take` | `{tally: bstr or null, period, cap, count}`: the answerer's row for one person mark | `MatchTally` |

use crate::bgv::{self, Ciphertext, KeyShape, Plaintext, PublicKey, RelinKey, SecretKey};
use crate::ceremony::{self, PartProof};
use crate::circuit::{self, Input, Job, JobHeader};
use crate::codec::{decode, encode, map, read_ranked, Fields, LkemCt, Record, Val};
use crate::committee::Committee;
use crate::lkem;
use crate::matching::{self, MatchAnswer, MatchQuery, MatchShape, MatchTally};
use crate::params::Set;
use crate::records::{pack_residues, unpack_residues, Contribution};
use crate::ring::{pack, unpack, Poly};
use crate::rkg::{self, Rkg1, Rkg2};
use crate::{hash, seal, HeError};
use alloc::borrow::Cow;
use alloc::vec;
use alloc::vec::Vec;

type Result<T> = core::result::Result<T, HeError>;
type B32 = [u8; 32];
const BAD: HeError = HeError::NotCanonical;

/// A record held in a byte string.
fn record<R: Record>(f: &mut Fields, key: &str) -> Result<R> {
    R::decode(&f.take(key)?.bytes()?)
}
fn bytes<'a>(f: &mut Fields<'a>, key: &str) -> Result<Vec<Cow<'a, [u8]>>> {
    f.take(key)?.array()?.into_iter().map(Val::bytes).collect()
}
fn seeds(f: &mut Fields) -> Result<Vec<B32>> {
    f.take("seeds")?.array()?.into_iter().map(|s| s.fixed()).collect()
}
fn places(f: &mut Fields) -> Result<Vec<u16>> {
    f.take("J")?.array()?.into_iter().map(Val::u16).collect()
}
/// Each subset's residues for one output.
fn shares(f: &mut Fields, set: Set, level: u8, count: usize) -> Result<Vec<Vec<u32>>> {
    bytes(f, "shares")?.iter().map(|b| unpack_residues(set, level, count, b)).collect()
}
fn polys(f: &mut Fields, set: Set, level: u8) -> Result<Vec<Poly>> {
    bytes(f, "parts")?.iter().map(|b| unpack(set, level, true, b)).collect()
}
fn shape(f: &mut Fields) -> Result<KeyShape> {
    let mut s = Fields::of(f.take("shape")?)?;
    let shape = KeyShape { set: Set::from_name(&s.take("set")?.text()?)?, t: s.take("t")?.uint()?, s: s.take("s")?.u32()?, kappa: s.take("kappa")?.u32()? };
    s.done()?;
    shape.check()?;
    Ok(shape)
}
/// Whole numbers that fit in `i32`.
fn ints(f: &mut Fields, key: &str) -> Result<Vec<i32>> {
    f.take(key)?.array()?.into_iter().map(|v| i32::try_from(v.int()?).map_err(|_| BAD)).collect()
}
fn uints(f: &mut Fields, key: &str) -> Result<Vec<u32>> {
    f.take(key)?.array()?.into_iter().map(Val::u32).collect()
}
fn list<'a, T: Into<Val<'a>>>(of: impl IntoIterator<Item = T>) -> Val<'a> {
    Val::Array(of.into_iter().map(Into::into).collect())
}

/// `[seat, root, path]`.
fn proof(v: Val) -> Result<PartProof> {
    let [seat, root, path] = <[Val; 3]>::try_from(v.array()?).map_err(|_| BAD)?;
    Ok(PartProof { seat: seat.u8()?, root: root.fixed()?, path: path.array()?.into_iter().map(|p| p.fixed()).collect::<Result<_>>()? })
}
fn public(pk: &lkem::LkPublic) -> Vec<u8> {
    encode(&map(vec![("b", pack(&pk.b).into()), ("pkid", (&pk.pkid).into())]))
}
fn maybe_keys(keys: &[Option<B32>]) -> Vec<u8> {
    encode(&Val::Array(keys.iter().map(|k| k.as_ref().map_or(Val::Null, Val::from)).collect()))
}

fn derive(f: &mut Fields) -> Result<B32> {
    let (kind, seed) = (f.take("kind")?.text()?, f.take("seed")?.fixed()?);
    Ok(match kind.as_str() {
        "key" => ceremony::key_seed(&seed, &f.take("kid")?.fixed()?),
        "label" => ceremony::label_seed(&seed, &f.take("lid")?.fixed()?),
        _ => return Err(BAD),
    })
}

fn eval(f: &mut Fields) -> Result<Vec<u8>> {
    let (job_ref, job, pk): (B32, Job, PublicKey) = (f.take("ref")?.fixed()?, record(f, "job")?, record(f, "pk")?);
    let shape = shape(f)?;
    let rlk = f.maybe("rlk").map(|r| RelinKey::decode(&r.bytes()?)).transpose()?;
    type Read<'a> = (Option<Contribution>, Cow<'a, [u8]>, Option<[u8; 128]>);
    fn read(v: Val<'_>) -> Result<Read<'_>> {
        let mut f = Fields::of(v)?;
        let (row, proved) = (f.take("row")?, f.take("proved")?);
        // Anybody may have written the row, so bytes that are none are no error
        let row = if row.is_null() { None } else { Contribution::decode(&row.bytes()?).ok() };
        let row = (row, f.take("content")?.bytes()?, if proved.is_null() { None } else { Some(proved.fixed()?) });
        f.done()?;
        Ok(row)
    }
    let rows = f.take("inputs")?.array()?.into_iter().map(read).collect::<Result<Vec<_>>>()?;
    let inputs: Vec<Input> = rows.iter().map(|(row, content, proved)| Input { row: row.as_ref(), content, proved: *proved }).collect();
    let (header, outputs) = circuit::eval(&job_ref, &job, &shape, &pk, rlk.as_ref(), &inputs)?;
    Ok(encode(&map(vec![("header", header.encode().into()), ("outputs", list(outputs.iter().map(|ct| ct.encode())))])))
}

/// One op: its input's bytes to its answer's. Refuses whatever the functions below would panic on.
pub fn call(op: u32, input: &[u8]) -> Result<Vec<u8>> {
    // The one input that is a record by itself
    if op == 11 {
        let (stdout, ct) = seal::seal_statement(input)?;
        return Ok(encode(&map(vec![("stdout", (&stdout).into()), ("ct", ct.encode().into())])));
    }
    let mut fields = Fields::of(decode(input)?)?;
    let f = &mut fields;
    let out = match op {
        1 => {
            let (sk, pk) = bgv::single_keygen(Set::from_name(&f.take("set")?.text()?)?, f.take("t")?.uint()?, &f.take("seed")?.fixed()?)?;
            encode(&map(vec![("sk", sk.encode().into()), ("pk", pk.encode().into())]))
        }
        2 => bgv::encrypt(&record(f, "pk")?, &record(f, "m")?, &f.take("seed")?.fixed()?)?.encode(),
        3 => {
            let (sk, ct): (SecretKey, Ciphertext) = (record(f, "sk")?, record(f, "ct")?);
            let allowed = f.maybe("allowed").map(|a| a.fixed().map(u128::from_be_bytes)).transpose()?;
            let (values, noise) = bgv::decrypt_single(&sk, &ct)?;
            if allowed.is_some_and(|a| noise > a) {
                return Err(HeError::Bound);
            }
            encode(&map(vec![("values", list(values)), ("noise", (&noise.to_be_bytes()).into())]))
        }
        4 | 5 => {
            let (a, b): (Ciphertext, Ciphertext) = (record(f, "a")?, record(f, "b")?);
            (if op == 4 { bgv::add(&a, &b) } else { bgv::sub(&a, &b) })?.encode()
        }
        6 | 8 => {
            let (a, p): (Ciphertext, Plaintext) = (record(f, "a")?, record(f, "p")?);
            (if op == 6 { bgv::add_plain(&a, &p) } else { bgv::mul_plain(&a, &p) })?.encode()
        }
        7 => bgv::mul_scalar(&record(f, "a")?, i32::try_from(f.take("k")?.int()?).map_err(|_| BAD)?)?.encode(),
        9 => bgv::mul(&record(f, "a")?, &record(f, "b")?, &record(f, "rlk")?)?.encode(),
        10 => bgv::mod_switch(&record(f, "a")?, f.take("drop")?.u8()?)?.encode(),
        12 => {
            let (eid, ek, coins, seeds) = (f.take("eid")?.fixed()?, f.take("ek")?.fixed()?, f.take("coins")?.fixed()?, seeds(f)?);
            encode(&ceremony::box_seal(&eid, f.take("from")?.u8()?, f.take("to")?.u8()?, &ek, &coins, &seeds)?.into())
        }
        13 | 14 => {
            let (eid, from, to) = (f.take("eid")?.fixed()?, f.take("from")?.u8()?, f.take("to")?.u8()?);
            let (bx, count) = (f.take("box")?.bytes()?, f.take("count")?.u32()? as usize);
            let seeds = if op == 13 {
                ceremony::box_open(&eid, from, to, &f.take("dk")?.fixed()?, &bx, count)?
            } else {
                ceremony::box_open_with_coins(&eid, from, to, &f.take("ek")?.fixed()?, &f.take("coins")?.fixed()?, &bx, count)?
            };
            encode(&list(&seeds))
        }
        15 => encode(&(&derive(f)?).into()),
        16 => encode(&pack(&bgv::bgv_part(&shape(f)?, &f.take("kid")?.fixed()?, &f.take("seed")?.fixed()?)?).into()),
        17 => {
            let shape = shape(f)?;
            bgv::bgv_public(&shape, &f.take("kid")?.fixed()?, &polys(f, shape.set, bgv::top_level(shape.set))?)?.encode()
        }
        18 => encode(&pack(&lkem::lk_part(&f.take("lid")?.fixed()?, &f.take("seed")?.fixed()?)).into()),
        19 => {
            let pk = lkem::lk_public(&f.take("lid")?.fixed()?, &polys(f, Set::L10, 1)?);
            public(&pk)
        }
        20 => {
            let pk = lkem::LkPublic::from_bytes(&f.take("lid")?.fixed()?, &f.take("b")?.bytes()?)?;
            let (ct, key) = lkem::lk_encaps(&pk, &f.take("m")?.fixed()?);
            encode(&map(vec![("ct", ct.encode().into()), ("K", (&key).into())]))
        }
        21 => {
            let (sk, pk) = lkem::lk_secret(&f.take("lid")?.fixed()?, &seeds(f)?);
            // Whatever does not open is void, and bytes that are no record of a ciphertext do not open
            let open = |ct: &Cow<[u8]>| LkemCt::decode(ct).ok().and_then(|ct| lkem::lk_decaps(&sk, &pk, &ct));
            let keys: Vec<Option<B32>> = bytes(f, "cts")?.iter().map(open).collect();
            maybe_keys(&keys)
        }
        22 => {
            let shape = shape(f)?;
            encode(&pack_residues(shape.set, &bgv::share(&shape, &record(f, "ct")?, &f.take("seed")?.fixed()?, &places(f)?)?).into())
        }
        23 => {
            let (ct, j): (Ciphertext, _) = (record(f, "ct")?, places(f)?);
            let shares = shares(f, ct.set, ct.level, j.len())?;
            encode(&list(bgv::combine(&ct, &j, &shares.iter().map(Vec::as_slice).collect::<Vec<_>>())?))
        }
        24 => encode(&rkg::rkg_round1(&f.take("kid")?.fixed()?, &f.take("seed")?.fixed()?).to_bytes().into()),
        25 => {
            let kid = f.take("kid")?.fixed()?;
            let parts = bytes(f, "parts")?.iter().map(|b| Rkg1::from_bytes(&kid, b)).collect::<Result<Vec<_>>>()?;
            encode(&rkg::rkg_sum1(&parts)?.to_bytes().into())
        }
        26 => {
            let kid = f.take("kid")?.fixed()?;
            let sum1 = Rkg1::from_bytes(&kid, &f.take("sum1")?.bytes()?)?;
            encode(&rkg::rkg_round2(&kid, &f.take("seed")?.fixed()?, &sum1)?.to_bytes().into())
        }
        27 => {
            let kid = f.take("kid")?.fixed()?;
            let sum1 = Rkg1::from_bytes(&kid, &f.take("sum1")?.bytes()?)?;
            let parts = bytes(f, "parts")?.iter().map(|b| Rkg2::from_bytes(&kid, b)).collect::<Result<Vec<_>>>()?;
            rkg::rkg_finish(&sum1, &parts)?.encode()
        }
        28 => eval(f)?,
        29 => {
            let (shape, header, at): (_, JobHeader, _) = (shape(f)?, record(f, "header")?, f.take("output")?.u32()? as usize);
            let output = header.outputs.get(at).ok_or(HeError::Job)?;
            let shares = shares(f, shape.set, output.level, output.j.len())?;
            encode(&list(output.combine(&shape, &shares.iter().map(Vec::as_slice).collect::<Vec<_>>())?))
        }
        30 => encode(&(&bgv::nu_max(&shape(f)?).0.to_be_bytes()).into()),
        31 => encode(&(&hash::h(&f.take("tag")?.text()?, &f.take("x")?.bytes()?)).into()),
        32 => {
            let (eid, domain, day, window_ms) = (f.take("eid")?.fixed()?, f.take("domain")?.fixed()?, f.take("day")?.uint()?, f.take("windowMs")?.u32()?);
            let seeds = read_ranked(f.take("seeds")?)?;
            // Leaves of 1 GiB at most: more would not fit beside their tree in 32 bits
            if seeds.len() as u64 * ceremony::windows_per_day(window_ms)? as u64 > 1 << 25 {
                return Err(HeError::Budget);
            }
            let leaves = lkem::day_leaves(&eid, &domain, window_ms, day, &seeds)?;
            encode(&leaves.as_flattened().into())
        }
        33 => {
            let (leaves, at) = (f.take("leaves")?.bytes()?, f.take("at")?.u32()? as usize);
            let (leaves, rest) = leaves.as_chunks::<32>();
            if !rest.is_empty() || at >= leaves.len() {
                return Err(BAD);
            }
            let (root, path) = ceremony::day_path(leaves, at);
            encode(&map(vec![("root", (&root).into()), ("path", list(&path))]))
        }
        34 => {
            let c = Committee::new(f.take("n")?.u8()?, f.take("f")?.u8()?)?;
            let (eid, domain, day) = (f.take("eid")?.fixed()?, f.take("domain")?.fixed()?, f.take("day")?.uint()?);
            let (window, window_ms) = (f.take("window")?.u32()?, f.take("windowMs")?.u32()?);
            let parts = f.take("parts")?.array()?.into_iter().map(|p| {
                let (part, proofs) = p.pair()?;
                Ok((part.bytes()?.into_owned(), proofs.array()?.into_iter().map(proof).collect::<Result<Vec<_>>>()?))
            });
            public(&lkem::window_public(&c, &eid, &domain, window_ms, day, window, &parts.collect::<Result<Vec<_>>>()?)?)
        }
        35 => {
            let next = lkem::LkPublic::from_bytes(&f.take("next")?.fixed()?, &f.take("b")?.bytes()?)?;
            encode(&lkem::lk_reseal(&f.take("seed")?.fixed()?, &f.take("lid")?.fixed()?, &next).into())
        }
        36 => {
            let (sk, pk) = lkem::lk_secret(&f.take("lid")?.fixed()?, &seeds(f)?);
            let open: Vec<Option<B32>> = bytes(f, "sealed")?.iter().map(|s| lkem::lk_reseal_open(&sk, &pk, s)).collect();
            maybe_keys(&open)
        }
        37 => {
            let b = record::<MatchShape>(f, "shape")?.bounds()?;
            let wide = |x: u128| Val::from(x.to_be_bytes().to_vec());
            encode(&map(vec![("x", wide(b.x)), ("room", wide(b.room)), ("flood", wide(b.flood))]))
        }
        38 => {
            let (shape, pk): (MatchShape, PublicKey) = (record(f, "shape")?, record(f, "pk")?);
            matching::ask(&pk, &shape, &ints(f, "q")?, &f.take("seed")?.fixed()?)?.encode()
        }
        39 => {
            let (shape, query): (MatchShape, MatchQuery) = (record(f, "shape")?, record(f, "query")?);
            let (items, asked, coins) = (ints(f, "items")?, uints(f, "asked")?, f.take("coins")?.fixed()?);
            encode(&list(matching::answer(&shape, &query, &items, &asked, &coins)?.iter().map(|a| a.encode())))
        }
        40 => {
            let (shape, sk): (MatchShape, SecretKey) = (record(f, "shape")?, record(f, "sk")?);
            let answers = bytes(f, "answers")?.iter().map(|a| MatchAnswer::decode(a)).collect::<Result<Vec<_>>>()?;
            let opened = matching::open(sk, &shape, &answers, &uints(f, "asked")?)?;
            encode(&list(opened.into_iter().map(|(score, noise)| map(vec![("score", score.into()), ("noise", noise.to_be_bytes().to_vec().into())]))))
        }
        41 => {
            let tally = f.take("tally")?;
            let tally = if tally.is_null() { None } else { Some(MatchTally::decode(&tally.bytes()?)?) };
            let (period, cap, count) = (f.take("period")?.uint()?, f.take("cap")?.u32()?, f.take("count")?.u32()?);
            matching::take(tally, period, cap, count)?.encode()
        }
        _ => return Err(BAD),
    };
    fields.done()?;
    Ok(out)
}

/// The boundary itself. Pointers are 32 bits, so it exists on wasm32 alone.
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod exports {
    use alloc::boxed::Box;
    use alloc::{vec, vec::Vec};
    use core::ptr;
    use std::sync::{Mutex, MutexGuard};

    static OUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

    fn out() -> MutexGuard<'static, Vec<u8>> {
        // A panic ends the module, so nobody finds the lock poisoned
        OUT.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Seeds and keys pass through these buffers. Written in a way that the compiler has to keep.
    fn wipe(b: &mut [u8]) {
        for b in b {
            // Safe: `b` is a valid reference
            unsafe { ptr::write_volatile(b, 0) }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn he_alloc(len: u32) -> u32 {
        Box::into_raw(vec![0u8; len as usize].into_boxed_slice()) as *mut u8 as u32
    }
    /// Gives back what `he_alloc` gave for the same `len`, wiped. To be called once for each.
    #[unsafe(no_mangle)]
    pub extern "C" fn he_free(ptr: u32, len: u32) {
        // Safe as long as the host keeps to the line above: this is the box that `he_alloc` let go of
        let mut b = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(ptr as *mut u8, len as usize)) };
        wipe(&mut b);
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn he_call(op: u32, in_ptr: u32, in_len: u32) -> i32 {
        // Safe as long as the host gives what `he_alloc` gave: nothing else writes there during the call, as the module has one thread
        let input = unsafe { core::slice::from_raw_parts(in_ptr as *const u8, in_len as usize) };
        let answer = super::call(op, input);
        let mut out = out();
        wipe(&mut out);
        let (bytes, code) = match answer {
            Ok(bytes) => (bytes, 0),
            Err(e) => (Vec::new(), e.code()),
        };
        *out = bytes;
        code
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn he_out_ptr() -> u32 {
        out().as_ptr() as u32
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn he_out_len() -> u32 {
        out().len() as u32
    }
}
