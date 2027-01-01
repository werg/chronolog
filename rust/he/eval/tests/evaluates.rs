//! Jobs from a store to a store. The circuits, and every kind of bad contribution whose proof holds, are tested in rust/he/tests/bgv_jobs.rs; here it is what lies between the
//! store and `eval`: which proofs count, which content, and what is refused and by whom.

use chronolog_he::bgv::{bgv_part, bgv_public, Ciphertext, KeyShape, Plaintext, PublicKey, T16};
use chronolog_he::ceremony::key_seed;
use chronolog_he::circuit::{eval, Input, Inputs, Job, JobHeader, JobOutput, Op, Operand, Source, MOST_INPUTS};
use chronolog_he::codec::{encode, Record, Scope, Val};
use chronolog_he::committee::Committee;
use chronolog_he::content::{content_name, content_root};
use chronolog_he::hash::h;
use chronolog_he::params::Set;
use chronolog_he::pred::Predicate;
use chronolog_he::records::{job_ref, Contribution, KeyRequest, SealInput};
use chronolog_he::seal::{context, seal_statement};
use chronolog_he_eval::content::{hash_in, keep, read};
use chronolog_he_eval::proof::SealProof;
use chronolog_he_eval::{answer, EvalRequest, Hash, Host, Stop};
use chronolog_run_statement::{hand_over, leaves, outcome, End, Field, OpenRun, PROCESS_RULES};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::BTreeMap;

const SEAL: &[u8] = b"the module of he-seal";
const PROOF: &[u8] = b"a true proof of ";

fn sha(parts: &[&[u8]]) -> Hash {
    Sha256::digest(parts.concat()).into()
}

/// The store of a runtime, and a checker that takes the proofs which begin with PROOF.
#[derive(Default)]
struct Store {
    nodes: BTreeMap<Hash, Vec<u8>>,
    checked: Cell<usize>,
}
impl Store {
    fn name(&mut self, bytes: &[u8]) -> String {
        keep(self, bytes).unwrap();
        content_name(bytes)
    }
    fn get(&self, name: &str) -> Vec<u8> {
        read(self, &hash_in(name).unwrap(), 1 << 22).unwrap().unwrap()
    }
}
impl Host for Store {
    fn node(&self, hash: &Hash) -> Result<Vec<u8>, Stop> {
        self.nodes.get(hash).cloned().ok_or(Stop("missing"))
    }
    fn keep(&mut self, bytes: &[u8], links: &[Hash]) -> Result<Hash, Stop> {
        // As `encodeCasNode` has it
        let links = Val::Array(links.iter().map(|l| l.into()).collect());
        let hash = sha(&[&[0, 0, 0, 16], b"chronolog/cas/v1", &[0], &encode(&Val::Array(vec![bytes.into(), links]))]);
        self.nodes.insert(hash, bytes.to_vec());
        Ok(hash)
    }
    fn sha256(&self, bytes: &[u8]) -> Hash {
        sha(&[bytes])
    }
    fn holds(&self, proof: &[u8], run: &Hash, module: &[u8]) -> Result<bool, Stop> {
        self.checked.set(self.checked.get() + 1);
        Ok(module == SEAL && proof == [PROOF, run].concat())
    }
}

/// A run as somebody shows it, and its proof.
struct Said {
    program: Hash,
    rules: Vec<u8>,
    place: Vec<u8>,
    outcome: [u8; 6],
    stdout: Vec<u8>,
    closed: Option<Field>,
}
impl Said {
    fn new(stdout: [u8; 128]) -> Self {
        Said { program: content_root(SEAL), rules: PROCESS_RULES.into(), place: vec![], outcome: outcome(End::Exit, 0, 0), stdout: stdout.to_vec(), closed: None }
    }
    fn proved(&self) -> Vec<u8> {
        let of = |field| match field {
            Field::Program => &self.program[..],
            Field::Rules => &self.rules[..],
            Field::Place => &self.place[..],
            Field::Outcome => &self.outcome[..],
            Field::Stdout => &self.stdout[..],
            _ => &[],
        };
        let open = |field| {
            let shown = matches!(field, Field::Program | Field::Rules | Field::Place | Field::Outcome | Field::Stdout) && Some(field) != self.closed;
            shown.then(|| of(field))
        };
        let salt = [8; 32];
        let run = hand_over(sha, &salt, &leaves(sha, &salt, of), open);
        let name = OpenRun::read(sha, &run).unwrap().names.run;
        SealProof { run, proof: [PROOF, &name].concat() }.encode()
    }
}

const VOTE: Predicate = Predicate::Choose { k: 3, w: 2, least: 0, most: 1 };

struct Key {
    request: KeyRequest,
    shape: KeyShape,
    pk: PublicKey,
}
fn key(nonce: u8) -> Key {
    let scope = Scope { domain: [1; 32], topic: "votes".into(), program: [2; 32] };
    let request = KeyRequest { eid: [3; 32], set: Set::B12, scope, nonce: [nonce; 32], dmax: 16, jobs: 1, life: 86_400_000, min_contributions: 1 };
    let subsets = Committee::new(4, 1).unwrap().subsets();
    let (kid, shape) = (request.kid(), request.shape(subsets).unwrap());
    let parts: Vec<_> = (0..subsets).map(|r| bgv_part(&shape, &kid, &key_seed(&h("seed", &r.to_le_bytes()), &kid)).unwrap()).collect();
    let pk = bgv_public(&shape, &kid, &parts).unwrap();
    Key { request, shape, pk }
}
fn path(last: u8) -> Vec<u8> {
    encode(&Val::Array(vec!["vote".into(), last.into()]))
}

/// One contribution: its row without the names, its ciphertext and what it proved.
struct Vote {
    row: Contribution,
    content: Vec<u8>,
    said: [u8; 128],
}
fn vote(k: &Key, who: u8, m: &[i32]) -> Vote {
    let ctx = context(&[1; 32], &[2; 32], &[who; 32]);
    let m = Plaintext::new(Set::B12, T16, m).unwrap();
    let input = SealInput { pk: k.pk.encode(), m: m.encode(), seed: [who; 32], pred: VOTE.encode(), ctx };
    let (said, ct) = seal_statement(&input.encode()).unwrap();
    Vote { row: Contribution { ctx, ctid: ct.id(), pred: VOTE, cas: String::new(), proof: String::new() }, content: ct.encode(), said }
}
impl Vote {
    /// The row that names this content and this proof.
    fn with(&self, store: &mut Store, content: &[u8], proof: &[u8]) -> Option<Vec<u8>> {
        Some(Contribution { cas: store.name(content), proof: store.name(proof), ..self.row.clone() }.encode())
    }
    fn honest(&self, store: &mut Store) -> Option<Vec<u8>> {
        self.with(store, &self.content, &Said::new(self.said).proved())
    }
}
fn tally(k: &Key, inputs: Inputs) -> Job {
    Job { kid: k.request.kid(), inputs, circuit: vec![Op::Sum { dst: 0 }], outputs: vec![JobOutput { of: Source::Register(0), j: vec![0, 1, 2] }] }
}
fn below() -> Inputs {
    Inputs::Prefix { prefix: encode(&Val::Array(vec!["vote".into()])), begins: None }
}
fn asks(store: &mut Store, k: &Key, job: &Job, rows: Vec<Option<Vec<u8>>>) -> EvalRequest {
    let rows = rows.into_iter().zip(0u8..).map(|(row, i)| (path(i), row)).collect();
    EvalRequest {
        topic: "votes".into(),
        path: path(99),
        job: job.encode(),
        request: k.request.encode(),
        n: 4,
        pk: store.name(&k.pk.encode()),
        rlk: None,
        rows,
    }
}
fn run(store: &mut Store, asked: &EvalRequest) -> Result<Option<String>, Stop> {
    let name = store.name(&asked.encode());
    answer(store, SEAL, &name)
}
/// The header, and the outputs, from the line that the program writes.
fn kept(store: &Store, line: &str) -> (JobHeader, Vec<Ciphertext>) {
    let mut names = line.split('"').filter(|t| t.starts_with("cas:")).map(|name| store.get(name));
    let header = JobHeader::decode(&names.next().unwrap()).unwrap();
    (header, names.map(|ct| Ciphertext::decode(&ct).unwrap()).collect())
}

#[test]
fn content_has_the_names_that_the_store_gives() {
    let mut store = Store::default();
    // One piece, two, 64, 65 of which the last is small, and two full nodes with one piece more
    for size in [0, 1, 65_536, 65_537, 64 << 16, (64 << 16) + 1, (128 << 16) + 70_000] {
        let bytes: Vec<u8> = (0..size as u32).map(|i| ((i * 7) ^ (i >> 11)) as u8).collect();
        let root = keep(&mut store, &bytes).unwrap();
        assert_eq!(root, content_root(&bytes), "{size}");
        assert!(read(&store, &root, size.max(1 << 16)).unwrap() == Some(bytes), "{size}");
        if size > 65_536 {
            assert_eq!(read(&store, &root, size - 1).unwrap(), None);
        }
    }
    // The same bytes in a node with a link, and a list of pieces that does not link them
    let odd = store.keep(b"bytes", &[[1; 32]]).unwrap();
    assert_eq!(read(&store, &odd, 1 << 20).unwrap(), None);
    let root = keep(&mut store, &vec![0; 70_000]).unwrap();
    let whole = store.nodes[&root].clone();
    let unlinked = store.keep(&whole, &[]).unwrap();
    // That is content as well: the bytes of the list itself
    assert_eq!(read(&store, &unlinked, 1 << 20).unwrap(), Some(whole));
    assert_eq!(read(&store, &[9; 32], 1 << 20), Err(Stop("missing")));
}

#[test]
fn a_tally_has_what_eval_gives() {
    let (mut store, k) = (Store::default(), key(4));
    let votes = [vote(&k, 0, &[2]), vote(&k, 1, &[0, 2]), vote(&k, 2, &[0, 2])];
    let rows: Vec<_> = votes.iter().map(|v| v.honest(&mut store)).collect();
    let job = tally(&k, below());
    let asked = asks(&mut store, &k, &job, rows.clone());
    let line = run(&mut store, &asked).unwrap().unwrap();
    let decoded: Vec<_> = rows.iter().map(|r| Contribution::decode(r.as_ref().unwrap()).unwrap()).collect();
    let inputs: Vec<_> = votes.iter().zip(&decoded).map(|(v, row)| Input { row: Some(row), content: &v.content, proved: Some(v.said) }).collect();
    let (header, outputs) = eval(&job_ref("votes", &path(99), &job.encode()), &job, &k.shape, &k.pk, None, &inputs).unwrap();
    assert!(kept(&store, &line) == (header.clone(), outputs.clone()));
    assert_eq!(line, format!("{{\"header\":\"{}\",\"outputs\":[\"{}\"]}}\n", content_name(&header.encode()), content_name(&outputs[0].encode())));
    assert_eq!((header.inputs, header.included), (3, 3));
    assert!(run(&mut store, &asked).unwrap().unwrap() == line, "two runs differ");
    // The request has one spelling
    assert!(EvalRequest::decode(&asked.encode()).unwrap() == asked);
    let with_rlk = EvalRequest { rlk: Some(content_name(b"")), ..asked };
    assert!(EvalRequest::decode(&with_rlk.encode()).unwrap() == with_rlk);
}

#[test]
fn only_a_true_proof_of_this_very_statement_counts() {
    let (mut store, k) = (Store::default(), key(4));
    let (good, other) = (vote(&k, 0, &[2]), vote(&k, 1, &[0, 2]));
    let said = || Said::new(good.said);
    let mut changed = good.said;
    changed[127] ^= 1;
    let untrue = {
        let mut p = SealProof::decode(&said().proved()).unwrap();
        *p.proof.last_mut().unwrap() ^= 1;
        p
    };
    // Each is a proof that the checker takes, of something else
    let wrong = [
        Said { program: content_root(b"another module"), ..said() }.proved(),
        Said { rules: b"other rules".to_vec(), ..said() }.proved(),
        Said { place: b"another place".to_vec(), ..said() }.proved(),
        Said { outcome: outcome(End::Exit, 1, 0), ..said() }.proved(),
        Said { outcome: outcome(End::Trapped, 0, 0), ..said() }.proved(),
        Said { stdout: [&good.said[..], &[0]].concat(), ..said() }.proved(),
        Said { stdout: vec![], ..said() }.proved(),
        Said::new(changed).proved(),
        Said::new(other.said).proved(),
        Said { closed: Some(Field::Program), ..said() }.proved(),
        Said { closed: Some(Field::Rules), ..said() }.proved(),
        Said { closed: Some(Field::Place), ..said() }.proved(),
        Said { closed: Some(Field::Outcome), ..said() }.proved(),
        Said { closed: Some(Field::Stdout), ..said() }.proved(),
        // And what is no proof at all
        vec![],
        b"nothing".to_vec(),
        [&said().proved()[..], &[0]].concat(),
    ];
    let count = wrong.len() as u32;
    let mut rows: Vec<_> = wrong.iter().map(|p| good.with(&mut store, &good.content, p)).collect();
    // None of these is worth a check
    let job = tally(&k, below());
    let asked = asks(&mut store, &k, &job, rows.clone());
    assert_eq!(run(&mut store, &asked), Ok(None), "nothing to add up");
    assert_eq!(store.checked.get(), 0);

    rows.push(good.with(&mut store, &good.content, &untrue.encode()));
    // Another ciphertext than the row names, one that is cut off, and a row that says nothing
    rows.push(good.with(&mut store, &other.content, &said().proved()));
    rows.push(good.with(&mut store, &good.content[..good.content.len() - 1], &said().proved()));
    rows.push(Some(b"no contribution".to_vec()));
    rows.push(good.honest(&mut store));
    let asked = asks(&mut store, &k, &job, rows);
    let line = run(&mut store, &asked).unwrap().unwrap();
    let (header, _) = kept(&store, &line);
    assert_eq!((header.inputs, header.included), (count + 5, 1));
    assert_eq!(header.bits.iter().map(|b| b.count_ones()).sum::<u32>(), 1);
    assert_eq!(store.checked.get(), 4);
}

#[test]
fn what_is_missing_stops_the_run_and_what_is_wrong_refuses_the_job() {
    let (mut store, k) = (Store::default(), key(4));
    let v = vote(&k, 0, &[2]);
    let row = v.honest(&mut store);
    let job = tally(&k, below());
    let asked = asks(&mut store, &k, &job, vec![row.clone()]);
    assert!(run(&mut store, &asked).unwrap().is_some());

    // Asked wrongly
    let wrong: [fn(&mut EvalRequest); 7] = [
        |a| a.n = 5,
        |a| a.n = 7,
        |a| a.request = b"none".to_vec(),
        |a| a.request = key(5).request.encode(),
        |a| a.pk = "cas:sha256-00".into(),
        |a| a.rows.push(a.rows[0].clone()),
        |a| a.rows[0].0 = encode(&Val::Array(vec!["other".into(), 0u8.into()])),
    ];
    for (i, change) in wrong.into_iter().enumerate() {
        let mut a = asked.clone();
        change(&mut a);
        assert!(run(&mut store, &a).is_err(), "{i}");
    }
    // The key is another's, and its request with it
    let mut stranger = asks(&mut store, &key(5), &job, vec![row.clone()]);
    assert!(run(&mut store, &stranger).is_err());
    stranger.pk = asked.pk.clone();
    assert!(run(&mut store, &stranger).is_err());

    // A list may name a row that is not there. Below a prefix there is none without one
    let list = tally(&k, Inputs::List(vec![path(0), path(1)]));
    let some = asks(&mut store, &k, &list, vec![row.clone(), None]);
    let line = run(&mut store, &some).unwrap().unwrap();
    assert_eq!(kept(&store, &line).0.bits, [1]);
    let none = asks(&mut store, &k, &job, vec![row.clone(), None]);
    assert!(run(&mut store, &none).is_err());
    let short = asks(&mut store, &k, &list, vec![row.clone()]);
    assert!(run(&mut store, &short).is_err());

    // The job's own fault: it is none, it has no inputs or too many, or its plaintext is none
    let refused = |store: &mut Store, asked: &EvalRequest| assert_eq!(run(store, asked), Ok(None));
    refused(&mut store, &EvalRequest { job: b"none".to_vec(), ..asked.clone() });
    refused(&mut store, &EvalRequest { rows: vec![], ..asked.clone() });
    let many = (0..=MOST_INPUTS).map(|i| (encode(&Val::Array(vec!["vote".into(), i.into()])), Some(vec![]))).collect();
    refused(&mut store, &EvalRequest { rows: many, ..asked.clone() });
    let times = |plain: &[u8]| {
        let op = Op::Pmul { dst: 0, a: 0, plain: Operand::Content(content_name(plain)) };
        Job { circuit: vec![Op::Sum { dst: 0 }, op], ..tally(&k, below()) }
    };
    let plain = Plaintext::new(Set::B12, T16, &[3]).unwrap().encode();
    for (bytes, good) in [(&b"no plaintext"[..], false), (&plain, true)] {
        let asked = asks(&mut store, &k, &times(bytes), vec![row.clone()]);
        // Until it is there nobody knows
        assert_eq!(run(&mut store, &asked), Err(Stop("missing")));
        store.name(bytes);
        assert_eq!(run(&mut store, &asked).unwrap().is_some(), good);
    }
    // Neither does anybody without a ciphertext or its proof
    for name in [Contribution::decode(row.as_ref().unwrap()).unwrap().cas, Contribution::decode(row.as_ref().unwrap()).unwrap().proof] {
        let node = store.nodes.remove(&hash_in(&name).unwrap()).unwrap();
        assert_eq!(run(&mut store, &asked), Err(Stop("missing")));
        store.nodes.insert(hash_in(&name).unwrap(), node);
    }
    assert!(run(&mut store, &asked).unwrap().is_some());
}
