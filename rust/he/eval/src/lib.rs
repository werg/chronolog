//! `he-eval` (docs/HOMOMORPHIC.md §10.2): which contributions of a job count, what its circuit gives of them, and what is to be decrypted.
//!
//! ```text
//! he-eval <request> <names>
//! ```
//!
//! Both are names of content. `request` is an `EvalRequest`. `names` is a node without bytes that links all content which the request names: a run may
//! read only what its arguments name, and what that links. On standard output comes one line of JSON, `{"header":"cas:…","outputs":["cas:…",…]}`: the `JobHeader`
//! and the output ciphertexts, which the run keeps in the store.
//!
//! It exits with 0; with 1 and no output if the job is refused, which is the same for everybody (`HeRefuse`); and with 2 if it was asked wrongly, **which says nothing of the
//! job**. Content that is not there stops the run from outside, and it runs again once that has come.

pub mod content;
pub mod proof;

use chronolog_he::bgv::{PublicKey, RelinKey, T16};
use chronolog_he::circuit::{eval, Input, Inputs, Job, MOST_INPUTS};
use chronolog_he::codec::{ascending, map, Fields, Record, Val};
use chronolog_he::committee::Committee;
use chronolog_he::content::content_root;
use chronolog_he::records::{job_ref, path_below, Contribution, KeyRequest};
use chronolog_he::seal::statement;
use chronolog_he::HeError;
use content::{hash_in, keep, name_of, read};
use proof::{proves, Seal};

pub type Hash = [u8; 32];

/// Why there is no answer. It is no fault of the job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop(pub &'static str);

/// What the runtime does for a program.
pub trait Host {
    /// The bytes of a node. Stops if the run was not told of it.
    fn node(&self, hash: &Hash) -> Result<Vec<u8>, Stop>;
    fn keep(&mut self, bytes: &[u8], links: &[Hash]) -> Result<Hash, Stop>;
    fn sha256(&self, bytes: &[u8]) -> Hash;
    /// Whether the pinned checker takes this proof of the run with this name, of this module.
    fn holds(&self, proof: &[u8], run: &Hash, module: &[u8]) -> Result<bool, Stop>;
}

/// The most bytes of a request, for 16,384 inputs, and of anything else that is read: a relinearisation key has 1.9 MB, a proof 2 MiB and its run.
const MOST_REQUEST: usize = 1 << 25;
const MOST_CONTENT: usize = 1 << 22;

/// What a run is about: a row of the scoped program's state with the job, and all that the job goes by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalRequest {
    /// Where the job's row stands, and its bytes: together the `jobRef`.
    pub topic: String,
    pub path: Vec<u8>,
    pub job: Vec<u8>,
    /// The bytes of the key's `KeyRequest`, and how many seats its epoch has.
    pub request: Vec<u8>,
    pub n: u8,
    /// The names that the key's row has (`cas` and `rlk`, §12.3).
    pub pk: String,
    pub rlk: Option<String>,
    /// For each input in the job's order its path, and the bytes of the row there, or none.
    pub rows: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}
impl Record for EvalRequest {
    fn to_val(&self) -> Val<'_> {
        let rows = self.rows.iter().map(|(path, row)| Val::Array(vec![path.as_slice().into(), row.as_ref().map_or(Val::Null, |r| r.as_slice().into())]));
        let mut all = vec![
            ("v", 1u8.into()),
            ("topic", self.topic.as_str().into()),
            ("path", self.path.as_slice().into()),
            ("job", self.job.as_slice().into()),
            ("request", self.request.as_slice().into()),
            ("n", self.n.into()),
            ("pk", self.pk.as_str().into()),
            ("rows", Val::Array(rows.collect())),
        ];
        if let Some(rlk) = &self.rlk {
            all.push(("rlk", rlk.as_str().into()));
        }
        map(all)
    }
    fn from_val(v: Val<'_>) -> Result<Self, HeError> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let rows = f.take("rows")?.array()?.into_iter().map(|row| {
            let (path, row) = row.pair()?;
            Ok((path.bytes()?.into_owned(), if row.is_null() { None } else { Some(row.bytes()?.into_owned()) }))
        });
        let all = EvalRequest {
            rows: rows.collect::<Result<_, HeError>>()?,
            topic: f.take("topic")?.text()?,
            path: f.take("path")?.bytes()?.into_owned(),
            job: f.take("job")?.bytes()?.into_owned(),
            request: f.take("request")?.bytes()?.into_owned(),
            n: f.take("n")?.u8()?,
            pk: f.take("pk")?.text()?,
            rlk: f.maybe("rlk").map(Val::text).transpose()?,
        };
        f.done()?;
        Ok(all)
    }
}

/// Whether the rows are what the job names, as far as they say it themselves: that none is missing below a prefix only the state shows.
fn named_by(job: &Job, rows: &[(Vec<u8>, Option<Vec<u8>>)]) -> Result<bool, HeError> {
    match &job.inputs {
        Inputs::List(list) => Ok(list.iter().eq(rows.iter().map(|r| &r.0))),
        Inputs::Prefix { prefix, begins } => {
            ascending(rows.iter().map(|r| &r.0))?;
            for (path, row) in rows {
                if row.is_none() || !path_below(prefix, begins.as_ref(), path)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
    }
}

/// Of every input what `eval` takes, apart from what it borrows.
struct Taken {
    row: Option<Contribution>,
    content: Vec<u8>,
    proved: Option<[u8; 128]>,
}

/// Standard output, or None if the job is refused. `seal`: the module of `he-seal`.
pub fn answer(host: &mut impl Host, seal: &[u8], request: &str) -> Result<Option<String>, Stop> {
    let named = |name: &str| hash_in(name).ok_or(Stop("a name of content that is none"));

    let asked = read(host, &named(request)?, MOST_REQUEST)?.and_then(|b| EvalRequest::decode(&b).ok()).ok_or(Stop("no request"))?;
    let key = KeyRequest::decode(&asked.request).map_err(|_| Stop("no KeyRequest"))?;
    let committee = Committee::new(asked.n, asked.n.saturating_sub(1) / 3).map_err(|_| Stop("no committee has so many seats"))?;
    let shape = key.shape(committee.subsets()).map_err(|_| Stop("no key is like this"))?;
    let pk = PublicKey::decode(&read(host, &named(&asked.pk)?, MOST_CONTENT)?.ok_or(Stop("no public key"))?).map_err(|_| Stop("no public key"))?;
    if *pk.kid() != key.kid() || (pk.set(), pk.t(), pk.s()) != (key.set, T16, committee.subsets()) {
        return Err(Stop("the public key is not of this request"));
    }
    let rlk = match &asked.rlk {
        Some(name) => Some(RelinKey::decode(&read(host, &named(name)?, MOST_CONTENT)?.ok_or(Stop("no relinearisation key"))?).map_err(|_| Stop("no relinearisation key"))?),
        None => None,
    };
    if rlk.as_ref().is_some_and(|r| r.kid() != pk.kid()) {
        return Err(Stop("the relinearisation key is not of this request"));
    }

    // From here on what is wrong is the job's fault, but for content that the run was not told of
    let Ok(mut job) = Job::decode(&asked.job) else { return Ok(None) };
    if job.kid != *pk.kid() {
        return Err(Stop("the job names another key"));
    }
    if !named_by(&job, &asked.rows).unwrap_or(false) {
        return Err(Stop("the rows are not those that the job names"));
    }
    // Before anything is read for them
    if !(1..=MOST_INPUTS as usize).contains(&asked.rows.len()) {
        return Ok(None);
    }
    let mut stop = None;
    let fetched = job.resolve(|name| match named(name).and_then(|hash| read(host, &hash, MOST_CONTENT)) {
        Ok(bytes) => bytes,
        Err(why) => {
            stop = Some(why);
            None
        }
    });
    if let Some(why) = stop {
        return Err(why);
    }
    // What is no content, or no plaintext, will never be one
    if fetched != Ok(true) {
        return Ok(None);
    }

    let (seal, pkid) = (Seal { module: seal, root: content_root(seal) }, pk.id());
    let taken = asked.rows.iter().map(|(_, row)| {
        let Some(row) = row.as_ref().and_then(|r| Contribution::decode(r).ok()) else { return Ok(Taken { row: None, content: vec![], proved: None }) };
        let content = read(host, &named(&row.cas)?, MOST_CONTENT)?.unwrap_or_default();
        // It is dropped once it is checked: thousands of them would fill the memory
        let proof = read(host, &named(&row.proof)?, MOST_CONTENT)?.unwrap_or_default();
        let said = statement(&pkid, &row.ctid, &row.pred.id(), &row.ctx);
        let proved = proves(host, &seal, &proof, &said)?.then_some(said);
        Ok(Taken { row: Some(row), content, proved })
    });
    let taken = taken.collect::<Result<Vec<_>, Stop>>()?;
    let inputs: Vec<Input> = taken.iter().map(|t| Input { row: t.row.as_ref(), content: &t.content, proved: t.proved }).collect();
    let Ok((header, outputs)) = eval(&job_ref(&asked.topic, &asked.path, &asked.job), &job, &shape, &pk, rlk.as_ref(), &inputs) else { return Ok(None) };

    let header = name_of(&keep(host, &header.encode())?);
    let outputs = outputs.iter().map(|ct| Ok(format!("\"{}\"", name_of(&keep(host, &ct.encode())?)))).collect::<Result<Vec<_>, Stop>>()?;
    Ok(Some(format!("{{\"header\":\"{header}\",\"outputs\":[{}]}}\n", outputs.join(","))))
}
