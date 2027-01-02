use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;
use std::rc::Rc;

use chronolog_wasi_proof_core::cas::{blob_dag_hash, hex};
use chronolog_wasi_proof_core::dylink::MAX_MODULE_SIZE;
use chronolog_wasi_proof_core::host::{Instance, Process, Shared, Stop, Turn, SIGXCPU};
use chronolog_wasi_proof_core::job::{CoreHost, Engine, Facts, HostDispatch, Job, Next, Running, Turning};
use chronolog_wasi_proof_core::json::Json;
use chronolog_wasi_proof_core::memory::{Far, Mem};
use chronolog_wasi_proof_core::saved::{Reader, Writer};
use chronolog_wasi_proof_core::schedule::ProcessEnd;
use chronolog_wasi_proof_core::statement::{sha256, Header, ModuleIdentity};
use chronolog_wasi_proof_core::{conclude, request, root_process, setup, End};

// The device's side. A program is named by its place among the executables, -1 being the job's own, and a running one by a handle of the device's choosing.
#[link(wasm_import_module = "device")]
extern "C" {
    /// What the job has to know of a program: bit 0, it can't stop where it is; bit 1, its segments fit; bit 2, it has a start function; from bit 32 on, one more than the length of the table it would share with libraries. Negative: the module is refused.
    fn program(exe: i32) -> i64;
    /// A new instance of it. Negative: it trapped while it was set up.
    fn instantiate(exe: i32) -> i32;
    /// A copy of a stopped instance: its memory, globals and frames.
    fn copy(live: i32) -> i32;
    fn mem_len(live: i32) -> u32;
    fn mem_read(live: i32, at: u32, to: *mut u8, length: u32);
    fn mem_write(live: i32, at: u32, from: *const u8, length: u32);
    fn fuel(live: i32) -> i64;
    fn set_fuel(live: i32, value: i64);
    fn set_turn_end(live: i32, fuel: i64);
    /// The answer of the call that the instance stopped in, once it is made again. The writes of it are done before.
    fn answer(live: i32, value: u32);
    /// The instance that the saved state has at this place among its programs, made again from what the device kept of it.
    fn restore(place: u32, exe: i32) -> i32;
    /// Whether the instance can have another thread now. 1: it can. 0: not now. Negative: its program cannot stop.
    fn threads(live: i32) -> i32;
    /// Another thread of the instance, `tid`: it begins at `wasi_thread_start(tid, arg)`, with the globals as they are now.
    fn begin_thread(live: i32, tid: u32, arg: u32);
}

/// A program that the device runs.
struct Live {
    handle: i32,
}

impl Far for Live {
    fn len(&self) -> usize {
        // SAFETY: the device's own functions
        unsafe { mem_len(self.handle) as usize }
    }
    fn read(&self, at: usize, into: &mut [u8]) {
        // SAFETY: `into` is as long as is said
        unsafe { mem_read(self.handle, at as u32, into.as_mut_ptr(), into.len() as u32) }
    }
    fn write(&mut self, at: usize, from: &[u8]) {
        // SAFETY: the same
        unsafe { mem_write(self.handle, at as u32, from.as_ptr(), from.len() as u32) }
    }
}

impl Instance for Live {
    fn memory(&mut self) -> Mem<'_> {
        Mem::Far(self)
    }
    fn fuel(&mut self) -> i64 {
        // SAFETY: the device's own function
        unsafe { fuel(self.handle) }
    }
    fn set_fuel(&mut self, value: i64) {
        // SAFETY: the same
        unsafe { set_fuel(self.handle, value) }
    }
    fn set_turn_end(&mut self, fuel: i64) {
        // SAFETY: the same
        unsafe { set_turn_end(self.handle, fuel) }
    }
    fn stays(&mut self) -> bool {
        false
    }
    fn has_threads(&mut self) -> Result<bool, Stop> {
        // SAFETY: the device's own function
        match unsafe { threads(self.handle) } {
            said @ 0.. => Ok(said != 0),
            _ => Err(Stop::Unsupported(String::from("wasi_ext.thread_start of a program that cannot stop"))),
        }
    }
    fn start_thread(&mut self, tid: u32, arg: u32) {
        // SAFETY: the device's own function
        unsafe { begin_thread(self.handle, tid, arg) }
    }
    fn call_depth(&mut self) -> Result<u64, Stop> {
        Err(Stop::Unsupported(String::from("chronolog_proc.spawn on a device")))
    }
}

impl Running for Live {
    fn answer_pending(&mut self, value: u32, writes: &[(usize, &[u8])]) {
        for (at, bytes) in writes {
            self.write(*at, bytes);
        }
        // SAFETY: the device's own function
        unsafe { answer(self.handle, value) }
    }
}

#[derive(Clone, Copy)]
struct Program {
    exe: i32,
    facts: Facts,
}

fn about(exe: i32) -> Result<Program, Stop> {
    // SAFETY: the device's own function
    let said = unsafe { program(exe) };
    if said < 0 {
        return Err(Stop::ModuleRejected);
    }
    let table = (said >> 32) as u32;
    let facts = Facts { whole: said & 1 != 0, segments_fit: said & 2 != 0, begins: said & 4 != 0, linker_table: table.checked_sub(1) };
    Ok(Program { exe, facts })
}

struct Device;

impl Engine for Device {
    type Program = Program;
    type Live = Live;
    const CUTS: bool = true;
    fn child(&self, _: &Shared, exe: usize) -> Result<Program, Stop> {
        about(exe as i32)
    }
    fn facts(program: &Program) -> Facts {
        program.facts
    }
    fn instantiate(&self, program: Program) -> Result<Live, Stop> {
        // SAFETY: the device's own function
        let handle = unsafe { instantiate(program.exe) };
        if handle < 0 {
            return Err(Stop::Trapped);
        }
        Ok(Live { handle })
    }
    fn copy(&self, live: &Live) -> Live {
        // SAFETY: the device's own function
        Live { handle: unsafe { copy(live.handle) } }
    }
    fn spawn(_: &Rc<Self>, _: &mut Shared, _: usize, _: Process, _: Option<usize>) -> Result<ProcessEnd, Stop> {
        Err(Stop::Unsupported(String::from("chronolog_proc.spawn on a device")))
    }
}

/// A job under way.
struct Under {
    job: Job<Device>,
    turning: Option<Turning<Device>>,
    /// What the program's last call stopped it with.
    stop: Option<Stop>,
    header: Header,
    id: ModuleIdentity,
    /// Where the output of the job's first process goes.
    sink: Option<usize>,
    /// How the job ended.
    ended: Option<Result<ProcessEnd, Stop>>,
}

#[derive(Default)]
struct State {
    under: Option<Under>,
    /// Of the state saved last: the instances that have begun, in its order.
    live: Vec<i32>,
    /// What the last function has to say: an error, the job's output, or a call's answer.
    said: Vec<u8>,
    value: u32,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn state<R>(with: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|state| with(&mut state.borrow_mut()))
}

/// # Safety
/// `at..at + length` was given by `alloc` and filled.
unsafe fn text<'a>(at: *const u8, length: usize) -> &'a str {
    std::str::from_utf8(std::slice::from_raw_parts(at, length)).expect("UTF-8")
}

#[no_mangle]
pub extern "C" fn alloc(length: usize) -> *mut u8 {
    let mut room = Vec::<u8>::with_capacity(length.max(1));
    let at = room.as_mut_ptr();
    std::mem::forget(room);
    at
}

/// # Safety
/// `at` was given by `alloc` with this `length`.
#[no_mangle]
pub unsafe extern "C" fn free(at: *mut u8, length: usize) {
    drop(Vec::from_raw_parts(at, 0, length.max(1)));
}

#[no_mangle]
pub extern "C" fn said() -> *const u8 {
    state(|s| s.said.as_ptr())
}

#[no_mangle]
pub extern "C" fn said_length() -> usize {
    state(|s| s.said.len())
}

#[no_mangle]
pub extern "C" fn value() -> u32 {
    state(|s| s.value)
}

fn failed(s: &mut State, why: String) -> i32 {
    s.said = why.into_bytes();
    s.under = None;
    -1
}

/// Starts the job that a request says (`chronolog-wasi-proof-input/v4`). 0: it is under way, or ended already.
///
/// # Safety
/// The text was given by `alloc`.
#[no_mangle]
pub unsafe extern "C" fn start(at: *const u8, length: usize) -> i32 {
    let request = text(at, length);
    state(|s| match begin(request) {
        Ok(under) => {
            s.under = Some(under);
            0
        }
        Err(why) => failed(s, why),
    })
}

const NO_PROGRAM: Program = Program { exe: -1, facts: Facts { whole: false, segments_fit: false, begins: false, linker_table: None } };

fn begin(request: &str) -> Result<Under, String> {
    let (inv, module) = request::read(request, Path::new(""))?;
    let id = ModuleIdentity { module: blob_dag_hash(&module) };
    let (header, mut sh, launch, stdin) = setup(inv)?;
    let first = root_process(&mut sh, launch, stdin);
    let sink = first.sink;
    let (job, ended) = match about(-1) {
        Ok(program) => (Job::new(Rc::new(Device), sh, program, first, None), None),
        Err(stop) => (Job::new(Rc::new(Device), sh, NO_PROGRAM, first, None), Some(Err(stop))),
    };
    Ok(Under { job, turning: None, stop: None, header, id, sink: Some(sink), ended })
}

/// A step begins: once the job has used `fuel` more, `next` answers -2 and the state can be saved.
#[no_mangle]
pub extern "C" fn step(fuel: u64) {
    state(|s| {
        let sh = &mut s.under.as_mut().expect("a job").job.sh;
        sh.quantum_floor = Some(sh.remaining().saturating_sub(fuel) as i64);
        sh.slice_stopped = false;
    })
}

/// The job's state, between two turns. `said` is it: its length, itself, and each content that it names, with its length. `live`
/// lists the instances whose programs the device has to keep beside it, in its order.
#[no_mangle]
pub extern "C" fn save() {
    state(|s| {
        let under = s.under.as_ref().expect("a job");
        assert!(under.turning.is_none(), "a turn is under way");
        let mut w = Writer::default();
        let live = &mut s.live;
        live.clear();
        under.job.save(&mut w, &mut |program, _| live.push(program.handle));
        let mut all = (w.bytes.len() as u64).to_le_bytes().to_vec();
        all.append(&mut w.bytes);
        for content in w.blobs.values() {
            all.extend_from_slice(&(content.len() as u64).to_le_bytes());
            all.extend_from_slice(content);
        }
        s.said = all;
    })
}

#[no_mangle]
pub extern "C" fn live() -> *const i32 {
    state(|s| s.live.as_ptr())
}

#[no_mangle]
pub extern "C" fn live_length() -> usize {
    state(|s| s.live.len())
}

/// The content that a saved state holds beside itself, by its hash.
type Blobs = BTreeMap<[u8; 32], Rc<Vec<u8>>>;

fn parts(mut all: &[u8]) -> Option<(&[u8], Blobs)> {
    fn sized<'a>(all: &mut &'a [u8]) -> Option<&'a [u8]> {
        let (length, rest) = all.split_first_chunk::<8>()?;
        let (part, rest) = rest.split_at_checked(u64::from_le_bytes(*length).try_into().ok()?)?;
        *all = rest;
        Some(part)
    }
    let saved = sized(&mut all)?;
    let mut blobs = BTreeMap::new();
    while !all.is_empty() {
        let content = sized(&mut all)?;
        blobs.insert(sha256(&[content]), Rc::new(content.to_vec()));
    }
    Some((saved, blobs))
}

/// Goes on with the job that a request says, from what `save` said of it. 0: it is under way again.
///
/// # Safety
/// Both were given by `alloc` and filled.
#[no_mangle]
pub unsafe extern "C" fn load(at: *const u8, length: usize, from: *const u8, from_length: usize) -> i32 {
    let (request, all) = (text(at, length), std::slice::from_raw_parts(from, from_length));
    state(|s| {
        let under = match begin(request) {
            Ok(under) => under,
            Err(why) => return failed(s, why),
        };
        let Under { job, header, id, sink, .. } = under;
        let Some((saved, blobs)) = parts(all) else { return failed(s, String::from("not a saved job")) };
        let sh = job.sh;
        let nodes = sh.vfs.packages.nodes.clone();
        let mut r = Reader { bytes: saved, nodes: &nodes, blobs: &blobs };
        let first = about(-1).unwrap_or(NO_PROGRAM);
        let mut place = 0;
        let job = Job::load(Rc::new(Device), sh, first, &mut r, &mut |exe, _, _| {
            // SAFETY: the device's own function
            let handle = unsafe { restore(place, exe.map_or(-1, |exe| exe as i32)) };
            place += 1;
            (handle >= 0).then_some(Live { handle })
        });
        match job {
            Some(job) if r.bytes.is_empty() => {
                s.under = Some(Under { job, turning: None, stop: None, header, id, sink, ended: None });
                0
            }
            _ => failed(s, String::from("not a saved job")),
        }
    })
}

/// Whose turn it is: the handle of the instance to run, -1 if the job has ended, or -2 if the step has. `value` says its process, and `thread` which of its threads.
#[no_mangle]
pub extern "C" fn next() -> i32 {
    state(|s| {
        let under = s.under.as_mut().expect("a job");
        if under.ended.is_some() {
            return -1;
        }
        if under.job.sh.slice_stopped {
            return -2;
        }
        match under.job.next() {
            Ok(Next::Run(mut turning)) => {
                s.value = turning.pid;
                let handle = turning.live().handle;
                under.turning = Some(turning);
                handle
            }
            Ok(Next::Done(end)) => {
                under.ended = Some(Ok(end));
                -1
            }
            Err(stop) => {
                under.ended = Some(Err(stop));
                -1
            }
        }
    })
}

/// The thread of the process whose turn it is, which the device runs: each has globals and frames of its own.
#[no_mangle]
pub extern "C" fn thread() -> u32 {
    state(|s| s.under.as_ref().expect("a job").job.sh.schedule.thread().unwrap_or(0))
}

/// What `call` came to: the program goes on with `value`, ...
const ANSWERED: i32 = 0;
/// ... stops and makes the call again when it goes on, ...
const AGAIN: i32 = 1;
/// ... stops, and goes on with 0, ...
const AFTER: i32 = 2;
/// ... stops until `answer` says what it gets, ...
const WAITS: i32 = 3;
/// ... has ended another program, and goes on with what `stopped` has `answer` say, ...
const KILLED: i32 = 4;
/// ... or is over.
const OVER: i32 = 5;

/// A call of the program whose turn it is. `arguments` are its values as 64 bits each.
///
/// # Safety
/// The names and arguments were given by `alloc`.
#[no_mangle]
pub unsafe extern "C" fn call(module: *const u8, module_length: usize, field: *const u8, field_length: usize, arguments: *const u64, count: usize) -> i32 {
    let (module, field) = (text(module, module_length), text(field, field_length));
    let arguments = std::slice::from_raw_parts(arguments, count);
    state(|s| {
        let under = s.under.as_mut().expect("a job");
        let turning = under.turning.as_mut().expect("a turn");
        let (mut host, live): (CoreHost<'_, Device>, &mut Live) = under.job.host(turning);
        match host.call(live, module, field, arguments) {
            Ok(value) => {
                s.value = value;
                ANSWERED
            }
            Err(Stop::Turn(how)) => {
                let tag = match *how {
                    Turn::Again => AGAIN,
                    Turn::After => AFTER,
                    Turn::Killed => KILLED,
                    _ => WAITS,
                };
                under.stop = Some(Stop::Turn(how));
                tag
            }
            Err(stop) => {
                under.stop = Some(stop);
                OVER
            }
        }
    })
}

// What a device's linker asks of the job, while the program whose turn it is waits in one of the linker's calls. The device
// keeps the linker and its libraries: what they read and cost goes through here, in the order of the reference.

/// Has the running program's host: the program has asked the linker for something.
fn linking<R>(with: impl FnOnce(&mut CoreHost<'_, Device>, &mut Live) -> R) -> R {
    state(|s| {
        let under = s.under.as_mut().expect("a job");
        let turning = under.turning.as_mut().expect("a turn");
        let (mut host, live) = under.job.host(turning);
        *host.linker.1 = true;
        with(&mut host, live)
    })
}

/// Keeps what ends the program, for `stopped`.
fn over(stop: Stop) -> i32 {
    state(|s| s.under.as_mut().expect("a job").stop = Some(stop));
    OVER
}

fn say(bytes: Vec<u8>) {
    state(|s| s.said = bytes);
}

/// A call of the linker that moves `bytes`. 0, or `OVER`.
#[no_mangle]
pub extern "C" fn link_charge(bytes: u64) -> i32 {
    match linking(|host, live| host.sh.charge_host(live, bytes)) {
        Ok(()) => 0,
        Err(stop) => over(stop),
    }
}

/// The library at a path, which the run is then said to have read. 0: `said` is it. 1: nothing is there. 2: `said` is why it
/// cannot be taken. Or `OVER`.
///
/// # Safety
/// The path was given by `alloc` and filled.
#[no_mangle]
pub unsafe extern "C" fn link_read(at: *const u8, length: usize) -> i32 {
    let path = text(at, length);
    let file = linking(|host, live| Ok(match host.sh.read_dl_file(live, path, MAX_MODULE_SIZE)? {
        Ok(Some(file)) => Ok(Some(file.whole()?)),
        Ok(None) => Ok(None),
        Err(why) => Err(why),
    }));
    match file {
        Ok(Ok(Some(bytes))) => {
            say(bytes);
            0
        }
        Ok(Ok(None)) => 1,
        Ok(Err(why)) => {
            say(why.into_bytes());
            2
        }
        Err(stop) => over(stop),
    }
}

/// The working directory. 0: `said` is it. 1: it was removed.
#[no_mangle]
pub extern "C" fn link_cwd() -> i32 {
    match linking(|host, _| host.proc.cwd(host.sh).map(String::from)) {
        Some(path) => {
            say(path.into_bytes());
            0
        }
        None => 1,
    }
}

/// The directories of `LD_LIBRARY_PATH`, as the variable has them. `said` is it.
#[no_mangle]
pub extern "C" fn link_path() {
    let paths = linking(|host, _| String::from(host.proc.env_var("LD_LIBRARY_PATH").unwrap_or_default()));
    say(paths.into_bytes());
}

/// Whether the turn of the program is over, at a place where it can stop.
#[no_mangle]
pub extern "C" fn turn_over() -> i32 {
    state(|s| {
        let under = s.under.as_mut().expect("a job");
        let turning = under.turning.as_mut().expect("a turn");
        let (mut host, live) = under.job.host(turning);
        i32::from(host.turn_over(live))
    })
}

/// The program has stopped: `how` it did, 0 it returned, 1 it trapped, 2 by its last call, 3 its turn was over, 4 it has nothing to begin with, 5 one of
/// several threads returned from its function. 1: its turn goes on.
#[no_mangle]
pub extern "C" fn stopped(how: i32, depth: u32, grow_refused: i32) -> i32 {
    state(|s| {
        let under = s.under.as_mut().expect("a job");
        let mut turning = under.turning.take().expect("a turn");
        let ran = match how {
            0 => Err(End::Returned),
            1 => Err(End::Trap { depth: depth.into(), grow_refused: grow_refused != 0 }),
            2 => match under.stop.take().expect("a call that stopped it") {
                Stop::Turn(how) => Ok(Some(*how)),
                stop => Err(End::Stopped(stop)),
            },
            3 => Ok(Some(Turn::After)),
            5 => Ok(Some(Turn::Ended)),
            _ => Err(End::Rejected),
        };
        if under.job.goes_on(&mut turning, &ran) {
            under.turning = Some(turning);
            return 1;
        }
        if let Err(stop) = under.job.leave(turning, ran) {
            under.ended = Some(Err(stop));
        }
        0
    })
}

/// Says the job's run: its name and output, or why there is none. 0: it has one.
#[no_mangle]
pub extern "C" fn finish() -> i32 {
    state(|s| {
        let under = s.under.take().expect("a job");
        let Under { job, header, id, sink, ended, .. } = under;
        let mut sh = job.sh;
        let result = ended.expect("an ended job").and_then(|end| match end.signal {
            None => Ok(end.exit_code),
            Some(signal) if signal == SIGXCPU => Err(Stop::FuelLimit),
            Some(signal) => {
                sh.root_signal = Some(signal);
                Ok(128 + signal)
            }
        });
        match conclude(&header, &id, &mut sh, sink, result) {
            Ok(finished) => {
                let said = Json::Object(vec![
                    (String::from("run"), Json::Str(hex(&finished.stated.names.run))),
                    // One per field of the statement: they say in which of them two runs differ
                    (String::from("leaves"), Json::Array(finished.stated.leaves.iter().map(|leaf| Json::Str(hex(leaf))).collect())),
                    (String::from("output"), Json::Str(finished.output())),
                    (String::from("reads"), Json::Str(finished.reads())),
                ]);
                s.said = said.canonical_string().into_bytes();
                0
            }
            Err(why) => failed(s, why),
        }
    })
}
