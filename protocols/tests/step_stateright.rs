//! Bounded host/ABI exploration over the actual production StepMachine and raft-rs core.
//! One committed application input; disk write, ACK, crash, stale ACK and recovery interleave.
//! Existing multi-node production-core models separately cover agreement and Byzantine locks.
use chronolog_consensus_cores::bft_wire::WireDurable;
use chronolog_consensus_cores::raft::DurableRaftState;
use chronolog_consensus_cores::step::{Profile, StepMachine, delta};
use protobuf::Message as _;
use raft::eraftpb::HardState;
use serde_json::{Value, json};
use stateright::{Checker, Model, Property};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct State {
    trace: Vec<String>,
    disk: String,
    output: String,
    steps: u8,
    wrote: bool,
    acknowledged: bool,
    crashed: bool,
}
fn replay(trace: &[String]) -> (StepMachine, Value) {
    let mut machine = StepMachine::new(Profile::RaftCft);
    let mut output = Value::Null;
    for input in trace {
        output = machine.step(serde_json::from_str(input).unwrap());
    }
    (machine, output)
}
fn record(state: &mut State, input: Value) {
    state.trace.push(input.to_string());
    state.output = replay(&state.trace).1.to_string();
}
fn initial() -> State {
    let disk = serde_json::to_value(DurableRaftState::default()).unwrap();
    let mut state = State {
        trace: vec![],
        disk: disk.to_string(),
        output: String::new(),
        steps: 0,
        wrote: false,
        acknowledged: false,
        crashed: false,
    };
    record(
        &mut state,
        json!({"id":1,"method":"recover","params":{"node":1,"members":[1],"durable":disk}}),
    );
    record(&mut state, json!({"id":2,"method":"campaign","params":{}}));
    record(&mut state, json!({"id":3,"method":"persist","params":{}}));
    let output: Value = serde_json::from_str(&state.output).unwrap();
    let patch: delta::Delta = serde_json::from_value(output["persist"]["delta"].clone()).unwrap();
    let next = delta::apply(&disk, &patch).unwrap();
    state.disk = next.to_string();
    record(
        &mut state,
        json!({"id":3,"effect":output["effect"],"persisted":{"revision":next["revision"],"ok":true}}),
    );
    record(
        &mut state,
        json!({"id":4,"method":"propose","params":{"value":[71]}}),
    );
    record(&mut state, json!({"id":5,"method":"persist","params":{}}));
    assert!(
        serde_json::from_str::<Value>(&state.output)
            .unwrap()
            .get("persist")
            .is_some()
    );
    state
}
#[derive(Clone, Debug, PartialEq)]
enum Action {
    Disk,
    Ack,
    BadAck,
    Crash,
}
struct ModelHost {
    ack_before_disk: bool,
}
impl Model for ModelHost {
    type State = State;
    type Action = Action;
    fn init_states(&self) -> Vec<State> {
        vec![initial()]
    }
    fn actions(&self, s: &State, out: &mut Vec<Action>) {
        if s.steps >= 4 {
            return;
        }
        let output: Value = serde_json::from_str(&s.output).unwrap();
        if output.get("persist").is_some() {
            if !s.wrote {
                out.push(Action::Disk);
            }
            if s.wrote || self.ack_before_disk {
                out.push(Action::Ack);
            }
            out.push(Action::BadAck);
        }
        if !s.crashed {
            out.push(Action::Crash);
        }
    }
    fn next_state(&self, s: &State, action: Action) -> Option<State> {
        let mut next = s.clone();
        next.steps += 1;
        let output: Value = serde_json::from_str(&s.output).unwrap();
        match action {
            Action::Disk => {
                let before: Value = serde_json::from_str(&s.disk).unwrap();
                let patch: delta::Delta =
                    serde_json::from_value(output["persist"]["delta"].clone()).unwrap();
                next.disk = delta::apply(&before, &patch).unwrap().to_string();
                next.wrote = true;
            }
            Action::Ack => {
                record(
                    &mut next,
                    json!({"id":output["id"],"effect":output["effect"],"persisted":{"revision":output["persist"]["revision"],"ok":true}}),
                );
                next.acknowledged = true;
            }
            Action::BadAck => {
                record(
                    &mut next,
                    json!({"id":output["id"],"effect":output["effect"].as_u64().unwrap()+1,"persisted":{"revision":output["persist"]["revision"],"ok":true}}),
                );
            }
            Action::Crash => {
                let durable: Value = serde_json::from_str(&s.disk).unwrap();
                next.trace.clear();
                record(
                    &mut next,
                    json!({"id":1,"method":"recover","params":{"node":1,"members":[1],"durable":durable}}),
                );
                record(&mut next, json!({"id":2,"method":"persist","params":{}}));
                next.crashed = true;
                next.wrote = false;
            }
        }
        Some(next)
    }
    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "dependent output has actual durable commit",
                |_: &Self, s: &State| {
                    let disk: DurableRaftState = serde_json::from_str(&s.disk).unwrap();
                    let commit = HardState::parse_from_bytes(&disk.hard_state)
                        .unwrap()
                        .commit;
                    let output: Value = serde_json::from_str(&s.output).unwrap();
                    output["result"]["execute"]
                        .as_array()
                        .is_none_or(|entries| {
                            entries
                                .iter()
                                .all(|entry| entry["index"].as_u64().unwrap() <= commit)
                        })
                },
            ),
            Property::sometimes(
                "real application input reaches execution after ACK",
                |_: &Self, s: &State| {
                    let output: Value = serde_json::from_str(&s.output).unwrap();
                    s.acknowledged
                        && output["result"]["execute"]
                            .as_array()
                            .is_some_and(|entries| {
                                entries.iter().any(|entry| entry["value"] == json!([71]))
                            })
                },
            ),
        ]
    }
}
#[test]
fn production_step_effects_survive_disk_ack_crash_interleavings() {
    let checker = ModelHost {
        ack_before_disk: false,
    }
    .checker()
    .threads(1)
    .spawn_bfs()
    .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 10);
    println!(
        "Step ABI: {} states, depth {}",
        checker.unique_state_count(),
        checker.max_depth()
    );
}
#[test]
#[should_panic(expected = "dependent output has actual durable commit")]
fn mutation_ack_without_durability_is_refuted_by_actual_core_output() {
    ModelHost {
        ack_before_disk: true,
    }
    .checker()
    .threads(1)
    .spawn_bfs()
    .join()
    .assert_properties();
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BftStepState {
    trace: Vec<String>,
    disk: String,
    output: String,
    steps: u8,
    wrote: bool,
    acknowledged: bool,
    crashed: bool,
}
fn replay_bft(trace: &[String]) -> (StepMachine, Value) {
    let mut machine = StepMachine::new(Profile::TendermintBft);
    let mut output = Value::Null;
    for input in trace {
        output = machine.step(serde_json::from_str(input).unwrap());
    }
    (machine, output)
}
fn record_bft(state: &mut BftStepState, input: Value) {
    state.trace.push(input.to_string());
    state.output = replay_bft(&state.trace).1.to_string();
}
fn initial_bft() -> BftStepState {
    let disk = serde_json::to_value(WireDurable::default()).unwrap();
    let mut state = BftStepState {
        trace: vec![],
        disk: disk.to_string(),
        output: String::new(),
        steps: 0,
        wrote: false,
        acknowledged: false,
        crashed: false,
    };
    record_bft(
        &mut state,
        json!({"id":1,"method":"recover","params":{"node":1,"members":[1,2,3,4],"durable":disk}}),
    );
    record_bft(&mut state, json!({"id":2,"method":"start","params":{}}));
    let out: Value = serde_json::from_str(&state.output).unwrap();
    if out.get("persist").is_some() {
        let patch: delta::Delta = serde_json::from_value(out["persist"]["delta"].clone()).unwrap();
        let next = delta::apply(&disk, &patch).unwrap();
        state.disk = next.to_string();
        record_bft(
            &mut state,
            json!({"id":out["id"],"effect":out["effect"],"persisted":{"revision":next["revision"],"ok":true}}),
        );
    }
    record_bft(
        &mut state,
        json!({"id":3,"method":"propose","params":{"round":0,"value":{"id":"11".repeat(32),"proposal":"22".repeat(32),"revision":"33".repeat(32),"predecessor":null,"purpose":{"kind":"application"}}}}),
    );
    // Single-node Malachite proposes and validates/persists before emitting decision/outbox effects.
    for _ in 0..8 {
        let out: Value = serde_json::from_str(&state.output).unwrap();
        if out.get("persist").is_some() {
            break;
        }
        if out.get("validate").is_some() {
            record_bft(
                &mut state,
                json!({"id":out["id"],"effect":out["effect"],"validated":{"kind":"valid"}}),
            );
            continue;
        }
        if out.get("authenticate").is_some() {
            record_bft(
                &mut state,
                json!({"id":out["id"],"effect":out["effect"],"authenticated":{"kind":"valid"}}),
            );
            continue;
        }
        break;
    }
    assert!(
        serde_json::from_str::<Value>(&state.output)
            .unwrap()
            .get("persist")
            .is_some(),
        "expected BFT StepMachine to suspend on persist effect, got {}",
        state.output
    );
    state
}
struct BftModelHost {
    ack_before_disk: bool,
}
impl Model for BftModelHost {
    type State = BftStepState;
    type Action = Action;
    fn init_states(&self) -> Vec<BftStepState> {
        vec![initial_bft()]
    }
    fn actions(&self, s: &BftStepState, out: &mut Vec<Action>) {
        if s.steps >= 4 {
            return;
        }
        let output: Value = serde_json::from_str(&s.output).unwrap();
        if output.get("persist").is_some() {
            if !s.wrote {
                out.push(Action::Disk);
            }
            if s.wrote || self.ack_before_disk {
                out.push(Action::Ack);
            }
            out.push(Action::BadAck);
        }
        if !s.crashed {
            out.push(Action::Crash);
        }
    }
    fn next_state(&self, s: &BftStepState, action: Action) -> Option<BftStepState> {
        let mut next = s.clone();
        next.steps += 1;
        let output: Value = serde_json::from_str(&s.output).unwrap();
        match action {
            Action::Disk => {
                let before: Value = serde_json::from_str(&s.disk).unwrap();
                let patch: delta::Delta =
                    serde_json::from_value(output["persist"]["delta"].clone()).unwrap();
                next.disk = delta::apply(&before, &patch).unwrap().to_string();
                next.wrote = true;
            }
            Action::Ack => {
                record_bft(
                    &mut next,
                    json!({"id":output["id"],"effect":output["effect"],"persisted":{"revision":output["persist"]["revision"],"ok":true}}),
                );
                next.acknowledged = true;
            }
            Action::BadAck => {
                record_bft(
                    &mut next,
                    json!({"id":output["id"],"effect":output["effect"].as_u64().unwrap()+1,"persisted":{"revision":output["persist"]["revision"],"ok":true}}),
                );
            }
            Action::Crash => {
                let durable: Value = serde_json::from_str(&s.disk).unwrap();
                next.trace.clear();
                record_bft(
                    &mut next,
                    json!({"id":1,"method":"recover","params":{"node":1,"members":[1,2,3,4],"durable":durable}}),
                );
                next.crashed = true;
                next.wrote = false;
            }
        }
        Some(next)
    }
    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "BFT output never advances past durable revision on disk",
                |_: &Self, s: &BftStepState| {
                    let disk: WireDurable = serde_json::from_str(&s.disk).unwrap();
                    let persisted_effects = disk.effect_offset + disk.effects.len() as u64;
                    let output: Value = serde_json::from_str(&s.output).unwrap();
                    output["result"]["effects"]
                        .as_array()
                        .is_none_or(|effects| {
                            effects
                                .iter()
                                .all(|e| e["sequence"].as_u64().unwrap_or(0) <= persisted_effects)
                        })
                },
            ),
            Property::sometimes(
                "BFT step machine advances after durable persist ACK",
                |_: &Self, s: &BftStepState| {
                    let disk: WireDurable = serde_json::from_str(&s.disk).unwrap();
                    let output: Value = serde_json::from_str(&s.output).unwrap();
                    s.acknowledged
                        && disk.revision >= 2
                        && output["result"]["effects"]
                            .as_array()
                            .is_some_and(|effects| !effects.is_empty())
                },
            ),
        ]
    }
}
#[test]
fn bft_production_step_effects_survive_disk_ack_crash_interleavings() {
    let checker = BftModelHost {
        ack_before_disk: false,
    }
    .checker()
    .threads(1)
    .spawn_bfs()
    .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() >= 8);
    println!(
        "BFT Step ABI: {} states, depth {}",
        checker.unique_state_count(),
        checker.max_depth()
    );
}
#[test]
#[should_panic(expected = "BFT output never advances past durable revision on disk")]
fn bft_mutation_ack_without_durability_is_refuted() {
    BftModelHost {
        ack_before_disk: true,
    }
    .checker()
    .threads(1)
    .spawn_bfs()
    .join()
    .assert_properties();
}
