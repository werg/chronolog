//! A kernel of a topic below the root, with one condition of its own: only who has a seat. Its state is a record like the root's.
#![no_std]
use kit::bytes::Reader;
use kit::kernel::*;
use kit::nodes;

const SEATS: u32 = 7;

fn run(g: &Given) -> Step<Answer<'static>> {
    let (rights, topics) = nodes::record(&g.root)?;
    let (rights, topics) = (nodes::top(rights), nodes::top(topics));
    let (rights, topics) = (rights?, topics?);
    let mut name = [PERSON; 33];
    name[1..].copy_from_slice(g.person);
    let row = nodes::row(rights, WHO, &name);
    let topic = below(topics, g.own, g.entry.topic);
    let (row, topic) = (row?, topic?);
    let mut seated = false;
    if let Some(row) = row {
        let mut r = Reader::new(&row[1..]);
        for _ in 0..r.u8() {
            let (set, until) = (r.u32(), r.i64());
            seated |= set == SEATS && g.entry.at <= until;
        }
    }
    if !seated {
        return Err(End::No(Why::Condition));
    }
    let Some(topic) = topic else { return Err(End::No(Why::NoTopic)) };
    settle(g, &topic, 0, ask(hand_on(g, g.person, &topic)))
}

#[no_mangle]
pub extern "C" fn step(len: u32) -> u32 {
    end(run(&start(len)))
}
