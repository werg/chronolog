//! A topic's own program, as small as one can be: it adds a number to one of its accounts. Its state is one map.
//! Input: account (4), number (8, signed), then anything. Result: what the account has now.
#![no_std]
use kit::bytes::Reader;
use kit::kernel::*;
use kit::{mode, nodes, ROOTS};

static mut NOW: [u8; 8] = [0; 8];

fn run(g: &Given) -> Step<Answer<'static>> {
    let mut r = Reader::new(g.entry.input);
    let (account, n) = (r.take(4), r.i64());
    let top = nodes::top(&g.root)?;
    let (Some(row), steps) = nodes::row_and_steps(top, 1, account)? else { return Err(End::No(Why::NoTopic)) };
    let now = (i64::from_le_bytes(row.try_into().unwrap()).wrapping_add(n)).to_le_bytes();
    unsafe { NOW = now };
    nodes::wrote(steps, 8);
    let root = if mode(ROOTS) {
        let Some(top) = nodes::replace(top, &mut [nodes::Change { place: nodes::place_of(1, account), value: Some(&now) }])? else { return Err(End::No(Why::NoTopic)) };
        *nodes::digest(top)
    } else {
        g.root
    };
    #[allow(static_mut_refs)]
    Ok(Answer { yes: true, why: 0, facts: 0, fuel: 0, root, messages: 0, sent: &[], result: unsafe { &NOW } })
}

#[no_mangle]
pub extern "C" fn step(len: u32) -> u32 {
    end(run(&start(len)))
}
