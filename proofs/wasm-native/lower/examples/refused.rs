//! `refused <module.wasm..>`: what of each module has no proof yet, as the lowering says it. A line for each: the file, what stands in the way, how often it is there.
//! `rules`: the reference refuses the module too. `whole`: no run of it has a proof. `line`: no run that comes there. `op`: every instruction of that kind, by its number, also behind another one that is refused.

use std::collections::BTreeMap;

use chronolog_wasm_compiler::{TargetArch, frontend::compile_module, ir::Op};
use chronolog_wasm_lower::{Role, unit};

fn main() {
    for path in std::env::args().skip(1) {
        let bytes = std::fs::read(&path).expect("a file");
        let module = match compile_module(&bytes, 1 << 32, false, TargetArch::PortableIr) {
            Ok(module) => module,
            Err(why) => {
                println!("{path}\trules\t{why:?}\t1");
                continue;
            }
        };
        let mut all: BTreeMap<(&str, String), u64> = Default::default();
        for op in module.funcs.iter().flat_map(|f| &f.ops) {
            let text = format!("{op:?}");
            let name = text.split([' ', '(']).next().unwrap_or("");
            let more = match op {
                Op::FloatUn { op, .. } => format!(" {op:?}"),
                Op::FloatBin { op, .. } => format!(" {op:?}"),
                Op::Conv { op, .. } => format!(" {op:?}"),
                Op::SimdLoad { sub, .. }
                | Op::SimdLoadLane { sub, .. }
                | Op::SimdStoreLane { sub, .. }
                | Op::SimdSplat { sub, .. }
                | Op::SimdExtractLane { sub, .. }
                | Op::SimdReplaceLane { sub, .. }
                | Op::SimdToI32 { sub, .. }
                | Op::SimdShift { sub, .. }
                | Op::SimdUnary { sub, .. }
                | Op::SimdBinary { sub, .. } => format!(" {sub:#04x}"),
                _ => String::new(),
            };
            let wanted = [
                "Simd",
                "Table",
                "Float",
                "Ref",
                "ConstRef",
                "ConstV128",
                "Conv",
            ];
            if wanted.iter().any(|w| name.starts_with(w)) {
                *all.entry(("op", format!("{name}{more}"))).or_default() += 1;
            }
        }
        if module.tables.len() > 1 {
            all.insert(
                ("op", "more than one table".into()),
                module.tables.len() as u64,
            );
        }
        *all.entry(("size", "functions".into())).or_default() += module.funcs.len() as u64;
        match unit(&module, Role::Guest) {
            Ok(unit) => {
                all.insert(("size", "lines".into()), unit.lines.len() as u64);
                for (_, why) in unit.missing {
                    *all.entry(("line", why)).or_default() += 1;
                }
            }
            Err(why) => *all.entry(("whole", why)).or_default() += 1,
        }
        for ((kind, what), n) in all {
            println!("{path}\t{kind}\t{what}\t{n}");
        }
    }
}
