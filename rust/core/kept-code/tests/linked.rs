//! The linker and the term of a file against those that a law's owner uses: `linked.json` is what `wasm/answers/linked.ts` of Chronolog Rattle prints.
use chronolog_kept_code::{file_term, link::link};
use chronolog_run_axioms::json::{parse, Json};

fn bytes(it: Option<&Json>) -> Option<Vec<u8>> {
    let hex = it?.as_str()?;
    Some((0..hex.len()).step_by(2).map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap()).collect())
}

#[test]
fn it_links_and_names_as_the_law_does() {
    let all = parse(include_str!("linked.json")).unwrap();
    let (Some(Json::Array(shells)), Some(Json::Array(cases))) = (all.get("shells"), all.get("cases")) else { panic!("other cases") };
    let mut made = 0;
    for case in cases {
        let shell = bytes(Some(&shells[case.get("shell").unwrap().as_int().unwrap() as usize]));
        let (program, linked) = (bytes(case.get("program")).unwrap(), link(&bytes(case.get("program")).unwrap(), shell.as_deref()));
        assert_eq!(linked.as_ref().ok(), bytes(case.get("linked")).as_ref(), "{:?} {linked:?}", case.get("name"));
        made += usize::from(linked.is_ok());
        for n in 0..program.len() {
            assert!(link(&program[..n], shell.as_deref()).is_err(), "the first {n} bytes");
        }
    }
    assert_eq!((made, cases.len()), (10, 39));
    let term = all.get("term").unwrap();
    assert_eq!(Some(file_term(&bytes(term.get("of")).unwrap()).as_str()), term.get("is").unwrap().as_str());
    assert_eq!(file_term(&[]), "\"std.List.Defs.[]\"");
    assert_eq!(file_term(&[0, 0]), "\"std.List.Defs.◌∷◌\" (record {0 = \\nat 2; 1 = \\nat 0}) \"std.List.Defs.[]\"");
}
