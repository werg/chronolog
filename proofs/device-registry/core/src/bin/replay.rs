fn main() {
    let path = std::env::args().nth(1).expect("witness JSON path");
    let witness = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let statement = chronolog_device_registry_core::replay(&witness).unwrap();
    println!("{}", String::from_utf8(statement).unwrap());
}
