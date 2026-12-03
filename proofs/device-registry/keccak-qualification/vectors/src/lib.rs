use serde::{Deserialize, Serialize};
use shake::{ExtendableOutput, Shake, Update, XofReader};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Vector {
    pub strength: u16,
    pub input_length: usize,
    pub expected_hex: String,
}

fn check<const RATE: usize>(vector: &Vector) -> usize {
    assert!(vector.input_length <= 1024);
    assert_eq!(vector.expected_hex.len(), 544 * 2);
    let input: Vec<u8> = (0..vector.input_length)
        .map(|index| ((17 + index * 29) % 256) as u8)
        .collect();
    let expected: Vec<u8> = vector.expected_hex.as_bytes().chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    for mode in 0..3 {
        let mut hasher = Shake::<RATE>::default();
        let mut offset = 0;
        while offset < input.len() {
            let count = match mode {
                0 => input.len(),
                1 => 1,
                _ => [RATE - 1, RATE, RATE + 1][offset % 3],
            };
            let end = (offset + count).min(input.len());
            hasher.update(&input[offset..end]);
            offset = end;
        }
        let mut cloned = vec![0; expected.len()];
        hasher.clone().finalize_xof().read(&mut cloned);
        assert_eq!(cloned, expected, "cloned SHAKE result");
        let mut reader = hasher.finalize_xof();
        let mut output = vec![0; expected.len()];
        offset = 0;
        while offset < output.len() {
            let count = match mode {
                0 => output.len(),
                1 => 1,
                _ => [1, RATE - 1, RATE + 1][offset % 3],
            };
            let end = (offset + count).min(output.len());
            reader.read(&mut output[offset..end]);
            offset = end;
        }
        assert_eq!(output, expected, "incremental SHAKE result");
    }
    6
}

pub fn run(vectors: &[Vector]) -> usize {
    assert_eq!(vectors.len(), 24);
    vectors.iter().map(|vector| match vector.strength {
        128 => check::<168>(vector),
        256 => check::<136>(vector),
        _ => panic!("unsupported SHAKE strength"),
    }).sum()
}

#[cfg(test)]
mod tests {
    #[test]
    fn software_shake_matches_reference_vectors() {
        let vectors: Vec<super::Vector> = serde_json::from_str(include_str!("../../vectors.json")).unwrap();
        assert_eq!(super::run(&vectors), 144);
    }
}
