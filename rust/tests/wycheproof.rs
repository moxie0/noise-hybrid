//! Project Wycheproof's ECDH vectors, which are built around the edge cases
//! of curve arithmetic.
//!
//! Their public keys are SEC 1 points, and this protocol's are
//! x-coordinates, so each vector is used for the x-coordinate of its point.
//! The vectors about malformed encodings have no counterpart here.

use std::path::Path;

use noise_hybrid::crypto::{DiffieHellman, P384DiffieHellman, P521DiffieHellman};
use noise_hybrid::Error;
use serde_json::Value;

struct Case {
    description: String,
    point: Vec<u8>,
    private_key: Vec<u8>,
    shared: Vec<u8>,
    valid: bool,
    cannot_decompress: bool,
}

impl Case {
    /// A valid vector with an uncompressed point.
    fn is_agreement(&self, length: usize) -> bool {
        self.valid && self.point.len() == 1 + 2 * length && self.point[0] == 0x04
    }

    /// A compressed point that cannot be decompressed, for want of a point
    /// on the curve with its x-coordinate.
    fn is_off_curve(&self, length: usize) -> bool {
        self.cannot_decompress && self.point.len() == 1 + length
    }

    /// The x-coordinate follows the first byte of a point, compressed or
    /// not.
    fn x(&self, length: usize) -> &[u8] {
        &self.point[1..1 + length]
    }
}

fn read_cases(curve: &str, private_key_length: usize) -> Vec<Case> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/wycheproof")
        .join(format!("ecdh_{curve}_ecpoint_test.json"));
    let contents = std::fs::read_to_string(path).expect("vector file is readable");
    let document: Value = serde_json::from_str(&contents).expect("vector file is JSON");

    document["testGroups"]
        .as_array()
        .expect("test groups")
        .iter()
        .flat_map(|group| group["tests"].as_array().expect("tests").clone())
        .map(|each| Case {
            description: format!("tcId {}: {}", each["tcId"], each["comment"]),
            point: bytes(&each["public"]),
            private_key: scalar_of(&bytes(&each["private"]), private_key_length),
            shared: bytes(&each["shared"]),
            valid: each["result"] == "valid",
            cannot_decompress: each["flags"]
                .as_array()
                .expect("flags")
                .iter()
                .any(|flag| flag == "InvalidCompressedPublic"),
        })
        .collect()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex string")).expect("valid hex")
}

/// Wycheproof writes a private key as a number, with or without leading
/// zeros.
fn scalar_of(number: &[u8], length: usize) -> Vec<u8> {
    let digits: Vec<u8> = number.iter().copied().skip_while(|&b| b == 0).collect();
    let mut scalar = vec![0u8; length - digits.len()];
    scalar.extend(digits);

    scalar
}

fn check(curve: &str, diffie_hellman: &dyn DiffieHellman) {
    let length = diffie_hellman.public_key_length();
    let cases = read_cases(curve, diffie_hellman.private_key_length());
    let agreements: Vec<&Case> = cases.iter().filter(|c| c.is_agreement(length)).collect();
    let rejections: Vec<&Case> = cases.iter().filter(|c| c.is_off_curve(length)).collect();

    assert!(agreements.len() > 500);
    assert!(!rejections.is_empty());
    assert!(agreements.iter().filter(|each| each.shared[0] == 0).count() > 20);
    assert!(agreements.iter().any(|each| each.x(length)[0] == 0));

    for each in agreements {
        let secret = diffie_hellman
            .agree(&each.private_key, each.x(length))
            .unwrap_or_else(|_| panic!("{} was rejected", each.description));

        assert_eq!(secret, each.shared, "{}", each.description);
    }

    for each in rejections {
        assert!(
            matches!(
                diffie_hellman.agree(&each.private_key, each.x(length)),
                Err(Error::InvalidKey(_))
            ),
            "{} was accepted",
            each.description
        );
    }
}

#[test]
fn p384_passes_wycheproof() {
    check("secp384r1", &P384DiffieHellman);
}

#[test]
fn p521_passes_wycheproof() {
    check("secp521r1", &P521DiffieHellman);
}
