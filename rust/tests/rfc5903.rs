//! The known answer tests RFC 6090 names for ECDH, which are the test
//! vectors of RFC 5903.

mod support;

use noise_hybrid::crypto::{DiffieHellman, P384DiffieHellman, P521DiffieHellman};
use serde_json::Value;
use support::{bytes, read_vectors, ScriptedRandom};

fn diffie_hellman_of(vector: &Value) -> &'static dyn DiffieHellman {
    match vector["curve"].as_str().unwrap() {
        "P384" => &P384DiffieHellman,
        "P521" => &P521DiffieHellman,
        curve => panic!("unknown curve {curve}"),
    }
}

#[test]
fn reproduces_known_answers() {
    let vectors = read_vectors("rfc5903.json");
    assert_eq!(vectors.len(), 2);

    for vector in &vectors {
        let diffie_hellman = diffie_hellman_of(vector);
        let mut initiator_random = ScriptedRandom::new(&[bytes(&vector["initiator_private"])]);
        let mut responder_random = ScriptedRandom::new(&[bytes(&vector["responder_private"])]);
        let initiator = diffie_hellman.generate_key_pair(&mut initiator_random);
        let responder = diffie_hellman.generate_key_pair(&mut responder_random);
        let shared_secret = bytes(&vector["shared_secret"]);

        assert_eq!(initiator.public_key, bytes(&vector["initiator_public"]));
        assert_eq!(responder.public_key, bytes(&vector["responder_public"]));
        assert_eq!(
            diffie_hellman
                .agree(&initiator.private_key, &responder.public_key)
                .unwrap(),
            shared_secret
        );
        assert_eq!(
            diffie_hellman
                .agree(&responder.private_key, &initiator.public_key)
                .unwrap(),
            shared_secret
        );
    }
}
