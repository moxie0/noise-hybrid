mod support;

use noise_hybrid::crypto::{KeyEncapsulation, MlKem1024KeyEncapsulation, MlKem768KeyEncapsulation};
use noise_hybrid::{
    Action, CipherSuite, Error, HandshakePattern, HandshakeState, NoiseProtocol, Role, SystemRandom,
};
use support::PAYLOAD;

/// The seed that ends an encapsulation key, after its coefficients.
const SEED_LENGTH: usize = 32;
const TAG_LENGTH: usize = 16;

struct ParameterSet {
    kem: &'static dyn KeyEncapsulation,
    name: &'static str,
    public_key_length: usize,
    private_key_length: usize,
    ciphertext_length: usize,
}

const PARAMETER_SETS: [ParameterSet; 2] = [
    ParameterSet {
        kem: &MlKem768KeyEncapsulation,
        name: "MLKEM768",
        public_key_length: 1184,
        private_key_length: 2400,
        ciphertext_length: 1088,
    },
    ParameterSet {
        kem: &MlKem1024KeyEncapsulation,
        name: "MLKEM1024",
        public_key_length: 1568,
        private_key_length: 3168,
        ciphertext_length: 1568,
    },
];

/// Each Diffie-Hellman function's name and the length of its public keys.
const DIFFIE_HELLMANS: [(&str, usize); 3] = [("448", 56), ("P384", 48), ("P521", 66)];

fn public_key_of(parameters: &ParameterSet) -> Vec<u8> {
    parameters
        .kem
        .generate_key_pair(&mut SystemRandom)
        .public_key
}

#[test]
fn has_the_name_and_lengths_of_its_parameter_set() {
    for parameters in &PARAMETER_SETS {
        let kem = parameters.kem;
        let key_pair = kem.generate_key_pair(&mut SystemRandom);

        assert_eq!(kem.name(), parameters.name);
        assert_eq!(kem.public_key_length(), parameters.public_key_length);
        assert_eq!(kem.private_key_length(), parameters.private_key_length);
        assert_eq!(kem.ciphertext_length(), parameters.ciphertext_length);
        assert_eq!(key_pair.public_key.len(), parameters.public_key_length);
        assert_eq!(key_pair.private_key.len(), parameters.private_key_length);
    }
}

#[test]
fn agrees_on_a_shared_secret() {
    for parameters in &PARAMETER_SETS {
        let kem = parameters.kem;
        let key_pair = kem.generate_key_pair(&mut SystemRandom);
        let encapsulation = kem
            .encapsulate(&key_pair.public_key, &mut SystemRandom)
            .unwrap();

        assert_eq!(encapsulation.ciphertext.len(), parameters.ciphertext_length);
        assert_eq!(encapsulation.shared_secret.len(), 32);
        assert_eq!(
            kem.decapsulate(&key_pair.private_key, &encapsulation.ciphertext)
                .unwrap(),
            encapsulation.shared_secret
        );
    }
}

#[test]
fn rejects_values_of_the_wrong_length() {
    for parameters in &PARAMETER_SETS {
        let kem = parameters.kem;
        let key_pair = kem.generate_key_pair(&mut SystemRandom);
        let ciphertext = kem
            .encapsulate(&key_pair.public_key, &mut SystemRandom)
            .unwrap()
            .ciphertext;

        assert!(matches!(
            kem.encapsulate(&key_pair.public_key[1..], &mut SystemRandom),
            Err(Error::InvalidKey(_))
        ));
        assert!(matches!(
            kem.decapsulate(&key_pair.private_key[1..], &ciphertext),
            Err(Error::InvalidKey(_))
        ));
        assert!(matches!(
            kem.decapsulate(&key_pair.private_key, &ciphertext[1..]),
            Err(Error::InvalidMessage(_))
        ));
    }
}

#[test]
fn rejects_values_of_the_other_parameter_set() {
    let [first, second] = &PARAMETER_SETS;

    for (parameters, other) in [(first, second), (second, first)] {
        let kem = parameters.kem;
        let key_pair = kem.generate_key_pair(&mut SystemRandom);
        let other_pair = other.kem.generate_key_pair(&mut SystemRandom);
        let ciphertext = kem
            .encapsulate(&key_pair.public_key, &mut SystemRandom)
            .unwrap()
            .ciphertext;

        assert!(matches!(
            kem.encapsulate(&other_pair.public_key, &mut SystemRandom),
            Err(Error::InvalidKey(_))
        ));
        assert!(matches!(
            kem.decapsulate(&other_pair.private_key, &ciphertext),
            Err(Error::InvalidKey(_))
        ));
    }
}

#[test]
fn rejects_a_public_key_with_a_coefficient_equal_to_the_modulus() {
    for parameters in &PARAMETER_SETS {
        let mut public_key = public_key_of(parameters);

        public_key[0] = 0x01;
        public_key[1] = (public_key[1] & 0xF0) | 0x0D;

        assert!(matches!(
            parameters.kem.encapsulate(&public_key, &mut SystemRandom),
            Err(Error::InvalidKey(_))
        ));
    }
}

#[test]
fn rejects_a_public_key_with_its_last_coefficient_above_the_modulus() {
    for parameters in &PARAMETER_SETS {
        let mut public_key = public_key_of(parameters);
        let coefficients_length = parameters.public_key_length - SEED_LENGTH;

        public_key[coefficients_length - 2] |= 0xF0;
        public_key[coefficients_length - 1] = 0xFF;

        assert!(matches!(
            parameters.kem.encapsulate(&public_key, &mut SystemRandom),
            Err(Error::InvalidKey(_))
        ));
    }
}

#[test]
fn accepts_any_bytes_in_the_seed_that_ends_a_public_key() {
    for parameters in &PARAMETER_SETS {
        let mut public_key = public_key_of(parameters);

        public_key[parameters.public_key_length - SEED_LENGTH..].fill(0xFF);

        assert!(parameters
            .kem
            .encapsulate(&public_key, &mut SystemRandom)
            .is_ok());
    }
}

#[test]
fn names_a_suite_with_every_diffie_hellman_function() {
    for parameters in &PARAMETER_SETS {
        for (diffie_hellman, length) in DIFFIE_HELLMANS {
            let name = format!("{}+{diffie_hellman}_AESGCM_SHA512", parameters.name);
            let suite = CipherSuite::for_name(&name).unwrap();

            assert_eq!(suite.name(), name);
            assert_eq!(
                suite.public_key_length(),
                parameters.public_key_length + length
            );
        }
    }
}

#[test]
fn parses_the_name_of_every_pattern_with_every_suite() {
    for parameters in &PARAMETER_SETS {
        for (diffie_hellman, _) in DIFFIE_HELLMANS {
            for pattern in HandshakePattern::ALL {
                let separator = match pattern {
                    HandshakePattern::KKnoss | HandshakePattern::IKnoss => "+",
                    _ => "",
                };
                let name = format!(
                    "Noise_{pattern}{separator}mlkem_{}+{diffie_hellman}_AESGCM_SHA512",
                    parameters.name
                );
                let protocol = NoiseProtocol::for_name(&name).unwrap();

                assert_eq!(protocol.pattern(), pattern);
                assert_eq!(protocol.name(), name);
            }
        }
    }
}

#[test]
fn completes_a_handshake_with_messages_of_the_suites_lengths() {
    for parameters in &PARAMETER_SETS {
        for (diffie_hellman, length) in DIFFIE_HELLMANS {
            let name = format!(
                "Noise_NNmlkem_{}+{diffie_hellman}_AESGCM_SHA512",
                parameters.name
            );
            let protocol = NoiseProtocol::for_name(&name).unwrap();
            let mut initiator = HandshakeState::builder(&protocol, Role::Initiator)
                .build()
                .unwrap();
            let mut responder = HandshakeState::builder(&protocol, Role::Responder)
                .build()
                .unwrap();

            let first = initiator.write_message(PAYLOAD).unwrap();
            assert_eq!(responder.read_message(&first).unwrap(), PAYLOAD);

            let second = responder.write_message(PAYLOAD).unwrap();
            assert_eq!(initiator.read_message(&second).unwrap(), PAYLOAD);

            assert_eq!(
                first.len(),
                parameters.public_key_length + length + PAYLOAD.len()
            );
            assert_eq!(
                second.len(),
                parameters.ciphertext_length + length + PAYLOAD.len() + TAG_LENGTH
            );
            assert_eq!(initiator.action(), Action::Split);
            assert_eq!(initiator.handshake_hash(), responder.handshake_hash());
        }
    }
}

#[test]
fn fails_a_handshake_whose_ephemeral_key_is_not_reduced() {
    for parameters in &PARAMETER_SETS {
        let name = format!("Noise_NNmlkem_{}+448_AESGCM_SHA512", parameters.name);
        let protocol = NoiseProtocol::for_name(&name).unwrap();
        let mut initiator = HandshakeState::builder(&protocol, Role::Initiator)
            .build()
            .unwrap();
        let mut responder = HandshakeState::builder(&protocol, Role::Responder)
            .build()
            .unwrap();
        let mut message = initiator.write_message(PAYLOAD).unwrap();
        let coefficients_length = parameters.public_key_length - SEED_LENGTH;

        message[coefficients_length - 2] |= 0xF0;
        message[coefficients_length - 1] = 0xFF;
        responder.read_message(&message).unwrap();

        assert!(matches!(
            responder.write_message(PAYLOAD),
            Err(Error::InvalidKey(_))
        ));
        assert_eq!(responder.action(), Action::Failed);
    }
}
