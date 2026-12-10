# Noise with ML-KEM

Java, TypeScript and Rust implementations of the draft `mlkem`
modifier for the [Noise Protocol Framework](https://noiseprotocol.org/noise.html),
using a hybrid of ML-KEM-768 or ML-KEM-1024 and one of X448, P-384 or
P-521.

The modifier takes a Noise pattern and replaces each Diffie-Hellman with a
KEM encapsulation. Here the KEM is a hybrid, so every public key,
ciphertext, and shared secret is an ML-KEM value followed by an X448,
P-384 or P-521 value.

Static keys authenticate by decapsulating, so there are no signatures
anywhere. The intent is that authentication, as well as confidentiality,
survives an attacker with a quantum computer.

A KEM is less flexible than DH. Only one side can encapsulate to a given
key, so a pattern can't have a token that both parties compute from keys
they already hold. That rules out patterns like `XX`, `IK` etc, and
leaves the thirteen patterns listed below.

## Layout

    java/         Java 25, JDK primitives only, no runtime dependencies
    typescript/   TypeScript, on the noble libraries and WebCrypto
    rust/         Rust, no_std with alloc
    vectors/      Test vectors and the script that generates them

## Building

    cd java        && mvn test
    cd typescript  && npm install && npm test
    cd rust        && cargo test

To regenerate the vectors:

    cd vectors     && npm install && npm run generate

## Example

The responder in an `NX1` handshake.

Java:

```java
NoiseProtocol protocol  = NoiseProtocol.forName("Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512");
NoiseKeyPair  staticKey = protocol.generateStaticKeyPair();

HandshakeState handshake = HandshakeState.newBuilder(protocol, Role.RESPONDER)
                                         .setLocalStaticKeyPair(staticKey)
                                         .build();

handshake.readMessage(message1);
byte[] message2 = handshake.writeMessage(payload);
handshake.readMessage(message3);

CipherStatePair ciphers    = handshake.split();
byte[]          ciphertext = ciphers.getSender().encryptWithAd(null, plaintext);
```

TypeScript:

```typescript
const protocol  = NoiseProtocol.forName('Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512');
const staticKey = protocol.generateStaticKeyPair();

const handshake = HandshakeState.create(protocol, Role.RESPONDER, { localStaticKeyPair: staticKey });

await handshake.readMessage(message1);
const message2 = await handshake.writeMessage(payload);
await handshake.readMessage(message3);

const ciphers    = handshake.split();
const ciphertext = await ciphers.getSender().encryptWithAd(null, plaintext);
```

Rust:

```rust
let protocol   = NoiseProtocol::for_name("Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512")?;
let static_key = protocol.generate_static_key_pair(&mut SystemRandom);

let mut handshake = HandshakeState::builder(&protocol, Role::Responder)
    .local_static_key_pair(static_key)
    .build()?;

handshake.read_message(&message1)?;
let message2 = handshake.write_message(payload)?;
handshake.read_message(&message3)?;

let mut ciphers = handshake.split()?;
let ciphertext  = ciphers.sender().encrypt_with_ad(b"", plaintext)?;
```

# Wire format

## 1. Protocol names

    Noise_<pattern>mlkem_<kem>_AESGCM_SHA512

If the pattern name already ends in a modifier, `mlkem` is added with a
plus sign: `KKnoss+mlkem`.

There are six suites, which differ only in the KEM. Each is the hybrid KEM
in section 3, named for its ML-KEM parameter set and its Diffie-Hellman
function:

| KEM name         | Public key | Ciphertext | Shared secret |
| ---------------- | ---------- | ---------- | ------------- |
| `MLKEM768+448`   | 1240       | 1144       | 88            |
| `MLKEM768+P384`  | 1232       | 1136       | 80            |
| `MLKEM768+P521`  | 1250       | 1154       | 98            |
| `MLKEM1024+448`  | 1624       | 1624       | 88            |
| `MLKEM1024+P384` | 1616       | 1616       | 80            |
| `MLKEM1024+P521` | 1634       | 1634       | 98            |

Sizes are in bytes. The other algorithms are the same in every suite:

| Name     | Algorithm   | Sizes in bytes |
| -------- | ----------- | -------------- |
| `AESGCM` | AES-256-GCM | key 32, tag 16 |
| `SHA512` | SHA-512     | `HASHLEN` 64   |

## 2. Patterns

    N:        <- s  ...  -> skem
    NN:       -> e  /  <- ekem
    NK:       <- s  ...  -> e, skem  /  <- ekem
    NX1:      -> e  /  <- ekem, s  /  -> skem
    X1N:      -> e  /  <- ekem  /  -> s  /  <- skem
    X1K:      <- s  ...  -> e, skem  /  <- ekem  /  -> s  /  <- skem
    X1X1:     -> e  /  <- ekem, s  /  -> skem, s  /  <- skem
    KN:       -> s  ...  -> e  /  <- ekem, skem
    KKnoss:   -> s  <- s  ...  -> e, skem  /  <- ekem, skem
    KX1:      -> s  ...  -> e  /  <- ekem, skem, s  /  -> skem
    IN:       -> e, s  /  <- ekem, skem
    IKnoss:   <- s  ...  -> e, skem, s  /  <- ekem, skem
    IX1:      -> e, s  /  <- ekem, skem, s  /  -> skem

Each of these is the Noise pattern of the same name after applying the
modifier's rules:

- Patterns with `ss` are out. So are patterns where the initiator sends
  `se` or the responder sends `es`.
- An `e` is dropped unless a later message has an `ee` for it.
- `ee` becomes `ekem`. `es` and `se` become `skem`.

`KKnoss` and `IKnoss` are `KK` and `IK` with the `ss` removed.

## 3. The hybrid KEM

The hybrid is ML-KEM (FIPS 203) alongside a Diffie-Hellman function used
as a KEM: the "ciphertext" is the public key of a key pair generated for
that one encapsulation. The first part of a KEM name is the ML-KEM
parameter set, ML-KEM-768 for `MLKEM768` and ML-KEM-1024 for `MLKEM1024`.
The second is the function: X448 (RFC 7748) for `448`, NIST P-384 for
`P384` and NIST P-521 for `P521`.

Each value is the ML-KEM value followed by the Diffie-Hellman value:

| Value         | ML-KEM-768              | ML-KEM-1024             |
| ------------- | ----------------------- | ----------------------- |
| Public key    | encapsulation key, 1184 | encapsulation key, 1568 |
| Ciphertext    | ciphertext, 1088        | ciphertext, 1568        |
| Shared secret | shared secret, 32       | shared secret, 32       |

| Value         | X448            | P-384            | P-521            |
| ------------- | --------------- | ---------------- | ---------------- |
| Public key    | public key, 56  | public key, 48   | public key, 66   |
| Ciphertext    | public key, 56  | public key, 48   | public key, 66   |
| Shared secret | X448 output, 56 | x-coordinate, 48 | x-coordinate, 66 |

With `PKLEN` and `CTLEN` as the lengths of the ML-KEM encapsulation key
and ciphertext, `Encaps(pk)`:

    kem_ct, kem_ss  = ML-KEM.Encaps(pk[0:PKLEN])
    dh_priv, dh_pub = DH.GenerateKeypair()
    dh_ss           = DH(dh_priv, pk[PKLEN:])
    return kem_ct || dh_pub, kem_ss || dh_ss

`Decaps(sk, ct)`:

    kem_ss = ML-KEM.Decaps(sk.kem, ct[0:CTLEN])
    dh_ss  = DH(sk.dh, ct[CTLEN:])
    return kem_ss || dh_ss

An ML-KEM-768 ciphertext is shorter than its encapsulation key, so with
`MLKEM768` a hybrid ciphertext is 96 bytes shorter than a hybrid public
key. With `MLKEM1024` the two are the same length.

A P-384 or P-521 public key is the x-coordinate of its point and nothing
else: the compact representation of RFC 6090. It is big-endian and always
48 bytes for P-384 or 66 bytes for P-521, leading zeros included. There is
no byte in front of it and no y-coordinate. The shared secret is the
x-coordinate of the agreed point, in the same form.

Two points have any given x-coordinate, one the negation of the other, and
both give the same shared secret. A receiver uses either.

An encapsulation fails if the X448 output is all zeros. With P-384 or
P-521 it fails if the public key is not below the field prime, or if no
point on the curve has it as an x-coordinate.

Static keys and the initiator's ephemeral key are both key pairs of this
KEM.

## 4. Tokens

On the sending side:

- `e`: Generate an ephemeral key pair. Write the public key and call
  `MixHash(public key)`.
- `s`: Write `EncryptAndHash(static public key)`.
- `ekem`: Call `Encaps` on the peer's ephemeral key. Write the ciphertext,
  then `MixHash(ciphertext)` and `MixKey(shared secret)`.
- `skem`: Call `Encaps` on the peer's static key. Write
  `EncryptAndHash(ciphertext)`, then `MixKey(shared secret)`.

The receiver does the same with `DecryptAndHash` and `Decaps`. A field
written with `EncryptAndHash` is 16 bytes longer once a cipher key exists.

The `ekem` ciphertext always goes out in the clear. The `skem` ciphertext
is encrypted if there's a key to encrypt it with, which there is unless
`skem` is the first key agreement in the handshake (`N`, `NK`, `X1K`,
`KKnoss`, `IKnoss`).

A pre-message `s` is `MixHash(static public key)`, initiator's first, as
in Noise.

## 6. Message sizes

`NX1mlkem` with payloads of `p1`, `p2` and `p3` bytes, where `PK` and
`CT` are the lengths of the suite's public key and ciphertext:

| Message | Contents                             | Bytes             |
| ------- | ------------------------------------ | ----------------- |
| 1       | `e` PK, payload                      | PK + p1           |
| 2       | `ekem` CT, `s` PK + 16, payload + 16 | CT + PK + 32 + p2 |
| 3       | `skem` CT + 16, payload + 16         | CT + 32 + p3      |

For each suite, in bytes before the payloads:

| KEM name         | Message 1 | Message 2 | Message 3 |
| ---------------- | --------- | --------- | --------- |
| `MLKEM768+448`   | 1240      | 2416      | 1176      |
| `MLKEM768+P384`  | 1232      | 2400      | 1168      |
| `MLKEM768+P521`  | 1250      | 2436      | 1186      |
| `MLKEM1024+448`  | 1624      | 3280      | 1656      |
| `MLKEM1024+P384` | 1616      | 3264      | 1648      |
| `MLKEM1024+P521` | 1634      | 3300      | 1666      |

## 7. Test vectors

`vectors/vectors.json` has one transcript per pattern for each suite.
Every random input is fixed, so an implementation can replay a vector
exactly:

- A key pair takes the ML-KEM key generation seed (`d || z`, 64 bytes),
  then the Diffie-Hellman private key.
- An encapsulation takes the ML-KEM randomness (`m`, 32 bytes), then the
  private key for the fresh Diffie-Hellman pair.

An X448 private key is 56 bytes. A P-384 or P-521 private key is a
big-endian scalar of 48 or 66 bytes, between 1 and the group order less
one.

Each party draws in the order it uses things: its ephemeral key pair if
it has one, then each encapsulation as it comes up.

`vectors/rfc5903.json` has the P-384 and P-521 test vectors of RFC 5903,
which RFC 6090 names as the known answer tests for ECDH, with each public
key as its x-coordinate. `vectors/wycheproof` has Project Wycheproof's
ECDH vectors for the same two curves.
