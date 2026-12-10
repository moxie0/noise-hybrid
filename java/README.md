# noise-hybrid

An implementation of the draft `mlkem` modifier for the
[Noise Protocol Framework](https://noiseprotocol.org/noise.html), using a
hybrid of ML-KEM-768 or ML-KEM-1024 and one of X448, P-384 or P-521.
Every Diffie-Hellman in a Noise pattern is replaced by an encapsulation to a
hybrid key, so you have to break both algorithms to learn a secret.

The wire format, the thirteen supported patterns and the test vectors are
described in the [repository](https://github.com/moxie0/noise-hybrid),
which also has the same library in TypeScript and Rust.

This follows a draft that is still changing. There is no formal analysis
of it yet, and this code has not been audited.

## Install

```xml
<dependency>
    <groupId>org.moxie</groupId>
    <artifactId>noise-hybrid</artifactId>
    <version>0.3.0</version>
</dependency>
```

Requires Java 25. It uses the JDK's own ML-KEM, X448, P-384, P-521 and
AES-GCM, and has no dependencies.

## Usage

The responder in an `NX1` handshake:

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

To keep a static key, store its public key bytes and the PKCS #8 encoding
of each part of its private key:

```java
HybridPrivateKey privateKey = (HybridPrivateKey) staticKey.getPrivateKey();

byte[] publicKey = staticKey.getPublicKey().serialize();
byte[] mlKemKey  = privateKey.getFirst().getEncoded();
byte[] x448Key   = privateKey.getSecond().getEncoded();
```

And to load it again:

```java
PrivateKey mlKem = KeyFactory.getInstance("ML-KEM").generatePrivate(new PKCS8EncodedKeySpec(mlKemKey));
PrivateKey x448  = KeyFactory.getInstance("X448").generatePrivate(new PKCS8EncodedKeySpec(x448Key));

NoiseKeyPair staticKey = new NoiseKeyPair(protocol.decodeStaticPublicKey(publicKey), new HybridPrivateKey(mlKem, x448));
```

With P-384 or P-521 the second part is an elliptic curve key, loaded with
`KeyFactory.getInstance("EC")`.

Protocols are named `Noise_<pattern>mlkem_MLKEM1024+448_AESGCM_SHA512`,
where the pattern is one of `N`, `NN`, `NK`, `NX1`, `X1N`, `X1K`, `X1X1`,
`KN`, `KX1`, `IN` or `IX1`. There are also `KKnoss` and `IKnoss`, which
take a plus sign: `Noise_KKnoss+mlkem_...`.

For P-384 or P-521 in place of X448, use `MLKEM1024+P384` or
`MLKEM1024+P521` in the name: `Noise_NX1mlkem_MLKEM1024+P384_AESGCM_SHA512`.
For ML-KEM-768 in place of ML-KEM-1024, use `MLKEM768` with any of the
three: `Noise_NX1mlkem_MLKEM768+448_AESGCM_SHA512`.

## License

Apache 2.0
