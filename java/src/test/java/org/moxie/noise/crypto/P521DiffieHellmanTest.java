package org.moxie.noise.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.moxie.noise.NoiseProtocol;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

import static org.junit.jupiter.api.Assertions.assertThrows;

class P521DiffieHellmanTest extends NistDiffieHellmanTest {

  P521DiffieHellmanTest() {
    super(new P521DiffieHellman(),
          66,
          "01" + "ff".repeat(65),
          "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
          new int[] { 0, 1, 2, 4, 6, 8, 10, 11, 13, 14, 17, 18, 19, 24 },
          new int[] { 3, 5, 7, 9, 12, 15, 16, 20, 21, 22, 23 });
  }

  @Test
  void rejectsPrivateKeyFromAnotherCurve() {
    DiffieHellman p384      = new P384DiffieHellman();
    DiffieHellman p521      = new P521DiffieHellman();
    byte[]        publicKey = p521.encodePublicKey(p521.generateKeyPair().getPublic());

    assertThrows(InvalidKeyException.class, () -> p521.agree(p384.generateKeyPair().getPrivate(), publicKey));
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "Noise_NX1mlkem_MLKEM1024+p521_AESGCM_SHA512",
      "Noise_NX1mlkem_MLKEM1024+P256_AESGCM_SHA512",
      "Noise_NX1mlkem_P521_AESGCM_SHA512",
      "Noise_NX1mlkem_P521+MLKEM1024_AESGCM_SHA512",
  })
  void rejectsOtherNames(String name) {
    assertThrows(NoSuchAlgorithmException.class, () -> NoiseProtocol.forName(name));
  }
}
