package org.moxie.noise.crypto;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.moxie.noise.NoiseProtocol;

import java.security.NoSuchAlgorithmException;

import static org.junit.jupiter.api.Assertions.assertThrows;

class P384DiffieHellmanTest extends NistDiffieHellmanTest {

  P384DiffieHellmanTest() {
    super(new P384DiffieHellman(),
          48,
          "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
          "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
          new int[] { 0, 2, 3, 10, 11, 12, 13, 15, 17, 20, 21, 24 },
          new int[] { 1, 4, 5, 6, 7, 8, 9, 14, 16, 18, 19, 22, 23 });
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "Noise_NX1mlkem_MLKEM1024+p384_AESGCM_SHA512",
      "Noise_NX1mlkem_MLKEM1024+P256_AESGCM_SHA512",
      "Noise_NX1mlkem_P384_AESGCM_SHA512",
      "Noise_NX1mlkem_P384+MLKEM1024_AESGCM_SHA512",
  })
  void rejectsOtherNames(String name) {
    assertThrows(NoSuchAlgorithmException.class, () -> NoiseProtocol.forName(name));
  }
}
