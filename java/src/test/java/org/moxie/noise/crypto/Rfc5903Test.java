package org.moxie.noise.crypto;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.moxie.noise.ScriptedRandom;

import java.nio.file.Path;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

/**
 * The known answer tests RFC 6090 names for ECDH, which are the test
 * vectors of RFC 5903.
 */
class Rfc5903Test {

  private static final Path VECTORS = Path.of("..", "vectors", "rfc5903.json");

  static Stream<JsonNode> vectors() throws Exception {
    return StreamSupport.stream(new ObjectMapper().readTree(VECTORS.toFile()).get("vectors").spliterator(), false);
  }

  @ParameterizedTest
  @MethodSource("vectors")
  void reproducesKnownAnswer(JsonNode vector) throws Exception {
    DiffieHellman diffieHellman = createDiffieHellman(vector, new SecureRandom());
    KeyPair       initiator     = createKeyPair(vector, vector.get("initiator_private"));
    KeyPair       responder     = createKeyPair(vector, vector.get("responder_private"));
    byte[]        sharedSecret  = bytes(vector.get("shared_secret"));

    assertArrayEquals(bytes(vector.get("initiator_public")), diffieHellman.encodePublicKey(initiator.getPublic()));
    assertArrayEquals(bytes(vector.get("responder_public")), diffieHellman.encodePublicKey(responder.getPublic()));
    assertArrayEquals(sharedSecret, diffieHellman.agree(initiator.getPrivate(), bytes(vector.get("responder_public"))));
    assertArrayEquals(sharedSecret, diffieHellman.agree(responder.getPrivate(), bytes(vector.get("initiator_public"))));
  }

  private KeyPair createKeyPair(JsonNode vector, JsonNode privateKey) {
    return createDiffieHellman(vector, new ScriptedRandom(seedOf(bytes(privateKey)))).generateKeyPair();
  }

  private DiffieHellman createDiffieHellman(JsonNode vector, SecureRandom random) {
    return switch (vector.get("curve").asText()) {
      case "P384" -> new P384DiffieHellman(random);
      case "P521" -> new P521DiffieHellman(random);
      default     -> throw new IllegalArgumentException(vector.get("curve").asText());
    };
  }

  /**
   * The random bytes that make the JDK generate a given private key. It
   * draws eight bytes more than a scalar, reads them as a little-endian
   * number and reduces it by the group order, so a scalar comes out
   * unchanged if it is given backwards and padded with zeros.
   */
  private byte[] seedOf(byte[] scalar) {
    byte[] seed = new byte[scalar.length + 8];

    for (int i = 0; i < scalar.length; i++) {
      seed[i] = scalar[scalar.length - 1 - i];
    }

    return seed;
  }

  private byte[] bytes(JsonNode hex) {
    return HexFormat.of().parseHex(hex.asText());
  }
}
