package org.moxie.noise.crypto;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.math.BigInteger;
import java.nio.file.Path;
import java.security.AlgorithmParameters;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Project Wycheproof's ECDH vectors, which are built around the edge cases
 * of curve arithmetic.
 *
 * Their public keys are SEC 1 points, and this protocol's are
 * x-coordinates, so each vector is used for the x-coordinate of its point.
 * The vectors about malformed encodings have no counterpart here.
 */
class WycheproofTest {

  private static final Path VECTORS = Path.of("..", "vectors", "wycheproof");

  @ParameterizedTest
  @ValueSource(strings = { "secp384r1", "secp521r1" })
  void agreesOnSharedSecretOfEveryValidVector(String curve) throws Exception {
    DiffieHellman diffieHellman = createDiffieHellman(curve);
    int           agreements    = 0;
    int           leadingZeros  = 0;
    int           shortKeys     = 0;

    for (JsonNode each : readCases(curve)) {
      if (isAgreement(each, diffieHellman)) {
        byte[] secret = diffieHellman.agree(createPrivateKey(curve, each), xOf(each, diffieHellman));

        assertEquals(each.get("shared").asText(), HexFormat.of().formatHex(secret), describe(each));

        agreements   += 1;
        leadingZeros += secret[0] == 0 ? 1 : 0;
        shortKeys    += xOf(each, diffieHellman)[0] == 0 ? 1 : 0;
      }
    }

    assertTrue(agreements > 500);
    assertTrue(leadingZeros > 20);
    assertTrue(shortKeys > 0);
  }

  @ParameterizedTest
  @ValueSource(strings = { "secp384r1", "secp521r1" })
  void rejectsEveryCoordinateOfNoPointOnCurve(String curve) throws Exception {
    DiffieHellman diffieHellman = createDiffieHellman(curve);
    int           rejections    = 0;

    for (JsonNode each : readCases(curve)) {
      if (isOffCurve(each, diffieHellman)) {
        PrivateKey privateKey = createPrivateKey(curve, each);

        assertThrows(InvalidKeyException.class, () -> diffieHellman.agree(privateKey, xOf(each, diffieHellman)), describe(each));

        rejections += 1;
      }
    }

    assertTrue(rejections > 0);
  }

  /**
   * A valid vector with an uncompressed point.
   */
  private boolean isAgreement(JsonNode each, DiffieHellman diffieHellman) {
    byte[] point = bytes(each.get("public"));

    return each.get("result").asText().equals("valid") &&
           point.length == 1 + 2 * diffieHellman.getPublicKeyLength() &&
           point[0] == 0x04;
  }

  /**
   * A compressed point that cannot be decompressed, for want of a point
   * on the curve with its x-coordinate.
   */
  private boolean isOffCurve(JsonNode each, DiffieHellman diffieHellman) {
    return each.get("flags").toString().contains("\"InvalidCompressedPublic\"") &&
           bytes(each.get("public")).length == 1 + diffieHellman.getPublicKeyLength();
  }

  /**
   * The x-coordinate follows the first byte of a point, compressed or not.
   */
  private byte[] xOf(JsonNode each, DiffieHellman diffieHellman) {
    return Arrays.copyOfRange(bytes(each.get("public")), 1, 1 + diffieHellman.getPublicKeyLength());
  }

  private DiffieHellman createDiffieHellman(String curve) {
    return curve.equals("secp384r1") ? new P384DiffieHellman() : new P521DiffieHellman();
  }

  private PrivateKey createPrivateKey(String curve, JsonNode each) throws Exception {
    AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
    parameters.init(new ECGenParameterSpec(curve));

    BigInteger scalar = new BigInteger(each.get("private").asText(), 16);

    return KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(scalar, parameters.getParameterSpec(ECParameterSpec.class)));
  }

  private List<JsonNode> readCases(String curve) throws Exception {
    JsonNode       document = new ObjectMapper().readTree(VECTORS.resolve("ecdh_" + curve + "_ecpoint_test.json").toFile());
    List<JsonNode> cases    = new ArrayList<>();

    for (JsonNode group : document.get("testGroups")) {
      group.get("tests").forEach(cases::add);
    }

    return cases;
  }

  private String describe(JsonNode each) {
    return "tcId " + each.get("tcId").asInt() + ": " + each.get("comment").asText();
  }

  private byte[] bytes(JsonNode hex) {
    return HexFormat.of().parseHex(hex.asText());
  }
}
