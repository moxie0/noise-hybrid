package org.moxie.noise.crypto;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CompactPointEncodingTest {

  /**
   * The generator of each curve, and a multiple of it whose x-coordinate
   * begins with a zero byte: 197 times the generator of P-384, and the
   * generator of P-521 itself.
   */
  private static final String P384_GENERATOR = "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7";
  private static final String P384_SHORT     = "004d104b26ee5671f72c10c986841d3e65d285e2516161b7baa341b12631b9e32b6f0d5896d8431c51d5d93a37cbc90e";
  private static final String P521_GENERATOR = "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66";

  @ParameterizedTest
  @CsvSource({
      "secp384r1, 48, " + P384_GENERATOR,
      "secp384r1, 48, " + P384_SHORT,
      "secp521r1, 66, " + P521_GENERATOR,
  })
  void encodesWhatItDecodes(String curve, int length, String coordinate) throws Exception {
    CompactPointEncoding encoding = new CompactPointEncoding(curve, length);
    byte[]               x        = HexFormat.of().parseHex(coordinate);

    assertArrayEquals(x, encoding.encode(encoding.decode(x)));
  }

  /**
   * A decoded point is the generator or its negation, whose y-coordinates
   * add up to the field prime.
   */
  @ParameterizedTest
  @CsvSource({
      "secp384r1, 48, " + P384_GENERATOR + ", 3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
      "secp521r1, 66, " + P521_GENERATOR + ", 011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
  })
  void findsPointWithCoordinate(String curve, int length, String coordinate, String generatorY) throws Exception {
    CompactPointEncoding encoding = new CompactPointEncoding(curve, length);
    ECPublicKey          point    = (ECPublicKey) encoding.decode(HexFormat.of().parseHex(coordinate));
    BigInteger           prime    = ((ECFieldFp) point.getParams().getCurve().getField()).getP();
    BigInteger           expected = new BigInteger(generatorY, 16);
    BigInteger           found    = point.getW().getAffineY();

    assertTrue(found.equals(expected) || found.equals(prime.subtract(expected)));
  }

  @ParameterizedTest
  @CsvSource({ "secp384r1, 48", "secp521r1, 66" })
  void rejectsKeyOfAnotherCurve(String curve, int length) throws Exception {
    CompactPointEncoding encoding = new CompactPointEncoding(curve, length);
    DiffieHellman        other    = curve.equals("secp384r1") ? new P521DiffieHellman() : new P384DiffieHellman();

    assertThrows(IllegalArgumentException.class, () -> encoding.encode(other.generateKeyPair().getPublic()));
    assertThrows(IllegalArgumentException.class, () -> encoding.encode(new X448DiffieHellman().generateKeyPair().getPublic()));
    assertThrows(InvalidKeyException.class, () -> encoding.decode(new byte[length + 1]));
  }
}
