package org.moxie.noise.crypto;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.InvalidParameterSpecException;

/**
 * Converts between the public keys Noise puts on the wire for a NIST curve
 * and the JDK's public keys.
 *
 * On the wire a public key is the x-coordinate of its point alone,
 * big-endian at the length of a field element: the compact representation
 * of RFC 6090. Two points share an x-coordinate, one the negation of the
 * other, and both lead to the same shared secret, so either will do for the
 * JDK.
 */
class CompactPointEncoding {

  private static final String ALGORITHM = "EC";

  private final ECParameterSpec curve;
  private final BigInteger      prime;
  private final int             coordinateLength;

  /**
   * @param curve the JDK's name for a curve over a prime field, whose prime
   *              is three more than a multiple of four
   */
  CompactPointEncoding(String curve, int coordinateLength) {
    this.curve            = parametersOf(curve);
    this.prime            = ((ECFieldFp) this.curve.getCurve().getField()).getP();
    this.coordinateLength = coordinateLength;
  }

  byte[] encode(PublicKey publicKey) {
    if (!(publicKey instanceof ECPublicKey point) || !point.getParams().getCurve().equals(curve.getCurve())) {
      throw new IllegalArgumentException("Not a public key of this curve");
    }

    return toBytes(point.getW().getAffineX());
  }

  /**
   * @throws InvalidKeyException if the bytes are not the length of a
   *                             coordinate, or no point on the curve has
   *                             them as its x-coordinate
   */
  PublicKey decode(byte[] raw) throws InvalidKeyException {
    if (raw.length != coordinateLength) {
      throw new InvalidKeyException("Expected " + coordinateLength + " bytes for " + ALGORITHM + " public key, got " + raw.length);
    }

    BigInteger x = new BigInteger(1, raw);

    if (x.compareTo(prime) >= 0) {
      throw new InvalidKeyException("Coordinate is not below the field prime");
    }

    try {
      return KeyFactory.getInstance(ALGORITHM).generatePublic(new ECPublicKeySpec(new ECPoint(x, findY(x)), curve));
    } catch (InvalidKeySpecException e) {
      throw new InvalidKeyException(e);
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }

  /**
   * Solves the curve's equation, y^2 = x^3 + ax + b, for y.
   *
   * With a prime that is three more than a multiple of four, raising a
   * square to the power (p + 1) / 4 gives one of its roots. Raising
   * anything else to it gives a number that is not a root, which is how an
   * x-coordinate with no point on the curve is found out.
   *
   * @throws InvalidKeyException if no point on the curve has this x-coordinate
   */
  private BigInteger findY(BigInteger x) throws InvalidKeyException {
    BigInteger square = x.pow(3).add(curve.getCurve().getA().multiply(x)).add(curve.getCurve().getB()).mod(prime);
    BigInteger y      = square.modPow(prime.add(BigInteger.ONE).shiftRight(2), prime);

    if (!y.multiply(y).mod(prime).equals(square)) {
      throw new InvalidKeyException("No point on the curve has this x-coordinate");
    }

    return y;
  }

  /**
   * @return the number at the length of a coordinate, without the sign
   *         byte that BigInteger may add or the leading zeros it drops
   */
  private byte[] toBytes(BigInteger coordinate) {
    byte[] minimal = coordinate.toByteArray();
    byte[] bytes   = new byte[coordinateLength];
    int    length  = Math.min(minimal.length, coordinateLength);

    System.arraycopy(minimal, minimal.length - length, bytes, coordinateLength - length, length);

    return bytes;
  }

  private static ECParameterSpec parametersOf(String curve) {
    try {
      AlgorithmParameters parameters = AlgorithmParameters.getInstance(ALGORITHM);
      parameters.init(new ECGenParameterSpec(curve));

      return parameters.getParameterSpec(ECParameterSpec.class);
    } catch (NoSuchAlgorithmException | InvalidParameterSpecException e) {
      throw new AssertionError(e);
    }
  }
}
