package org.moxie.noise.crypto;

import javax.crypto.KeyAgreement;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;

/**
 * Diffie-Hellman on a NIST curve.
 *
 * A public key is the x-coordinate of a point, big-endian at the length of
 * a field element. A shared secret is the x-coordinate of the agreed point,
 * in the same form.
 */
abstract class NistDiffieHellman implements DiffieHellman {

  private static final String ALGORITHM = "EC";

  private final String               name;
  private final String               curve;
  private final CompactPointEncoding encoding;
  private final int                  publicKeyLength;
  private final SecureRandom         random;

  /**
   * @param name the function's name in a Noise protocol name
   * @param curve the JDK's name for the curve
   * @param coordinateLength the length in bytes of a field element
   */
  NistDiffieHellman(String name, String curve, int coordinateLength, SecureRandom random) {
    this.name            = name;
    this.curve           = curve;
    this.encoding        = new CompactPointEncoding(curve, coordinateLength);
    this.publicKeyLength = coordinateLength;
    this.random          = random;
  }

  @Override
  public String getName() {
    return name;
  }

  @Override
  public int getPublicKeyLength() {
    return publicKeyLength;
  }

  @Override
  public KeyPair generateKeyPair() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
      generator.initialize(new ECGenParameterSpec(curve), random);

      return generator.generateKeyPair();
    } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
      throw new AssertionError(e);
    }
  }

  @Override
  public byte[] encodePublicKey(PublicKey publicKey) {
    return encoding.encode(publicKey);
  }

  /**
   * An x-coordinate that no point on the curve has is rejected. The curve
   * has prime order, so there are no points of small order to rule out.
   */
  @Override
  public byte[] agree(PrivateKey privateKey, byte[] publicKey) throws InvalidKeyException {
    try {
      KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
      agreement.init(privateKey);
      agreement.doPhase(encoding.decode(publicKey), true);

      return agreement.generateSecret();
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }
}
