package org.moxie.noise.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.moxie.noise.HandshakeState;
import org.moxie.noise.NoiseProtocol;
import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.pattern.HandshakePattern;
import org.moxie.noise.pattern.Role;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What every NIST curve has to get right, run once for each of them.
 */
abstract class NistDiffieHellmanTest {

  private static final int    KEM_LENGTH = 1568;
  private static final byte[] PAYLOAD    = "payload".getBytes(StandardCharsets.UTF_8);

  private final DiffieHellman diffieHellman;
  private final int           coordinateLength;
  private final int           publicKeyLength;
  private final String        prime;
  private final String        generator;
  private final int[]         onCurve;
  private final int[]         offCurve;
  private final String        suite;

  /**
   * @param prime the field prime
   * @param generator the x-coordinate of the generator, which is the public key of the scalar one
   * @param onCurve small x-coordinates that a point on the curve has
   * @param offCurve small x-coordinates that no point on the curve has
   */
  NistDiffieHellmanTest(DiffieHellman diffieHellman, int coordinateLength, String prime, String generator, int[] onCurve, int[] offCurve) {
    this.diffieHellman    = diffieHellman;
    this.coordinateLength = coordinateLength;
    this.publicKeyLength  = coordinateLength;
    this.prime            = prime;
    this.generator        = generator;
    this.onCurve          = onCurve;
    this.offCurve         = offCurve;
    this.suite            = "MLKEM1024+" + diffieHellman.getName() + "_AESGCM_SHA512";
  }

  @Test
  void agreesOnSecret() throws Exception {
    KeyPair alice = diffieHellman.generateKeyPair();
    KeyPair bob   = diffieHellman.generateKeyPair();

    byte[] secret = diffieHellman.agree(alice.getPrivate(), diffieHellman.encodePublicKey(bob.getPublic()));

    assertEquals(coordinateLength, secret.length);
    assertArrayEquals(secret, diffieHellman.agree(bob.getPrivate(), diffieHellman.encodePublicKey(alice.getPublic())));
  }

  @Test
  void encodesPublicKeyAsCoordinate() {
    byte[] publicKey = createPublicKey();

    assertEquals(publicKeyLength, publicKey.length);
    assertEquals(publicKeyLength, diffieHellman.getPublicKeyLength());
  }

  @Test
  void encodesGeneratorAsItsCoordinate() throws Exception {
    PrivateKey one    = createPrivateKey(BigInteger.ONE);
    PrivateKey two    = createPrivateKey(BigInteger.TWO);
    byte[]     point  = HexFormat.of().parseHex(generator);
    byte[]     doubled = diffieHellman.agree(two, point);

    assertArrayEquals(point, diffieHellman.agree(one, point));
    assertArrayEquals(doubled, diffieHellman.agree(one, doubled));
  }

  @Test
  void acceptsCoordinateOfPointOnCurve() throws Exception {
    PrivateKey privateKey = diffieHellman.generateKeyPair().getPrivate();

    for (int x : onCurve) {
      assertEquals(coordinateLength, diffieHellman.agree(privateKey, coordinate(x)).length, "x = " + x);
    }
  }

  @Test
  void rejectsCoordinateOfNoPointOnCurve() {
    for (int x : offCurve) {
      assertRejected(coordinate(x));
    }
  }

  @Test
  void rejectsCoordinateNotBelowFieldPrime() {
    byte[] publicKey = new byte[publicKeyLength];
    Arrays.fill(publicKey, (byte) 0xff);

    assertRejected(HexFormat.of().parseHex(prime));
    assertRejected(publicKey);
  }

  @Test
  void rejectsPointInAnotherEncoding() {
    byte[] x            = createPublicKey();
    byte[] compressed   = new byte[1 + coordinateLength];
    byte[] uncompressed = new byte[1 + 2 * coordinateLength];

    compressed[0]   = 0x02;
    uncompressed[0] = 0x04;
    System.arraycopy(x, 0, compressed, 1, coordinateLength);
    System.arraycopy(x, 0, uncompressed, 1, coordinateLength);

    assertRejected(compressed);
    assertRejected(uncompressed);
  }

  @Test
  void rejectsPublicKeyOfWrongLength() {
    byte[] publicKey = createPublicKey();

    assertRejected(Arrays.copyOf(publicKey, publicKeyLength - 1));
    assertRejected(Arrays.copyOf(publicKey, publicKeyLength + 1));
    assertRejected(new byte[] { 0x00 });
    assertRejected(new byte[0]);
  }

  @Test
  void failsHandshakeWhoseEphemeralKeyIsNotOnCurve() throws Exception {
    NoiseProtocol  protocol  = NoiseProtocol.forName("Noise_NNmlkem_" + suite);
    HandshakeState initiator = HandshakeState.newBuilder(protocol, Role.INITIATOR).build();
    HandshakeState responder = HandshakeState.newBuilder(protocol, Role.RESPONDER).build();
    byte[]         message   = initiator.writeMessage(PAYLOAD);

    System.arraycopy(coordinate(offCurve[0]), 0, message, KEM_LENGTH, publicKeyLength);
    responder.readMessage(message);

    assertThrows(InvalidKeyException.class, () -> responder.writeMessage(PAYLOAD));
    assertEquals(HandshakeState.Action.FAILED, responder.getAction());
  }

  @Test
  void completesHandshakeWithStoredStaticKey() throws Exception {
    NoiseProtocol    protocol   = NoiseProtocol.forName("Noise_NX1mlkem_" + suite);
    NoiseKeyPair     generated  = protocol.generateStaticKeyPair();
    HybridPrivateKey privateKey = (HybridPrivateKey) generated.getPrivateKey();
    NoiseKeyPair     restored   = new NoiseKeyPair(protocol.decodeStaticPublicKey(generated.getPublicKey().serialize()),
                                                   new HybridPrivateKey(restore(privateKey.getFirst()), restore(privateKey.getSecond())));

    HandshakeState initiator = HandshakeState.newBuilder(protocol, Role.INITIATOR).build();
    HandshakeState responder = HandshakeState.newBuilder(protocol, Role.RESPONDER).setLocalStaticKeyPair(restored).build();

    responder.readMessage(initiator.writeMessage(PAYLOAD));
    initiator.readMessage(responder.writeMessage(PAYLOAD));
    responder.readMessage(initiator.writeMessage(PAYLOAD));

    assertEquals(HandshakeState.Action.SPLIT, responder.getAction());
    assertArrayEquals(initiator.getHandshakeHash(), responder.getHandshakeHash());
    assertEquals(KEM_LENGTH + publicKeyLength, generated.getPublicKey().serialize().length);
  }

  @ParameterizedTest
  @EnumSource(HandshakePattern.class)
  void namesEveryPattern(HandshakePattern pattern) throws Exception {
    String name = new NoiseProtocol(pattern, CipherSuite.forName(suite)).getName();

    assertTrue(name.endsWith("mlkem_" + suite));
    assertEquals(pattern, NoiseProtocol.forName(name).getPattern());
    assertEquals(name, NoiseProtocol.forName(name).getName());
  }

  private byte[] createPublicKey() {
    return diffieHellman.encodePublicKey(diffieHellman.generateKeyPair().getPublic());
  }

  /**
   * A small number as an x-coordinate.
   */
  private byte[] coordinate(int x) {
    byte[] coordinate = new byte[coordinateLength];
    coordinate[coordinateLength - 1] = (byte) x;

    return coordinate;
  }

  private PrivateKey createPrivateKey(BigInteger scalar) throws Exception {
    ECPrivateKey generated = (ECPrivateKey) diffieHellman.generateKeyPair().getPrivate();

    return KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(scalar, generated.getParams()));
  }

  private void assertRejected(byte[] publicKey) {
    PrivateKey privateKey = diffieHellman.generateKeyPair().getPrivate();

    assertThrows(InvalidKeyException.class, () -> diffieHellman.agree(privateKey, publicKey));
  }

  private PrivateKey restore(PrivateKey privateKey) throws Exception {
    return KeyFactory.getInstance(privateKey.getAlgorithm()).generatePrivate(new PKCS8EncodedKeySpec(privateKey.getEncoded()));
  }
}
