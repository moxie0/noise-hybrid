package org.moxie.noise.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.moxie.noise.HandshakeState;
import org.moxie.noise.NoiseProtocol;
import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.pattern.Role;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * What every ML-KEM parameter set must do, with a subclass for each.
 */
abstract class MlKemKeyEncapsulationTest {

  private static final int    SEED_LENGTH = 32;
  private static final int    TAG_LENGTH  = 16;
  private static final byte[] PAYLOAD     = "payload".getBytes(StandardCharsets.UTF_8);

  private final KeyEncapsulation mlKem;
  private final KeyEncapsulation other;
  private final int              publicKeyLength;
  private final int              ciphertextLength;

  /**
   * @param other a different parameter set
   */
  MlKemKeyEncapsulationTest(KeyEncapsulation mlKem, KeyEncapsulation other, int publicKeyLength, int ciphertextLength) {
    this.mlKem            = mlKem;
    this.other            = other;
    this.publicKeyLength  = publicKeyLength;
    this.ciphertextLength = ciphertextLength;
  }

  @Test
  void hasLengthsOfItsParameterSet() throws Exception {
    NoiseKeyPair  keyPair       = mlKem.generateKeyPair();
    Encapsulation encapsulation = mlKem.encapsulate(keyPair.getPublicKey().serialize());

    assertEquals(publicKeyLength, mlKem.getPublicKeyLength());
    assertEquals(ciphertextLength, mlKem.getCiphertextLength());
    assertEquals(publicKeyLength, keyPair.getPublicKey().serialize().length);
    assertEquals(ciphertextLength, encapsulation.getCiphertext().length);
    assertEquals(32, encapsulation.getSharedSecret().length);
  }

  @Test
  void decapsulatesWhatItEncapsulates() throws Exception {
    NoiseKeyPair  keyPair       = mlKem.generateKeyPair();
    Encapsulation encapsulation = mlKem.encapsulate(keyPair.getPublicKey().serialize());

    assertArrayEquals(encapsulation.getSharedSecret(), mlKem.decapsulate(keyPair.getPrivateKey(), encapsulation.getCiphertext()));
  }

  @Test
  void decapsulatesWithStoredPrivateKey() throws Exception {
    NoiseKeyPair  keyPair       = mlKem.generateKeyPair();
    Encapsulation encapsulation = mlKem.encapsulate(keyPair.getPublicKey().serialize());

    assertArrayEquals(encapsulation.getSharedSecret(), mlKem.decapsulate(restore(keyPair.getPrivateKey()), encapsulation.getCiphertext()));
  }

  @Test
  void rejectsPublicKeyOfWrongLength() {
    byte[] publicKey = mlKem.generateKeyPair().getPublicKey().serialize();

    assertThrows(InvalidKeyException.class, () -> mlKem.encapsulate(Arrays.copyOf(publicKey, publicKeyLength - 1)));
    assertThrows(InvalidKeyException.class, () -> mlKem.encapsulate(Arrays.copyOf(publicKey, publicKeyLength + 1)));
  }

  @Test
  void rejectsKeysOfAnotherParameterSet() throws Exception {
    NoiseKeyPair keyPair      = mlKem.generateKeyPair();
    NoiseKeyPair otherKeyPair = other.generateKeyPair();
    byte[]       ciphertext   = mlKem.encapsulate(keyPair.getPublicKey().serialize()).getCiphertext();
    byte[]       otherText    = other.encapsulate(otherKeyPair.getPublicKey().serialize()).getCiphertext();

    assertThrows(InvalidKeyException.class, () -> mlKem.encapsulate(otherKeyPair.getPublicKey().serialize()));
    assertThrows(InvalidKeyException.class, () -> mlKem.decapsulate(otherKeyPair.getPrivateKey(), ciphertext));
    assertThrows(InvalidKeyException.class, () -> mlKem.decapsulate(otherKeyPair.getPrivateKey(), otherText));
  }

  @Test
  void rejectsCiphertextOfWrongLength() throws Exception {
    NoiseKeyPair keyPair    = mlKem.generateKeyPair();
    byte[]       ciphertext = mlKem.encapsulate(keyPair.getPublicKey().serialize()).getCiphertext();

    assertThrows(IllegalArgumentException.class, () -> mlKem.decapsulate(keyPair.getPrivateKey(), Arrays.copyOf(ciphertext, ciphertextLength - 1)));
  }

  @Test
  void rejectsPublicKeyWithCoefficientEqualToModulus() {
    byte[] publicKey = mlKem.generateKeyPair().getPublicKey().serialize();

    publicKey[0] = 0x01;
    publicKey[1] = (byte) ((publicKey[1] & 0xF0) | 0x0D);

    assertThrows(InvalidKeyException.class, () -> mlKem.encapsulate(publicKey));
  }

  @Test
  void rejectsPublicKeyWithLastCoefficientAboveModulus() {
    byte[] publicKey = mlKem.generateKeyPair().getPublicKey().serialize();

    publicKey[publicKeyLength - SEED_LENGTH - 2] |= (byte) 0xF0;
    publicKey[publicKeyLength - SEED_LENGTH - 1]  = (byte) 0xFF;

    assertThrows(InvalidKeyException.class, () -> mlKem.encapsulate(publicKey));
  }

  @Test
  void acceptsAnyBytesInSeedThatEndsPublicKey() throws Exception {
    byte[] publicKey = mlKem.generateKeyPair().getPublicKey().serialize();
    Arrays.fill(publicKey, publicKeyLength - SEED_LENGTH, publicKeyLength, (byte) 0xFF);

    assertEquals(ciphertextLength, mlKem.encapsulate(publicKey).getCiphertext().length);
  }

  @ParameterizedTest
  @ValueSource(strings = {"448:56", "P384:48", "P521:66"})
  void completesHandshakeWithEveryDiffieHellman(String diffieHellman) throws Exception {
    String         name      = diffieHellman.split(":")[0];
    int            dhLength  = Integer.parseInt(diffieHellman.split(":")[1]);
    NoiseProtocol  protocol  = NoiseProtocol.forName("Noise_NNmlkem_" + mlKem.getName() + "+" + name + "_AESGCM_SHA512");
    HandshakeState initiator = HandshakeState.newBuilder(protocol, Role.INITIATOR).build();
    HandshakeState responder = HandshakeState.newBuilder(protocol, Role.RESPONDER).build();

    byte[] first = initiator.writeMessage(PAYLOAD);
    assertArrayEquals(PAYLOAD, responder.readMessage(first));

    byte[] second = responder.writeMessage(PAYLOAD);
    assertArrayEquals(PAYLOAD, initiator.readMessage(second));

    assertEquals(publicKeyLength + dhLength + PAYLOAD.length, first.length);
    assertEquals(ciphertextLength + dhLength + PAYLOAD.length + TAG_LENGTH, second.length);
    assertEquals(HandshakeState.Action.SPLIT, initiator.getAction());
    assertArrayEquals(initiator.getHandshakeHash(), responder.getHandshakeHash());
  }

  @ParameterizedTest
  @ValueSource(strings = {"448", "P384", "P521"})
  void failsHandshakeWhoseEphemeralKeyIsNotReduced(String diffieHellman) throws Exception {
    NoiseProtocol  protocol  = NoiseProtocol.forName("Noise_NNmlkem_" + mlKem.getName() + "+" + diffieHellman + "_AESGCM_SHA512");
    HandshakeState initiator = HandshakeState.newBuilder(protocol, Role.INITIATOR).build();
    HandshakeState responder = HandshakeState.newBuilder(protocol, Role.RESPONDER).build();
    byte[]         message   = initiator.writeMessage(PAYLOAD);

    message[publicKeyLength - SEED_LENGTH - 2] |= (byte) 0xF0;
    message[publicKeyLength - SEED_LENGTH - 1]  = (byte) 0xFF;
    responder.readMessage(message);

    assertThrows(InvalidKeyException.class, () -> responder.writeMessage(PAYLOAD));
    assertEquals(HandshakeState.Action.FAILED, responder.getAction());
  }

  /**
   * Stores a private key as its PKCS #8 encoding and reads it back.
   */
  private static PrivateKey restore(PrivateKey privateKey) throws Exception {
    return KeyFactory.getInstance(privateKey.getAlgorithm()).generatePrivate(new PKCS8EncodedKeySpec(privateKey.getEncoded()));
  }
}
