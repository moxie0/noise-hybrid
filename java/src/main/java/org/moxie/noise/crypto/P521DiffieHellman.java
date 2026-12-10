package org.moxie.noise.crypto;

import java.security.SecureRandom;

/**
 * NIST P-521, as "P521" in a Noise protocol name.
 *
 * Public keys and shared secrets are 66 bytes each.
 */
public class P521DiffieHellman extends NistDiffieHellman {

  public P521DiffieHellman() {
    this(new SecureRandom());
  }

  public P521DiffieHellman(SecureRandom random) {
    super("P521", "secp521r1", 66, random);
  }
}
