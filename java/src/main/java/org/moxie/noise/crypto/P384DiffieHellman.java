package org.moxie.noise.crypto;

import java.security.SecureRandom;

/**
 * NIST P-384, as "P384" in a Noise protocol name.
 *
 * Public keys and shared secrets are 48 bytes each.
 */
public class P384DiffieHellman extends NistDiffieHellman {

  public P384DiffieHellman() {
    this(new SecureRandom());
  }

  public P384DiffieHellman(SecureRandom random) {
    super("P384", "secp384r1", 48, random);
  }
}
