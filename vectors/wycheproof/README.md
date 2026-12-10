ECDH test vectors for NIST P-384 and P-521 from
[Project Wycheproof](https://github.com/C2SP/wycheproof), copied unchanged
from its `testvectors_v1` directory. They are under the Apache 2.0 license.

Each library runs them against its Diffie-Hellman function. Their public
keys are SEC 1 points and this protocol's are x-coordinates, so a vector is
used for the x-coordinate of its point:

- A vector marked valid with an uncompressed point has to give the listed
  shared secret.
- A compressed point that Wycheproof marks as impossible to decompress has
  an x-coordinate that no point on the curve has, and has to be rejected.

The other vectors are about malformed point encodings, which this protocol
has no way to express.
