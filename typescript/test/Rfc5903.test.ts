import { describe, expect, test } from 'vitest';
import { DiffieHellman } from '../src/crypto/DiffieHellman.js';
import { P384DiffieHellman } from '../src/crypto/P384DiffieHellman.js';
import { P521DiffieHellman } from '../src/crypto/P521DiffieHellman.js';
import { RandomSource } from '../src/crypto/RandomSource.js';
import { bytes, hex, readVectors, ScriptedRandom } from './support.js';

interface Vector {
  curve:             string;
  initiator_private: string;
  initiator_public:  string;
  responder_private: string;
  responder_public:  string;
  shared_secret:     string;
}

/**
 * The known answer tests RFC 6090 names for ECDH, which are the test
 * vectors of RFC 5903.
 */
describe('RFC 5903', () => {

  test.each(readVectors<Vector>('rfc5903.json').map(vector => [vector.curve, vector] as const))('%s', (_curve, vector) => {
    const initiator = createDiffieHellman(vector, new ScriptedRandom(bytes(vector.initiator_private)).source).generateKeyPair();
    const responder = createDiffieHellman(vector, new ScriptedRandom(bytes(vector.responder_private)).source).generateKeyPair();

    expect(hex(initiator.publicKey)).toBe(vector.initiator_public);
    expect(hex(responder.publicKey)).toBe(vector.responder_public);
    expect(hex(createDiffieHellman(vector).agree(initiator.privateKey, responder.publicKey))).toBe(vector.shared_secret);
    expect(hex(createDiffieHellman(vector).agree(responder.privateKey, initiator.publicKey))).toBe(vector.shared_secret);
  });

  function createDiffieHellman(vector: Vector, random?: RandomSource): DiffieHellman {
    return vector.curve === 'P384' ? new P384DiffieHellman(random) : new P521DiffieHellman(random);
  }
});
