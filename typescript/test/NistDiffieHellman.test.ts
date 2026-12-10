import { describe, expect, test } from 'vitest';
import { DiffieHellman } from '../src/crypto/DiffieHellman.js';
import { P384DiffieHellman } from '../src/crypto/P384DiffieHellman.js';
import { P521DiffieHellman } from '../src/crypto/P521DiffieHellman.js';
import { RandomSource } from '../src/crypto/RandomSource.js';
import { InvalidKeyError } from '../src/errors.js';
import { Action, HandshakeState } from '../src/HandshakeState.js';
import { NoiseProtocol } from '../src/NoiseProtocol.js';
import { Role } from '../src/pattern/Role.js';
import { bytes, hex, ScriptedRandom, utf8 } from './support.js';

const KEM_KEY = 1568;

interface Curve {
  name:         string;
  scalarLength: number;
  order:        string;
  prime:        string;
  generator:    string;
  onCurve:      number[];
  offCurve:     number[];
  create:       (random?: RandomSource) => DiffieHellman;
}

const CURVES: Curve[] = [
  {
    name:         'P384',
    scalarLength: 48,
    order:        'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973',
    prime:        'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff',
    generator:    'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7',
    onCurve:      [0, 2, 3, 10, 11, 12, 13, 15, 17, 20, 21, 24],
    offCurve:     [1, 4, 5, 6, 7, 8, 9, 14, 16, 18, 19, 22, 23],
    create:       random => new P384DiffieHellman(random),
  },
  {
    name:         'P521',
    scalarLength: 66,
    order:        '01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409',
    prime:        '01' + 'ff'.repeat(65),
    generator:    '00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66',
    onCurve:      [0, 1, 2, 4, 6, 8, 10, 11, 13, 14, 17, 18, 19, 24],
    offCurve:     [3, 5, 7, 9, 12, 15, 16, 20, 21, 22, 23],
    create:       random => new P521DiffieHellman(random),
  },
];

describe.each(CURVES.map(curve => [curve.name, curve] as const))('%s', (_name, curve) => {

  const diffieHellman   = curve.create();
  const publicKeyLength = curve.scalarLength;
  const coordinate      = (x: number) => bytes(x.toString(16).padStart(2 * curve.scalarLength, '0'));
  const one             = '00'.repeat(curve.scalarLength - 1) + '01';

  test('agrees on a secret the length of a coordinate', () => {
    const alice = diffieHellman.generateKeyPair();
    const bob   = diffieHellman.generateKeyPair();

    const secret = diffieHellman.agree(alice.privateKey, bob.publicKey);

    expect(secret.length).toBe(curve.scalarLength);
    expect(hex(diffieHellman.agree(bob.privateKey, alice.publicKey))).toBe(hex(secret));
  });

  test('encodes a public key as an x-coordinate', () => {
    const keyPair = diffieHellman.generateKeyPair();

    expect(keyPair.publicKey.length).toBe(publicKeyLength);
    expect(diffieHellman.getPublicKeyLength()).toBe(publicKeyLength);
    expect(keyPair.privateKey.length).toBe(curve.scalarLength);
  });

  test('has the public key of a known scalar', () => {
    const random  = new ScriptedRandom(bytes(one));
    const keyPair = curve.create(random.source).generateKeyPair();

    expect(hex(keyPair.publicKey)).toBe(curve.generator);
  });

  test('uses a drawn scalar that is in range as the private key', () => {
    const scalar  = '00' + 'ab'.repeat(curve.scalarLength - 1);
    const random  = new ScriptedRandom(bytes(scalar));
    const keyPair = curve.create(random.source).generateKeyPair();

    expect(hex(keyPair.privateKey)).toBe(scalar);
  });

  test('draws again when a private key is zero or not below the order', () => {
    const random  = new ScriptedRandom(bytes('00'.repeat(curve.scalarLength)), bytes(curve.order), bytes('ff'.repeat(curve.scalarLength)), bytes(one));
    const keyPair = curve.create(random.source).generateKeyPair();

    expect(hex(keyPair.privateKey)).toBe(one);
    expect(random.isExhausted()).toBe(true);
  });

  test('accepts an x-coordinate that a point on the curve has', () => {
    const keyPair = diffieHellman.generateKeyPair();

    for (const x of curve.onCurve) {
      expect(diffieHellman.agree(keyPair.privateKey, coordinate(x)).length, `x = ${x}`).toBe(curve.scalarLength);
    }
  });

  test('rejects an x-coordinate that no point on the curve has', () => {
    const keyPair = diffieHellman.generateKeyPair();

    for (const x of curve.offCurve) {
      expect(() => diffieHellman.agree(keyPair.privateKey, coordinate(x)), `x = ${x}`).toThrow(InvalidKeyError);
    }
  });

  test('rejects an x-coordinate that is not below the field prime', () => {
    const keyPair = diffieHellman.generateKeyPair();

    expect(() => diffieHellman.agree(keyPair.privateKey, bytes(curve.prime))).toThrow(InvalidKeyError);
    expect(() => diffieHellman.agree(keyPair.privateKey, bytes('ff'.repeat(publicKeyLength)))).toThrow(InvalidKeyError);
  });

  test('rejects a point in another encoding', () => {
    const keyPair = diffieHellman.generateKeyPair();
    const x       = diffieHellman.generateKeyPair().publicKey;
    const y       = new Uint8Array(curve.scalarLength);

    expect(() => diffieHellman.agree(keyPair.privateKey, Uint8Array.of(0x02, ...x))).toThrow(InvalidKeyError);
    expect(() => diffieHellman.agree(keyPair.privateKey, Uint8Array.of(0x04, ...x, ...y))).toThrow(InvalidKeyError);
  });

  test('rejects a public key of the wrong length', () => {
    const keyPair = diffieHellman.generateKeyPair();

    expect(() => diffieHellman.agree(keyPair.privateKey, keyPair.publicKey.slice(0, publicKeyLength - 1))).toThrow(InvalidKeyError);
    expect(() => diffieHellman.agree(keyPair.privateKey, Uint8Array.of(0x00))).toThrow(InvalidKeyError);
  });

  test('fails a handshake whose ephemeral key is not on the curve', async () => {
    const protocol  = NoiseProtocol.forName(`Noise_NNmlkem_MLKEM1024+${curve.name}_AESGCM_SHA512`);
    const initiator = HandshakeState.create(protocol, Role.INITIATOR);
    const responder = HandshakeState.create(protocol, Role.RESPONDER);
    const message   = await initiator.writeMessage(utf8('payload'));

    message.set(coordinate(curve.offCurve[0]!), KEM_KEY);
    await responder.readMessage(message);

    await expect(responder.writeMessage(utf8('payload'))).rejects.toBeInstanceOf(InvalidKeyError);
    expect(responder.getAction()).toBe(Action.FAILED);
  });
});

describe('P521DiffieHellman', () => {

  test('clears the bits above the order when drawing a private key', () => {
    const random  = new ScriptedRandom(bytes('ff' + '00'.repeat(64) + '05'));
    const keyPair = new P521DiffieHellman(random.source).generateKeyPair();

    expect(hex(keyPair.privateKey)).toBe('01' + '00'.repeat(64) + '05');
  });
});
