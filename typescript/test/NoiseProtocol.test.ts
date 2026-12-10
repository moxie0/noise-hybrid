import { describe, expect, test } from 'vitest';
import { InvalidKeyError } from '../src/errors.js';
import { NoiseProtocol } from '../src/NoiseProtocol.js';
import { HandshakePattern } from '../src/pattern/HandshakePattern.js';

const NAME = 'Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512';

describe('NoiseProtocol', () => {

  test('parses its own name', () => {
    const protocol = NoiseProtocol.forName(NAME);

    expect(protocol.getPattern()).toBe(HandshakePattern.NX1);
    expect(protocol.getName()).toBe(NAME);
  });

  test('parses a name with two modifiers', () => {
    const protocol = NoiseProtocol.forName('Noise_KKnoss+mlkem_MLKEM1024+448_AESGCM_SHA512');

    expect(protocol.getPattern()).toBe(HandshakePattern.KKNOSS);
    expect(protocol.getName()).toBe('Noise_KKnoss+mlkem_MLKEM1024+448_AESGCM_SHA512');
  });

  test.each(HandshakePattern.values().map(pattern => [pattern.getName(), pattern] as const))('%s has a name that parses back to it', (_name, pattern) => {
    const name = `Noise_${pattern.getNameWith('mlkem')}_MLKEM1024+448_AESGCM_SHA512`;

    expect(NoiseProtocol.forName(name).getPattern()).toBe(pattern);
  });

  describe.each([['P384', 48], ['P521', 66]] as const)('with %s', (curve, publicKeyLength) => {

    test.each(HandshakePattern.values().map(pattern => [pattern.getName(), pattern] as const))('%s has a name that parses back to it', (_name, pattern) => {
      const name = `Noise_${pattern.getNameWith('mlkem')}_MLKEM1024+${curve}_AESGCM_SHA512`;

      expect(NoiseProtocol.forName(name).getPattern()).toBe(pattern);
      expect(NoiseProtocol.forName(name).getName()).toBe(name);
      expect(NoiseProtocol.forName(name).getSuite().getPublicKeyLength()).toBe(1568 + publicKeyLength);
    });
  });

  test.each([
    'Noise_NX1_MLKEM1024+448_AESGCM_SHA512',
    'Noise_KKnoss_MLKEM1024+448_AESGCM_SHA512',
    'Noise_KKnossmlkem_MLKEM1024+448_AESGCM_SHA512',
    'Noise_NX1+mlkem_MLKEM1024+448_AESGCM_SHA512',
    'Noise_XXmlkem_MLKEM1024+448_AESGCM_SHA512',
    'Noise_KKmlkem_MLKEM1024+448_AESGCM_SHA512',
    'Noise_IKmlkem_MLKEM1024+448_AESGCM_SHA512',
    'Noise_NX1mlkem_448+MLKEM1024_AESGCM_SHA512',
    'Noise_NX1mlkem_MLKEM1024_AESGCM_SHA512',
    'Noise_NX1mlkem_MLKEM512+448_AESGCM_SHA512',
    'Noise_NX1mlkem_MLKEM768_AESGCM_SHA512',
    'Noise_NX1mlkem_mlkem768+448_AESGCM_SHA512',
    'Noise_NX1mlkem_MLKEM768+MLKEM1024_AESGCM_SHA512',
    'Noise_NX1mlkem_448_AESGCM_SHA512',
    'Noise_NX1mlkem_MLKEM1024+25519_AESGCM_SHA512',
    'Noise_NX1mlkem_MLKEM1024+p521_AESGCM_SHA512',
    'Noise_NX1mlkem_MLKEM1024+p384_AESGCM_SHA512',
    'Noise_NX1mlkem_MLKEM1024+P384+P521_AESGCM_SHA512',
    'Noise_NX1mlkem_MLKEM1024+P256_AESGCM_SHA512',
    'Noise_NX1mlkem_P521_AESGCM_SHA512',
    'Noise_NX1mlkem_MLKEM1024+448_ChaChaPoly_SHA512',
    'Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA256',
    'Noise_NX1hyb_448+MLKEM1024_AESGCM_SHA512',
    'Noise_NX1_448_AESGCM_SHA512',
    'Noise_NX1mlkem',
    'NX1mlkem_MLKEM1024+448_AESGCM_SHA512',
    '',
  ])('rejects unsupported name "%s"', name => {
    expect(() => NoiseProtocol.forName(name)).toThrow();
  });

  test('serializes static public keys', () => {
    const protocol   = NoiseProtocol.forName(NAME);
    const keyPair    = protocol.generateStaticKeyPair();
    const serialized = keyPair.getPublicKey().serialize();

    expect(serialized.length).toBe(1568 + 56);
    expect(protocol.decodeStaticPublicKey(serialized).equals(keyPair.getPublicKey())).toBe(true);
    expect(() => protocol.decodeStaticPublicKey(new Uint8Array(56))).toThrow(InvalidKeyError);
  });
});
